"""Check the 23 acceptance contracts and the integrity of a scoped, reviewed evidence packet."""
from argparse import ArgumentParser
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import operator
from pathlib import Path
import re
import subprocess
import sys

from receipt_signatures import bounded_file, load_trust, sign_receipt, unique_json, verify_receipt

ROOT = Path(__file__).resolve().parents[1]
OPS = {"=": operator.eq, "<=": operator.le, ">=": operator.ge}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def contracts():
    plan = (ROOT / "plans.md").read_text()
    result = {}
    for line in plan.splitlines():
        if not re.match(r"^\| Q\d\d \|", line):
            continue
        q, milestone, title, test, criteria = [v.strip() for v in line.strip("|").split("|")]
        require(q not in result and f"### {milestone} " in plan and title and test, q + " mapping")
        rules = []
        for token in criteria.strip(" \x60").split():
            match = re.fullmatch(r"([a-z][a-z0-9_]*)(=|>=|<=)(\d+)", token)
            require(match, q + " invalid predicate " + token)
            rules.append(match.groups())
        require(len(rules) >= 2 and len({r[0] for r in rules}) == len(rules), q + " missing predicates")
        result[q] = (milestone, title, rules)
    require(list(result) == [f"Q{i:02}" for i in range(1, 24)], "missing, duplicated or unordered questions")
    original = (ROOT / "PLATFORM-UPGRADES.md").read_text()
    decisions = [f"Q{int(n):02}" for n in re.findall(r"^\| (\d+) ·", original.split("<details>")[0], re.M)]
    require(decisions == list(result), "upgrade brief and acceptance contracts differ")
    scenarios = plan.split("## Automation map\n", 1)[-1].split("## Acceptance contracts\n", 1)[0]
    require(sorted(re.findall(r"\bQ\d\d\b", scenarios)) == decisions, "missing or duplicate scenario mapping")
    tasks = re.findall(r"^- \[[ x]\] ([A-Z]\d\d\.\d\d) ", plan, re.M)
    require(len(tasks) == len(set(tasks)) and len(tasks) >= 23, "missing or duplicate tasks")
    require({t[:3] for t in tasks} == {f"M{i:02}" for i in range(12)}, "missing milestone tasks")
    for line in plan.splitlines():
        if re.match(r"^- \[[ x]\]", line):
            require(re.match(r"^- \[[ x]\] [A-Z]\d\d\.\d\d ", line), "missing task ID")
        if line.startswith("- [x]"):
            require("Proof:" in line, "checked task without evidence reference")
    return result, len(tasks)


def contract_sha256(q):
    rows = [row for row in (ROOT / "plans.md").read_text().splitlines() if row.startswith(f"| {q} |")]
    require(len(rows) == 1, "expected exactly one acceptance rule row")
    return sha256(rows[0].encode()).hexdigest()


def validate(packet, path, data, q, rules, scope, run):
    require((data["question"], data["scope"], data["run"]) == (q, scope, run), "scope or run mismatch")
    if data["status"] in ("blocked", "unsupported", "inconclusive", "failed"):
        return data["status"]
    require(data["status"] == "measured" and data["reviewer"].strip() and data["revision"].strip(),
            "unreviewed or missing revision")
    stamp = datetime.fromisoformat(data["utc"].replace("Z", "+00:00"))
    require(stamp.utcoffset() == timedelta() and stamp <= datetime.now(timezone.utc), "invalid UTC timestamp")
    require(isinstance(data["artifacts"], dict) and data["artifacts"], "no evidence")
    for relative, digest in data["artifacts"].items():
        ref = Path(relative)
        p = (packet / ref).resolve()
        require(not ref.is_absolute() and ".." not in ref.parts and not (packet / ref).is_symlink()
                and p.is_relative_to(packet.resolve()) and p != path.resolve()
                and p.is_file() and p.stat().st_size > 0, "invalid artifact")
        require(sha256(p.read_bytes()).hexdigest() == digest, "evidence changed")
    for name, op, limit in rules:
        actual = data["observed"][name]
        require(type(actual) is int and actual >= 0 and OPS[op](actual, int(limit)), name + " outside gate")
    return "matched"


def check(packet, q, rules, scope, run, *, trust=None, sign_role=None, signing_key=None):
    path = packet / (q + ".json")
    if not path.exists():
        return "missing"
    require(path.is_file() and not path.is_symlink(), "unexpected receipt")
    signed = trust is not None or scope == "corporate"
    message = bounded_file(path, 128_000, private=signed)
    data = unique_json(message)
    result = validate(packet, path, data, q, rules, scope, run)
    if result != "matched":
        return result
    if signed:
        require(trust is not None, "corporate acceptance requires an approved signer registry and its hash")
        require(trust.get("scope") == scope, "signer registry is bound to a different acceptance lane")
        require(data.get("acceptance_sha256") == contract_sha256(q), "receipt acceptance criterion differs from the plan")
        if sign_role:
            signature = sign_receipt(data, message, path, sign_role, signing_key, trust)
            return f"signed {signature.name}"
        verify_receipt(data, message, path, trust)
    return result


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=["lab", "corporate"])
    parser.add_argument("--run")
    parser.add_argument("--q")
    parser.add_argument("--template", action="store_true")
    parser.add_argument("--signer-registry", type=Path)
    parser.add_argument("--signer-registry-sha256")
    parser.add_argument("--sign-role", choices=["producer", "reviewer"])
    parser.add_argument("--signing-key", type=Path)
    args = parser.parse_args()
    mapping, tasks = contracts()
    if not any(vars(args).values()):
        print(f"{tasks} tasks, {len(mapping)} contracts. Plan structure only.")
        return
    if args.q and args.q not in mapping:
        parser.error("unknown question")
    if not args.scope or not re.fullmatch(r"[a-z][a-z0-9-]{4,63}", args.run or ""):
        parser.error("specify scope and a safe run alias")
    path = ROOT / "evidence" / args.run / args.scope
    if bool(args.signer_registry) != bool(args.signer_registry_sha256):
        parser.error("provide the signer registry and its independently approved SHA-256")
    if (bool(args.signing_key) != bool(args.sign_role)
            or args.sign_role and (args.template or not args.q or not args.signer_registry)):
        parser.error("signing requires one question, a signer registry, a role and an OpenSSH signing key")
    trust = None
    if args.signer_registry:
        try:
            require(not args.signer_registry.resolve().is_relative_to((ROOT / "evidence").resolve()),
                    "keep signer trust outside the evidence tree")
            trust = load_trust(args.signer_registry, args.signer_registry_sha256, args.scope)
        except (KeyError, TypeError, ValueError, OSError, AttributeError) as exc:
            parser.exit(2, f"Signer registry rejected: {exc}\n")
    failed = False
    for q, (milestone, title, rules) in mapping.items():
        if args.q and args.q != q:
            continue
        if args.template:
            print(json.dumps(dict(scope=args.scope, run=args.run, question=q, status="inconclusive",
                                  producer="", reviewer="", revision="", utc="", artifacts={},
                                  acceptance_sha256=contract_sha256(q),
                                  observed={name: None for name, _, _ in rules})))
            continue
        try:
            result = check(path, q, rules, args.scope, args.run, trust=trust,
                           sign_role=args.sign_role, signing_key=args.signing_key)
        except (KeyError, TypeError, ValueError, OSError, AttributeError, subprocess.SubprocessError) as exc:
            result = "invalid: " + str(exc)
        print(q, milestone, title, result)
        failed |= result != "matched" and not result.startswith("signed ")
    if failed:
        sys.exit(2)


if __name__ == "__main__":
    main()
