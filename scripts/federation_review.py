"""Review a federated receipt bundle without contacting Azure or hosted clients."""

from hashlib import sha256

from federation import make_plan, reconcile, verify_native
import local_scenario
from receipt_signatures import bounded_file, unique_json

NAMES = ("federation-review.json",)


def prepare(args):
    if args.bindings is None or args.bundle is None:
        raise ValueError("provide private federation bindings and a normalized evidence bundle")
    paths = {"bindings": args.bindings, "bundle": args.bundle, "native_receipt": args.native_receipt}
    raw = {name: bounded_file(path, 8_000_000, private=True) for name, path in paths.items() if path is not None}
    sources = {name: unique_json(value) for name, value in raw.items()}
    fingerprints = {name: sha256(value).hexdigest() for name, value in raw.items()}
    matrix = make_plan(sources["bindings"])
    approved = local_scenario.plan(args.run, args.expires_at, "federation", ("verify-two-gateway-matrix",),
                                   source_sha256=fingerprints, input_environment=matrix["environment"],
                                   matrix_cases=len(matrix["cases"]))

    def review(_):
        bundle = sources["bundle"]
        receipt = reconcile(matrix, bundle)
        receipt.update(source_sha256=fingerprints, live_collection_performed=False,
                       catalog_retirement_verified=False, incident_link_verified=False)
        if "native_receipt" in sources:
            receipt.update(verify_native(receipt, bundle, fingerprints["bindings"], fingerprints["bundle"],
                                         sources["native_receipt"], fingerprints["native_receipt"]))
        else:
            receipt["native_primary_receipts"] = 0
        return receipt

    return approved, ((NAMES[0], review),)


def main(argv):
    return local_scenario.main(argv, scenario="federation", names=NAMES, prepare=prepare,
                               inputs=("bindings", "bundle", "native_receipt"), lane="offline-review")
