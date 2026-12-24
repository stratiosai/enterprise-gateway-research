"""Issue and verify a short-lived lab listener certificate without retrieving its private key."""

import argparse
from base64 import urlsafe_b64decode
from datetime import timedelta
from hashlib import sha1
import json
from pathlib import Path
import re
from ssl import DER_cert_to_PEM_cert
import time

from lab_cost import timestamp
from protected_stage import EDGE_PROFILE, EDGE_SUPPORT_STAGE, cloud_preflight, cost_check, outputs
from scenario import RUNS, az, checkpoint_once, read, rg_scope, run_lock, utc


def issue(manifest, target, fetch=az, pause=time.sleep):
    name = f"eg{manifest['run'][3:]}edge"
    hostname = f"{manifest['run']}.employee.test"
    vault = f"{rg_scope(manifest)}/providers/Microsoft.KeyVault/vaults/{name}"
    secret = f"https://{name}.vault.azure.net/secrets/employee"
    if target["hostname"] != hostname or target["certificate_secret_id"] != secret:
        raise ValueError("certificate inputs differ from the disposable vault and listener")

    policy = {
        "issuerParameters": {"name": "Self"},
        "keyProperties": {"exportable": True, "keySize": 2048, "keyType": "RSA", "reuseKey": False},
        "secretProperties": {"contentType": "application/x-pkcs12"},
        "x509CertificateProperties": {
            "subject": "CN=" + hostname, "subjectAlternativeNames": {"dnsNames": [hostname]},
            "ekus": ["1.3.6.1.5.5.7.3.1"], "keyUsage": ["digitalSignature", "keyEncipherment"],
            "validityInMonths": 1,
        },
    }
    arm = fetch(manifest, "keyvault", "show", "--name", name)
    if arm["id"].lower() != vault.lower() or arm["properties"]["enableRbacAuthorization"] is not True:
        raise ValueError("Azure did not return the leased RBAC vault")
    for attempt in range(15):
        try:
            result = fetch(manifest, "keyvault", "certificate", "create", "--vault-name", name,
                           "--name", "employee", "--policy", json.dumps(policy))
            if result["status"].lower() in {"completed", "inprogress"}:
                break
            raise ValueError("certificate issuance returned an unexpected status")
        except ValueError:
            if attempt == 14:
                raise
            pause(8)
    for attempt in range(15):
        try:
            certificate = fetch(manifest, "keyvault", "certificate", "show", "--vault-name", name, "--name", "employee")
        except ValueError:
            if attempt == 14:
                raise
            pause(8)
            continue
        expected = f"https://{name}.vault.azure.net/certificates/employee/"
        attributes = certificate["attributes"]
        actual = certificate["policy"]["x509CertificateProperties"]
        thumbprint = certificate["x509ThumbprintHex"]
        if (not re.fullmatch(re.escape(expected) + r"[0-9a-f]{32}", certificate["id"])
                or not certificate["sid"].startswith(secret + "/")
                or attributes["enabled"] is not True
                or not utc() < timestamp(attributes["expires"]) <= utc() + timedelta(days=32)
                or actual["subjectAlternativeNames"]["dnsNames"] != [hostname]
                or not re.fullmatch(r"[0-9A-Fa-f]{40}", thumbprint)):
            raise ValueError("issued certificate differs from the reviewed listener, validity or vault")
        encoded = certificate["cer"]
        der = urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        if sha1(der, usedforsecurity=False).hexdigest().lower() != thumbprint.lower():
            raise ValueError("certificate bytes do not match the Azure thumbprint")
        return {"run": manifest["run"], "hostname": hostname, "certificate_id": certificate["id"],
                "public_certificate_pem": DER_cert_to_PEM_cert(der),
                "certificate_thumbprint_sha1": thumbprint.upper(), "versionless_secret_id": secret,
                "expires_at": attributes["expires"], "certificate_issued": True}
    raise ValueError("the scoped certificate did not become available")


def bind_subnet(manifest, target, fetch=az):
    name = f"eg{manifest['run'][3:]}edge"
    scope = rg_scope(manifest)
    vault_id = f"{scope}/providers/Microsoft.KeyVault/vaults/{name}"
    subnet_id = f"{scope}/providers/Microsoft.Network/virtualNetworks/{manifest['run']}-network/subnets/employee-edge"
    if target["certificate_secret_id"] != f"https://{name}.vault.azure.net/secrets/employee":
        raise ValueError("the certificate reference does not belong to the leased vault")
    subnet = fetch(manifest, "network", "vnet", "subnet", "show", "--ids", subnet_id)
    if (subnet["id"].lower() != subnet_id.lower()
            or not any(row["service"] == "Microsoft.KeyVault" for row in subnet["serviceEndpoints"])
            or not any(row["serviceName"] == "Microsoft.Network/applicationGateways" for row in subnet["delegations"])):
        raise ValueError("the leased subnet has no verified Key Vault service endpoint and WAF delegation")

    def read_rules():
        vault = fetch(manifest, "keyvault", "show", "--name", name)
        rules = vault["properties"]["networkAcls"]
        if (vault["id"].lower() != vault_id.lower() or rules["defaultAction"] != "Deny"
                or rules["bypass"] != "AzureServices"):
            raise ValueError("the leased Key Vault must have default-deny ACLs and trusted-service access")
        return {row["id"].lower() for row in rules["virtualNetworkRules"]}

    existing = read_rules()
    if existing - {subnet_id.lower()}:
        raise ValueError("the leased Key Vault already allows an unrelated subnet")
    if not existing:
        fetch(manifest, "keyvault", "network-rule", "add", "--name", name, "--subnet", subnet_id)
    if read_rules() != {subnet_id.lower()}:
        raise ValueError("Azure did not verify the exact leased subnet rule")
    return {"run": manifest["run"], "vault_id": vault_id, "subnet_id": subnet_id,
            "key_vault_subnet_verified": True, "observed_utc": utc().isoformat()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--bind-subnet", action="store_true", help="Bind the leased WAF subnet after network foundation")
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("use a bound run alias")
    directory = RUNS / args.run
    try:
        with run_lock(directory):
            binding = read(directory / "binding.json")
            if binding["run"] != args.run or (directory / "cleanup.json").exists() or args.out.exists():
                raise ValueError("use an active run and a new evidence file")
            cost_check(directory, binding, EDGE_PROFILE)
            cloud_preflight(binding)
            if timestamp(binding["expires_at"]) - utc() < timedelta(minutes=6):
                raise ValueError("the lease does not leave enough time to issue a certificate and start teardown")
            target = outputs(directory, EDGE_SUPPORT_STAGE)["employee_edge"]
            receipt = bind_subnet(binding, target) if args.bind_subnet else issue(binding, target)
            checkpoint_once(args.out, receipt)
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Lab certificate issuance stopped: {error}.\n")


if __name__ == "__main__":
    main()
