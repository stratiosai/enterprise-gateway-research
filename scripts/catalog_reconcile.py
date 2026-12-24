"""Reconcile reviewed team releases against one paged curated API Center inventory."""

from collections import defaultdict

from catalog import advertised, inventory
from catalog_release import (
    NAME, UnmatchedCatalogRead, binding, capture_reads, check_observation_size, document_hash, replay_reads,
    verify_catalog, verify_source,
)
from scenario import az, guid, utc, verify_account


def contracts(manifest, batch):
    if (
        batch["run"] != manifest["run"]
        or guid(batch["tenant_id"]) != guid(manifest["tenant_id"])
        or guid(batch["catalog_subscription_id"]) != guid(manifest["subscription_id"])
        or not NAME.fullmatch(batch["environment"])
        or not 1 <= len(batch["releases"]) <= 30
    ):
        raise ValueError("catalog reconciliation must match the approved run, tenant and subscription")
    approved = {guid(value) for value in batch["source_subscriptions"]}
    if not approved or len(approved) != len(batch["source_subscriptions"]):
        raise ValueError("provide distinct approved APIM source subscriptions")
    retained = batch["unmanaged_assets"]
    if len(retained) != len(set(retained)) or any(not NAME.fullmatch(name) for name in retained):
        raise ValueError("provide distinct unmanaged catalog asset names")

    expected = {}
    source_ids = set()
    for row in batch["releases"]:
        release, promotion = row["release"], row["promotion"]
        if document_hash(release) != row["release_sha256"]:
            raise ValueError("a release differs from its approved digest")
        workspace, targets = binding(manifest, promotion, release)
        if workspace.lower() != batch["workspace_id"].lower():
            raise ValueError("a release selected a different catalog workspace")
        for name, target in targets.items():
            source = target["apim_api_id"].lower()
            if name in expected or name in retained or source in source_ids:
                raise ValueError("one writer is required per catalog asset and immutable APIM source ID")
            if target["environment"] != batch["environment"] or target["apim_subscription"] not in approved:
                raise ValueError("a release selected an unapproved environment or source subscription")
            expected[name] = target | {"release_sha256": row["release_sha256"]}
            source_ids.add(source)
    if approved != {row["apim_subscription"] for row in expected.values()} or len(expected) > 30:
        raise ValueError("the approved source subscription list must match the bounded inventory")
    return expected


def reconcile(manifest, batch, fetch=az):
    expected = contracts(manifest, batch)
    tenant = guid(manifest["tenant_id"])
    subscriptions = {guid(value) for value in [manifest["subscription_id"], *batch["source_subscriptions"]]}
    for subscription in sorted(subscriptions):
        scope = {"tenant_id": tenant, "subscription_id": subscription}
        verify_account(scope, fetch(scope, "account", "show"))

    by_name = defaultdict(list)
    for asset in inventory(manifest, fetch, details=True):
        by_name[asset["key"]].append(asset)
    findings, verified = [], []

    def flag(name, reason):
        findings.append({"asset": name, "issue": reason})

    for name, target in sorted(expected.items()):
        scope = {"tenant_id": tenant, "subscription_id": target["apim_subscription"]}
        source_valid = True
        try:
            revision = verify_source(scope, target, fetch, refuse_hold=True)
        except UnmatchedCatalogRead:
            raise
        except (ValueError, KeyError, TypeError, AttributeError):
            flag(name, "source_unverified_or_drifted")
            source_valid = False

        observed = by_name.get(name, [])
        if len(observed) != 1:
            flag(name, "missing_asset" if not observed else "duplicate_asset")
            continue
        asset, = observed
        deployment_id = f"{batch['workspace_id']}/apis/{name}/deployments/{target['deployment']}".lower()
        rows = asset["deployments"]
        ids = [item["id"].lower() for item in rows]
        if len(ids) != len(set(ids)):
            flag(name, "duplicate_deployment")
            continue
        matches = [item for item in rows if item["id"].lower() == deployment_id]
        if not matches:
            flag(name, "missing_deployment")
        elif not advertised(matches[0]):
            flag(name, "inactive_deployment")
        if any(item != deployment_id for item in ids):
            flag(name, "unexpected_deployment")
        if not matches or not advertised(matches[0]) or any(item != deployment_id for item in ids):
            continue
        try:
            deployment = verify_catalog(manifest, batch["workspace_id"], name, target, asset, fetch)
        except UnmatchedCatalogRead:
            raise
        except (ValueError, KeyError, TypeError, AttributeError):
            flag(name, "catalog_metadata_endpoint_or_reference_drift")
            continue
        if source_valid:
            verified.append({
                "asset": name, "source_api_id": target["apim_api_id"], "source_revision": revision,
                "deployment_id": deployment, "release_sha256": target["release_sha256"],
            })

    for name in sorted(set(by_name) - set(expected) - set(batch["unmanaged_assets"])):
        flag(name, "unexpected_asset")
    for name in sorted(batch["unmanaged_assets"]):
        if len(by_name.get(name, [])) != 1:
            flag(name, "unmanaged_asset_missing_or_duplicate")
    return {
        "batch_sha256": document_hash(batch), "workspace_id": batch["workspace_id"],
        "run": manifest["run"], "environment": batch["environment"],
        "verified": verified, "findings": findings, "review_required": bool(findings),
        "catalog_writes_performed": False, "runtime_evidence": "requires_separate_reader_and_invocation_proof",
    }


def observe(manifest, batch, fetch=az):
    capture, requests = capture_reads(fetch)
    report = reconcile(manifest, batch, capture)
    observation = {
        "run": manifest["run"], "binding_sha256": document_hash(manifest), "batch_sha256": document_hash(batch),
        "observed_at": utc().isoformat(), "source_mode": "azure_control_plane" if fetch is az else "fixture",
        "requests": requests,
    }
    check_observation_size(observation)
    return report, observation


def replay(manifest, batch, observation):
    if (
        observation["run"] != manifest["run"] or observation["binding_sha256"] != document_hash(manifest)
        or observation["batch_sha256"] != document_hash(batch)
    ):
        raise ValueError("catalog observation differs from the reviewed binding and release batch")
    with replay_reads(observation) as fetch:
        report = reconcile(manifest, batch, fetch)
    return report | {
        "collection_performed": False, "source_mode": observation["source_mode"],
        "observed_at": observation["observed_at"], "control_plane_reads_verified": len(observation["requests"]),
    }
