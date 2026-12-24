"""Route independently digest-bound release changes to the relevant approval owners."""

BINDINGS = {"mcp": "native_mcp", "api": "http_api", "model": "model_api", "web": "web_routes"}


def except_fields(row, fields):
    return {key: value for key, value in row.items() if key not in fields}


def effective_binding(route, manifest, registry):
    section = registry.get(BINDINGS[route["kind"]], {})
    environment = manifest["environment"]
    host = registry["hosts"][route["host"]]
    backend = registry["backends"][route["backend"]]
    return {
        "host": {key: host.get(key, {}).get(environment) for key in ("apim_by_environment", "front_door_by_environment")},
        "backend": except_fields(backend, {"authorization", "tools", "operations", "data_classification"}),
        "deployment": section.get(environment, {}).get(manifest["service"], {}).get(route["name"]),
    }


def narrower_authority(before, after):
    return (
        except_fields(before, {"clients"}) == except_fields(after, {"clients"})
        and set(after.get("clients", ())) <= set(before.get("clients", ()))
    )


def unchanged_subset(before, after):
    original = {row["name"]: row for row in before}
    return all(original.get(row["name"]) == row for row in after)


def classify(previous, previous_registry, proposed, proposed_registry, diff):
    """Classify a diff produced by the publisher from both exact manifest and registry pairs."""
    reasons = set()

    def flag(category, detail):
        reasons.add((category, detail))

    routes = {row["name"]: row for row in previous["routes"]}
    current = {row["name"]: row for row in proposed["routes"]}
    prior_class, next_class = previous.get("data_classification"), proposed.get("data_classification")
    if current and (prior_class is None or next_class is None):
        flag("data-classification", "missing-approved-classification")
    if prior_class != next_class:
        flag("data-classification", "classification-changed")

    for name, route in current.items():
        if name not in routes:
            flag("destination", f"{name}:new-route")
            continue
        old = routes[name]
        if any(route[field] != old[field] for field in ("kind", "host", "path", "backend", "transport", "exposure")):
            flag("destination", f"{name}:route-binding-changed")
        if effective_binding(old, previous, previous_registry) != effective_binding(route, proposed, proposed_registry):
            flag("destination-or-risk", f"{name}:platform-binding-changed")
        if not narrower_authority(old["authorization"], route["authorization"]):
            flag("authority", f"{name}:authorization-changed")
        for field in ("tools", "operations"):
            if not unchanged_subset(old.get(field, []), route.get(field, [])):
                flag("authority-or-risk", f"{name}:{field}-expanded-or-changed")

    controls = diff["governance_changes"]
    for name in ("grant_owner", "recovery", "retirement_days", "audit"):
        if name in controls:
            flag("governance-risk", name)
    if controls.keys() & {"residency", "audit"} or (
        previous_registry["workspaces"][previous["audit"]["destination"]] !=
        proposed_registry["workspaces"][proposed["audit"]["destination"]]
    ):
        flag("destination-or-risk", "data-or-evidence-boundary")
    if any(proposed["budget"][key] > limit for key, limit in previous["budget"].items()):
        flag("operating-risk", "budget-rate-or-concurrency-increased")
    if "lifecycle" in controls and (proposed["lifecycle"] != "retired" or current):
        flag("operating-risk", "lifecycle-changed")

    return {
        "scope": diff["scope"], "previous_promotion_sha256": diff["previous_promotion_sha256"],
        "proposed_promotion_sha256": diff["proposed_promotion_sha256"],
        "additional_review_required": bool(reasons),
        "reasons": [{"category": category, "change": detail} for category, detail in sorted(reasons)],
        "removed_routes": sorted(diff["routes"]["removed"]),
        "runtime_controls_required": True, "deployment_performed": False,
    }
