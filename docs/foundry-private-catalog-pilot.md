# Foundry private tool catalog pilot

![Numbered Foundry catalog discovery and separate APIM runtime paths with the Entra boundary and tool configuration JSON](../diagrams/milestones/M03.16-foundry-private-tool-catalog.png)

The Foundry owner approves the public preview separately from the runtime route. Microsoft's documented discovery path uses an existing Foundry project and the developer's **Azure API Center Data Reader** access. In the approved project, open **Build → Tools** and find the catalog by API Center name. Use only the curated catalog as the pilot developer's catalog scope. Keep the restricted APIM synchronization inventory outside that audience. [Foundry private tool catalog setup and prerequisites](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/private-tool-catalog)

The catalog returns discovery metadata and setup information. The pilot uses a separate delegated Foundry project connection to call the exact approved HTTPS endpoint. Configure the approved OAuth authorization for the catalog version and use the grant owner's approved caller and scopes. Keep consent records and any connection credentials in their owning systems. The repository renders the reviewed tool definition. The documented preview discovery and catalog authorization steps remain with the Foundry and catalog owners. [Foundry MCP project connections and tool allowlists](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/tools/model-context-protocol)

## Prepare the exact pilot tool

Use the [curated API Center preflight](api-center-preflight.md) and the [verified catalog release observation](../infra/lab/api-center/README.md#reverify-a-saved-release-observation-offline). Use the reviewed [APIM runtime policy marker](catalog-version-journey.md#collect-the-three-version-journeys) to match the advertised version to the actual runtime evidence. Capture a separate approved project target with the exact Foundry project ARM ID and subscription, single Entra tenant, developer object ID, delegated OAuth app client ID, one reviewed read-only tool and the reviewed approval mode. Name an excluded asset as a negative discovery control.

The private preparation JSON contains `promotion`, `release`, `review`, `preflight` and `target`. Use the [pilot test fixture](../tests/test_foundry_catalog_pilot.py) as the field reference.

```sh
umask 077
python3 scripts/foundry_catalog_pilot.py prepare --inputs "$PRIVATE_PREPARE_INPUTS" \
  --reviewed-inputs-sha256 "$PREPARE_SHA" --out "$PRIVATE_PILOT"
jq '.tool_configuration' "$PRIVATE_PILOT"
```

The projection contains the approved URL, project connection name and a nonempty `allowed_tools` list. Foundry treats an omitted or empty list as access to all tools exposed by the MCP server. Capture the exact connection readback before invoking. Check that the intended asset and exact version and definition are visible in Foundry Tools, and that the excluded asset cannot be found in the same project and scope. The owner must establish a positive existence witness for the excluded asset in a separate catalog through an independently authorized owner. A failed search or unavailable product is insufficient evidence of exclusion. [Foundry tool configuration and availability troubleshooting](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/private-tool-catalog#troubleshoot-private-tool-catalog-issues)

## Reverify discovery and invocation

If the preview is unavailable or deferred, set `mode` to `approved_portal_fallback`, record `preview_deferral_ref` and discover the same approved URL and version through API Center. Continue through the separately approved Foundry connection. The fallback receipt cannot credit Foundry Tools preview discovery. Agent 365, Copilot Studio and desktop registrations stay in their own runs.

The private verification JSON contains `pilot` and `packet`. Use independent, metadata-only records of discovery, effective Foundry connection settings, the positive excluded-asset witness, the native MCP result, APIM authorization, and the matched backend read. The fixture demonstrates the reference shapes. Do not retain access tokens, authorization headers, tool payloads or response content in the projection.

```sh
python3 scripts/foundry_catalog_pilot.py verify --inputs "$PRIVATE_VERIFY_INPUTS" \
  --reviewed-inputs-sha256 "$VERIFY_SHA" --out "$PRIVATE_FOUNDRY_REVIEW"
```

The verifier requires one native Foundry MCP call, the reviewed delegated client and tool, the approved endpoint, and one backend read. It rejects a different catalog version, an exposed exclusion control, an empty allowlist, or an unmatched runtime call. The fixture covers preview and fallback. The evidence receipt leaves live preview validation open until owners verify the actual source artifacts and hosted results.
