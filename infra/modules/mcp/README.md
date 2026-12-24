# Native MCP route on an existing APIM gateway

This module declares an HTTPS MCP passthrough API using the preview ARM endpoint already used by the disposable lab. Supply the existing APIM service resource ID, API name, API path, display name and the name of an existing APIM backend. For example, an API path of `catalog` publishes the MCP endpoint path `/catalog/mcp` on that gateway. The module emits the API name, ARM resource ID and ARM properties for Terraform callers.

The protected-read lab and its Agent 365 control use the module. Their root owns the backend, default-deny gateway, API authorization and diagnostics. Use this module with equivalent controls on a different gateway. Gate traffic until the authorization policy is attached and verified, and ensure the backend enforces authorization. The module provisions the API definition with APIM subscription keys disabled. Caller identity validation and authorization are supplied by the root.

The lab has explicit state moves from both old root addresses. The mocked migration test seeds both API resources under their old addresses and plans the current protected root against that state. It verifies that both resource IDs survive. The verbose plan recorded both moves as no-ops, and the test failed when the Agent 365 move was removed.

Run `terraform -chdir=infra/lab/protected test -verbose` after initializing with `-backend=false`. The suite also checks the route properties, separate control path, metadata-only diagnostics and default-deny foundation. Verify a zero-replacement plan against the actual target state before promotion. Real parent policy inheritance, operation-level authorization, origin reachability and client behavior are live acceptance checks.

A reviewed team declaration can supply the module inputs, expected catalog asset and approved policy bytes through the [offline publishing handoff](../../../docs/publishing-standard.md#render-a-reviewed-native-mcp-release-for-terraform). The calling root owns policy attachment and verification.
