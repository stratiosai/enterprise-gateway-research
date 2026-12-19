# What can we reuse?

This assessment compares the two concept drawings with a supplied Terraform snapshot. **Defined** means the configuration is wired into the reviewed code. **Template** indicates intent or a starting point. **Unverified** means the answer requires evidence from another system. None of these statuses is a live deployment test.

## Drawing 1 · How traffic arrives

| Capability | Evidence in the snapshot | Evidence still needed |
|---|---|---|
| Enterprise entry | Private DNS and outbound firewall controls are defined. Enterprise public DNS, global routing and an upstream web application firewall are outside the visible configuration. | Request the existing route inventory and edge owner. Establish where requests enter for each audience. Outbound firewall rules do not establish inbound WAF coverage. |
| Regional routing | Four environment roots point to the same region. The model pool references a single active backend. A second backend is sketched in comments. | Inventory any deployments managed elsewhere. Confirm service dependencies, spare capacity, region eligibility and recovery objectives. |
| Inference location | The model router uses a Global Standard deployment. | Confirm permissible processing locations separately from the region in which the gateway runs. |
| Streaming | The model policy explicitly disables response buffering. | Check actual client traffic for event streams before choosing an edge. Unbuffered forwarding suggests a requirement worth testing but does not prove client usage. |
| Web and API separation | Shared hosting resources and two APIM resource definitions exist. The AI route is attached to the v2 instance. | Identify consumers and purpose of both instances before proposing migration. Verify direct web authentication and the paths web apps use to reach APIs. |
| Origin access | The AI gateway configuration enables public network access. AI services combine network rules with private endpoints. | Review effective ingress and exceptions at edge, gateway and backend. A public setting alone cannot establish actual caller reachability. |
| Team ownership | Standards split platform-owned endpoints from endpoints defined in application repositories. | Verify one real onboarding across subscriptions, including DNS, network approval, policy deployment, rollback and support ownership. |

## Drawing 2 · How access is decided

| Capability | Evidence in the snapshot | Consequence |
|---|---|---|
| Authentication | Global APIM policy validates an Entra JWT, checks the intended audience and derives a caller key. APIs can declare an alternate audience. | Review the effective policy for every operation. Computing a client identifier for limits is different from authorizing that client. |
| Authorization | The model policy accepts an endpoint role or an allowed group. The application template checks audience, delegated scope and client identity. | Confirm whether the target requires a dedicated resource registration per endpoint. Review who can grant roles in each environment. |
| Model access | The model policy enforces request, token and concurrency limits and calls the model using APIM's managed identity. | The model service authenticates the gateway. Preserve the original caller's decision in gateway telemetry. This route alone cannot demonstrate user-specific access to business data. |
| Team API | Delegated access is represented by a template and standards for application repositories. | Inspect a deployed team API for backend token validation, resource-level checks and downstream token acquisition. |
| MCP | A sample endpoint contains role checks and limits. The backend step is unfinished and the module is absent from the reviewed gateway wiring. Role discovery can operate independently of route publication. | A folder or role is insufficient evidence of a usable MCP endpoint. Verify discovery, invocation and two users with different entitlements. |
| Audit | Model diagnostics enable W3C correlation and disable body capture. The configuration also includes Application Insights and Log Analytics. | Prove the join from an edge event to a gateway decision and a backend action. Prove how an early denial is explained when no backend event should exist. |

## What is already valuable

Preserve the model API contract, caller limits, policy templates, environment separation and team ownership model while testing improvements. Use a service inventory to reconcile declared routes, entitlement assignments and observed traffic. Older assessment findings need rechecking against newer code. For example, the snapshot already includes firewall diagnostics.

## What could change this assessment

An enterprise edge outside the platform repository could satisfy much of drawing 1. A product repository could already demonstrate delegated authorization. Live routing, effective policies, permission assignments, regional recovery drills and correlated audit records would carry more weight than this static review.
