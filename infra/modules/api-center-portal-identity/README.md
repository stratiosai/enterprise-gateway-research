# API Center portal identity and access proof

![Numbered Entra sign-in, API Center browsing and direct APIM calls with browser outcomes and receipt JSON](../../../diagrams/milestones/M03.13-api-center-portal-access.png)

The Entra custodian uses this isolated Terraform root to create a single-tenant browser SPA and its enterprise application. AzAPI reads the existing center's region. Terraform derives one exact SPA redirect from the center name and region. The browser origin omits the trailing slash and the registered root redirect includes it. The plan creates no client secret, desktop redirect, runtime permission or catalog reader grant. [Microsoft portal setup](https://learn.microsoft.com/en-us/azure/api-center/set-up-api-center-portal#configure-access-to-the-api-center-portal) · [Microsoft Entra redirect requirements](https://learn.microsoft.com/en-us/entra/identity-platform/reply-url)

## Configure and prove access

1. Run `terraform test` in this directory to rehearse without Azure. For live planning, use the approved Entra and Azure provider contexts. Supply the exact `tenant_id`, `center_id` and authorized app owner IDs. If a suitable dedicated registration already exists, have the custodian review and import its app object and service principal before planning. Keep production and test origins in different registrations.
2. The custodian reviews the application's requested permissions during the first sign-in under the tenant's consent policy. The portal owner configures Entra access with the recorded client ID in **Consumption → Portal settings → Access**, then saves and publishes. The repository has no reviewed ARM automation for publishing the hosted portal access settings. Save the settings and the exact app registration readback in the private change record. [Portal configuration and publishing](https://learn.microsoft.com/en-us/azure/api-center/set-up-api-center-portal)
3. Use the [catalog foundation reader group assignment](../api-center/README.md) to assign **Azure API Center Data Reader** to the approved group at exactly the center scope. This role includes definition export. Keep raw inventory or sensitive definitions behind a separate approved audience. The runtime grant belongs with the API permission owner. [API Center Data Reader definition](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/integration#azure-api-center-data-reader)
4. Open fresh browser sessions for the four cases below. Count matches for the approved deployment. For the anonymous and excluded cases, confirm that the protected asset, URL and definition are unavailable. An anonymous browser can load the public sign-in page. [Portal sign-in behavior](https://learn.microsoft.com/en-us/azure/api-center/set-up-api-center-portal#enable-sign-in-to-portal-by-microsoft-entra-users-and-groups)
5. Save the independent browser, role and settings observations. Use the separate [catalog runtime journey](../../lab/api-center/README.md#review-reader-discovery-and-invocation-together) for the catalog-only denial and authorized read. For the portal matrix, supply the designated invoker as `authorized_invoker_id` in the discovery projection. Bind the authorized APIM evidence to that distinct invoker and bind the denial to the original catalog reader. The older same-reader upgrade rehearsal remains supported.

| Browser case | Catalog | Runtime check |
| --- | --- | --- |
| Anonymous | Sign-in required and no protected metadata | Outside this browser case |
| Signed-in excluded subject | Access refused and no protected metadata | Outside this browser case |
| Catalog reader | Exact approved asset visible | HTTP 403 and zero backend calls |
| Separately authorized invoker | Exact approved asset visible | HTTP 200 and one backend result |

## Reverify the evidence without Azure

Use three digest-pinned private JSON projections. The binding identifies the run, tenant, center, location, portal client, reader group, exact deployment and runtime URL, and the distinct subject IDs for `excluded`, `catalog_reader` and `invoker`. The packet binds that digest to the Entra application readback, published portal settings, scoped reader assignment and four browser cases with source references and observation times. The third input is the separate verified runtime journey receipt. The [fixture](../../../tests/test_catalog_portal_review.py) shows the format.

```sh
umask 077
python3 scripts/catalog_portal_review.py \
  --binding "$PRIVATE_PORTAL_BINDING" --reviewed-binding-sha256 "$BINDING_SHA" \
  --packet "$PRIVATE_PORTAL_PACKET" --reviewed-packet-sha256 "$PACKET_SHA" \
  --journey "$PRIVATE_JOURNEY_RECEIPT" --reviewed-journey-sha256 "$JOURNEY_SHA" \
  --out "$PRIVATE_PORTAL_REVIEW"
```

The command binds the two runtime decisions to the reviewed browser observations, subjects, exact deployment and endpoint. It checks consistency of private projections. It does not fetch or authenticate the underlying browser artifacts. Fixture results cannot close the live gate. Retain the owner approvals, and after the live proof, revoke temporary catalog and API grants and remove any run-owned app or enterprise application through its own state.
