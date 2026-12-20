# Disposable Entra registrations for protected-read

This Terraform root provisions three new single-tenant registrations for one lab run. Records exposes the v2 delegated scope `Records.Read`. Catalog exposes `Catalog.Invoke` and requests the Records scope. The loopback public client requests only the Catalog scope. The registered loopback URI is `http://localhost`. MSAL uses a temporary port and authorization code with PKCE for interactive sign-in.

The owner supplies the two test-user object IDs as `subjects = { A = "...", B = "..." }` in private Terraform inputs, along with `tenant_id` and the same `eg-...` run alias used for the disposable Azure group. The root looks up each user's live status, requires enabled members, and assigns both the same user role on each API. Grants are per principal at both hops. As designed, these users receive no Azure subscription role and are not provisioned or licensed by this root. Only the Records configuration gives A access to R.

1. Verify the Azure CLI currently targets the intended lab tenant and has the required directory roles for new applications, service principals, user role assignments and delegated permission grants. Use an independent private copy or state location for each run. Do not use a shared or corporate state backend.
2. Initialize with the checked-in lock. Save a plan and review the tenant, run alias, registered redirect, both approved subjects, dedicated new applications and the two exact scopes. A clean plan should create only isolated objects and read the two existing users. Use the saved reviewed plan to apply. If an assignment or grant fails part way, preserve state and use a new reviewed plan to recover.
3. Store `terraform output -json protected_route` in a private file and add the two approved `subjects` fields from the reviewed inputs. Use `scripts/protected_login.py --config ... --as-subject A` and repeat for B (with the service dependencies installed). Each browser sign-in validates a live Catalog token's signature, audience, authorized client, scope and expected subject before reporting success. The command reports only the test label and success. Keep each issued access token in memory.
4. Provision a short-lived private Catalog confidential credential through the app owner or approved credential broker after reviewing the configured application object ID. Put the credential in the runtime secret store. Record the credential's identifier and expiration without storing its value in Terraform outputs, plan or Git. Records has no confidential client secret of its own in this scenario.
5. After the live proof, remove the Catalog credential and destroy this run's directory state from a reviewed destroy plan. Check that the three application and service-principal IDs and their delegated grants are absent. Preserve a redacted receipt. The two preexisting users remain untouched.

The [mocked Terraform cases](tests/delegation.tftest.hcl) verify equal per-user grants and refusal of the same user in both roles. Platform behavior still needs a live Entra run. The separate public Hugging Face replay uses Reader/Analyst on its own resource and clients.

## Provision optional disposable A/B members

Use this only in the approved lab tenant. Use the regular identity input file when the tenant owner has already supplied two test users. For a new lab alias, plan the budget foundation first to establish the tenant, subscription and lease. No gateway deployment is needed to create the test members and prove delegated sign-in.

```sh
python3 scripts/protected_subjects.py create --run "$RUN"
```

The script uses the authenticated Azure CLI administrator in the verified tenant. It creates two run-owned, unlicensed members in the initial managed Entra domain. It requires password change at sign-in and uses the existing Entra authentication policies. The private run directory contains separate starter credential files and `subjects/identity-inputs.json`. Use that input to plan and apply the existing identity stage. The credentials are supplied to the human testers through the private run directory. Use the local browser for authentication and any required MFA.

After applying the identity stage, run the independent Graph readback and the two existing browser sign-in checks before committing to billable APIM time.

```sh
python3 scripts/protected_subjects.py verify --run "$RUN"
```

The Graph readback writes a private `subjects/login-config.json` from the verified Terraform outputs and exact subjects. Use it for both browser checks.

```sh
for subject in A B; do
  python3 scripts/protected_login.py --config ".local/scenarios/$RUN/subjects/login-config.json" \
    --as-subject "$subject" --timeout-seconds 600 || exit $?
done
```

The readback requires separate user app-role assignments for Catalog and Records and exact per-user scope grants at both hops. It refuses tenant-wide consent and validates that the two temporary members still have no licenses. The protected-read runner verifies deletion of its run-owned users after Azure teardown. If you use staged deployment or stop at the preflight, tear down the identity stage and then run `python3 scripts/protected_subjects.py cleanup --run "$RUN"`. Teardown confirms both users are absent from the active directory and removes the local starter credential files. [Microsoft Graph user creation](https://learn.microsoft.com/en-us/graph/api/user-post-users?view=graph-rest-1.0)
