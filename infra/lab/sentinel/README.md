# Disposable Sentinel configuration proof

This East US fixture creates a pay-as-you-go Log Analytics workspace, onboards that workspace to Sentinel, and creates a disabled analytics rule that can never match. Public log ingestion and shared-key authentication are disabled. No data connector or diagnostic source is deployed. The default retention is 30 days and the quota is 0.1 GB per day. The fixture verifies ARM configuration. It leaves the protected APIM event, incident creation and Defender portal validation to the separate [live incident rehearsal](../../security/README.md).

After the reviewed [budget foundation](../../../plans.md#b0-plan-and-verify-the-azure-budget-foundation) is active with both alerts, bind a paid retail estimate and apply a reviewed plan. Use an East US disposable group with a lease of at most two hours. The reservation prices two daily quota periods using both paid rates with a 25% allowance. Expected ingestion is zero. The reserve does not depend on Sentinel's applicable free benefit.

```sh
python3 scripts/sentinel_fixture.py quote --run "$RUN"
python3 scripts/protected_stage.py plan --run "$RUN" --stage sentinel-fixture
python3 scripts/protected_stage.py apply --run "$RUN" --stage sentinel-fixture --plan-sha256 "$REVIEWED_SHA256"
python3 scripts/sentinel_fixture.py verify --run "$RUN"
python3 scripts/protected_stage.py cleanup --run "$RUN"
```

Verification reads workspace region, SKU, retention, quota and ingestion setting, the exact onboarding state and disabled rule, and the empty connector list. Keep the receipt in the private run directory. Cleanup uses the same Azure account and verifies each Azure resource ID before applying the destroy plan. Verify resource-group absence independently after cleanup. Use existing operator app and connector approvals for the real incident test.

[Sentinel pricing and metering](https://learn.microsoft.com/azure/sentinel/billing) · [Sentinel workspace requirements](https://learn.microsoft.com/en-us/azure/sentinel/prerequisites)
