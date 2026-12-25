#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

roots=(
  infra/identity
  infra/identity/federation
  infra/lab/api-center
  infra/lab/bootstrap
  infra/lab/network
  infra/lab/protected
  infra/lab/runtime
  infra/lab/transport
  infra/modules/api-center
  infra/modules/api-center-portal-identity
  infra/modules/api-center-source
  infra/modules/apim-workspace-pilot
  infra/modules/apim-catalog-reader
  infra/modules/catalog-deployment
  infra/modules/edge
  infra/modules/egress-canary
  infra/modules/http-api
  infra/modules/lab-budget
  infra/modules/log-retention
  infra/modules/regional-diagnostics
  infra/modules/web-edge
  infra/security
  infra/security/defender-cloud
)

for root in "${roots[@]}"; do
  terraform -chdir="$root" init -backend=false -input=false -lockfile=readonly -no-color
  terraform -chdir="$root" test -no-color
done
