#!/usr/bin/env bash
# Rehearse the endpoint manifest against the pinned AzureAD version with mocks.
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
examples="$repo_root/examples/platform-migration"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT

cp -- "$examples/rehearsal/main.tf" "$examples/rehearsal/role-wiring.tftest.hcl" "$scratch/"
cp -- "$examples/add-gw-app-roles.tf.example" "$scratch/roles.tf"
cp -- "$examples/gateway-app-roles-output.tf.example" "$scratch/outputs.tf"

terraform -chdir="$scratch" init -backend=false -input=false "$@"
terraform -chdir="$scratch" test -var-file="$examples/gateway-endpoint-manifest.example.json"
