#!/usr/bin/env bash
# Create or update the policy definitions and the baseline initiative at a
# management group. Prints the az commands by default. Pass --apply to run them.
#
#   bash scripts/deploy-policies.sh --management-group example-landingzones
#   bash scripts/deploy-policies.sh --management-group example-landingzones --apply
#
# Needs az and jq, and Resource Policy Contributor on the management group.
# Assigning the initiative is a separate, reviewed step (see docs/01).
set -euo pipefail
cd "$(dirname "$0")/.."

mg=""
apply=0
while [ $# -gt 0 ]; do
  case "$1" in
    --management-group) mg="$2"; shift 2 ;;
    --apply) apply=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$mg" ] || { echo "--management-group is required" >&2; exit 2; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

run() {
  if [ "$apply" -eq 1 ]; then
    "$@"
  else
    printf '%q ' "$@"
    printf '\n'
  fi
}

for file in policies/definitions/*.json; do
  name=$(jq -r '.name' "$file")
  jq '.properties.policyRule' "$file" > "$tmp/$name.rules.json"
  jq '.properties.parameters' "$file" > "$tmp/$name.params.json"
  run az policy definition create \
    --name "$name" \
    --management-group "$mg" \
    --display-name "$(jq -r '.properties.displayName' "$file")" \
    --description "$(jq -r '.properties.description' "$file")" \
    --mode "$(jq -r '.properties.mode' "$file")" \
    --metadata "category=$(jq -r '.properties.metadata.category' "$file")" \
    --rules "$tmp/$name.rules.json" \
    --params "$tmp/$name.params.json" \
    --output none
done

init=policies/initiative/protector47-azure-baseline.json
jq --arg mg "$mg" '.properties.policyDefinitions
  | map(.policyDefinitionId |= sub("\\{managementGroupId\\}"; $mg))' "$init" > "$tmp/initiative.definitions.json"
jq '.properties.parameters' "$init" > "$tmp/initiative.params.json"
run az policy set-definition create \
  --name "$(jq -r '.name' "$init")" \
  --management-group "$mg" \
  --display-name "$(jq -r '.properties.displayName' "$init")" \
  --description "$(jq -r '.properties.description' "$init")" \
  --definitions "$tmp/initiative.definitions.json" \
  --params "$tmp/initiative.params.json" \
  --output none

if [ "$apply" -eq 0 ]; then
  echo "# Dry run. Temporary files are removed on exit, so rerun with --apply to create." >&2
fi
