#!/usr/bin/env bash
# deploy-sentinel.sh — deploy Microsoft Sentinel analytics rules from rules/*.json
#
# The Sentinel twin of PurpleLoop's Wazuh deploy.sh: detections live as code in
# Git, and this script pushes each one to the workspace via the Sentinel REST API.
# Re-running updates rules in place (the rule ID is derived from the filename),
# so this is safe to run from CI.
#
# Usage:
#   export SUB="<azure subscription id>"
#   export RG="rg-sentinel-lab"
#   export WS="law-sentinel-lab"
#   ./deploy-sentinel.sh
#
# Requires: az CLI, logged in to the lab tenant (az login / Azure Cloud Shell).

set -euo pipefail

: "${SUB:?set SUB to your Azure subscription id}"
: "${RG:?set RG to the resource group holding the workspace}"
: "${WS:?set WS to the Log Analytics workspace name}"

API="2023-11-01"
HERE="$(cd "$(dirname "$0")" && pwd)"
BASE="https://management.azure.com/subscriptions/${SUB}/resourceGroups/${RG}/providers/Microsoft.OperationalInsights/workspaces/${WS}/providers/Microsoft.SecurityInsights/alertRules"

shopt -s nullglob
rules=("${HERE}"/rules/*.json)
if [ ${#rules[@]} -eq 0 ]; then
  echo "No rules found in ${HERE}/rules/"; exit 1
fi

for f in "${rules[@]}"; do
  name="$(basename "$f" .json)"
  # Deterministic GUID from the filename so re-deploys update the same rule
  # instead of creating duplicates.
  rule_id="$(python3 -c "import uuid,sys;print(uuid.uuid5(uuid.NAMESPACE_DNS, sys.argv[1]))" "$name")"
  echo "Deploying ${name} -> ${rule_id}"
  az rest --method put \
    --url "${BASE}/${rule_id}?api-version=${API}" \
    --body @"$f" >/dev/null
done

echo
echo "Deployed. Rules now live in ${WS}:"
az rest --method get --url "${BASE}?api-version=${API}" \
  --query "value[].properties.displayName" -o tsv
