#!/usr/bin/env bash
# Phase 14: stop cost after the demo. Either scale apps to zero or delete everything.
set -euo pipefail
RG=${RG:-rg-codeguardian-dev}
if [[ "${1:-}" == "--delete" ]]; then
  az group delete -n "$RG" --yes --no-wait && echo "deleting $RG"
else
  for app in $(az containerapp list -g "$RG" --query "[].name" -o tsv); do
    az containerapp update -g "$RG" -n "$app" --min-replicas 0 -o none && echo "scaled $app to zero"
  done
fi
