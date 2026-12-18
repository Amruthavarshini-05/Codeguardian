#!/usr/bin/env bash
# Removes ONLY the resources tagged owner=<OWNER> (created by deploy_shared_rg.sh) from a shared
# resource group. Other users' resources and the group itself are never touched.
#   OWNER=amr RG=Clahan bash infra/teardown_shared_rg.sh            # list, ask, then delete
#   OWNER=amr RG=Clahan bash infra/teardown_shared_rg.sh --scale-to-zero   # keep, stop cost of apps
set -uo pipefail
RG=${RG:-Clahan}
OWNER=${OWNER:?set OWNER (the same value used for deploy)}
mine() { az resource list -g "$RG" --tag "owner=$OWNER" --query "[?tags.project=='codeguardian'].[id, type, name]" -o tsv; }

if [[ "${1:-}" == "--scale-to-zero" ]]; then
  for app in $(az containerapp list -g "$RG" --query "[?tags.owner=='$OWNER'].name" -o tsv); do
    az containerapp update -g "$RG" -n "$app" --min-replicas 0 -o none && echo "scaled $app to zero"
  done
  exit 0
fi

echo "Resources in $RG tagged owner=$OWNER, project=codeguardian:"
mine | awk -F'\t' '{print "  - " $3 "  (" $2 ")"}'
[[ -z "$(mine)" ]] && { echo "nothing to delete"; exit 0; }
read -r -p "Delete ALL of the above? Type the owner tag '$OWNER' to confirm: " answer
[[ "$answer" == "$OWNER" ]] || { echo "cancelled"; exit 1; }

# container apps first, then the environment, then everything else
for pass in "Microsoft.App/containerApps" "Microsoft.App/managedEnvironments" ""; do
  mine | while IFS=$'\t' read -r id type name; do
    if [[ -z "$pass" || "$type" == "$pass" ]]; then
      echo "deleting $name ($type)"; az resource delete --ids "$id" -o none 2>/dev/null || echo "  (retry later: $name)"
    fi
  done
done
echo "Done. Key Vault is soft-deleted and kept for 90 days; re-deploying with the same OWNER recovers it."
