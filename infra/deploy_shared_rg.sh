#!/usr/bin/env bash
# CodeGuardian AI - deployment into ONE EXISTING, SHARED resource group where you are only
# "Contributor" (typical training subscription). Differences from infra/deploy.sh:
#   * uses the existing resource group and an existing Foundry (AIServices) resource with
#     deployments named "chat" and "embed";
#   * every resource name carries your OWNER suffix and the tag owner=<OWNER>, so nothing of
#     other users is touched (teardown_shared_rg.sh deletes only resources with your tag);
#   * no role assignments (Contributor cannot create them): data-plane keys are stored in Key
#     Vault (access-policy model) and read by the apps' managed identity; ACR is pulled with
#     its admin credentials. If Key Vault is not allowed, secrets are stored as Container App
#     secrets instead.
#
# Usage (Azure Cloud Shell, Bash):
#   OWNER=amr FOUNDRY=Amrutha-foundry RG=Clahan bash infra/deploy_shared_rg.sh 2>&1 | tee deploy.log
# Options: SEARCH_SKU=free|basic (default free, falls back to basic)  BUILD_MODE=acr|skip
#          GITHUB_DRY_RUN=true|false  GITHUB_APP_ID=..  GITHUB_APP_PRIVATE_KEY_FILE=..
set -uo pipefail

RG=${RG:-Clahan}
OWNER=${OWNER:?set OWNER to 2-5 lowercase letters/digits that identify you, e.g. OWNER=amr}
FOUNDRY=${FOUNDRY:?set FOUNDRY to your Foundry (AIServices) resource name}
CHAT_DEPLOYMENT=${CHAT_DEPLOYMENT:-chat}
EMBED_DEPLOYMENT=${EMBED_DEPLOYMENT:-embed}
SEARCH_SKU=${SEARCH_SKU:-free}
BUILD_MODE=${BUILD_MODE:-acr}
GITHUB_DRY_RUN=${GITHUB_DRY_RUN:-true}
[[ "$OWNER" =~ ^[a-z0-9]{2,5}$ ]] || { echo "OWNER must be 2-5 lowercase letters/digits"; exit 1; }

cd "$(dirname "$0")/.."
log()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '   \033[32m✔ %s\033[0m\n' "$*"; }
warn() { printf '   \033[33m! %s\033[0m\n' "$*"; }
die()  { printf '\n\033[31mERROR: %s\033[0m\n' "$*"; exit 1; }
exists() { az resource show -g "$RG" -n "$1" --resource-type "$2" -o none 2>/dev/null; }

LOC=$(az group show -n "$RG" --query location -o tsv) || die "cannot read resource group $RG"
SUBID=$(az account show --query id -o tsv)
RAND=$(echo -n "$RG$OWNER$SUBID" | sha1sum | cut -c1-5)
TAG=$(git rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M)
TAGS=(project=codeguardian "owner=$OWNER")
P="cg-$OWNER"                                   # container app name prefix
ACR="acrcg${OWNER}${RAND}"; KV="kv-cg-${OWNER}-${RAND}"; ST="stcg${OWNER}${RAND}"
SRCH="srch-cg-${OWNER}-${RAND}"; COSMOS="cosmos-cg-${OWNER}-${RAND}"
LAW="law-cg-$OWNER"; APPI="appi-cg-$OWNER"; CAE="cae-cg-$OWNER"; ID="id-cg-$OWNER"
echo "Resource group: $RG ($LOC)   owner tag: $OWNER   image tag: $TAG"

az extension add -n containerapp --upgrade -y --only-show-errors >/dev/null 2>&1
az extension add -n application-insights --upgrade -y --only-show-errors >/dev/null 2>&1

# ------------------------------------------------------------------ Foundry (existing)
log "Using existing Foundry '$FOUNDRY' (deployments: $CHAT_DEPLOYMENT, $EMBED_DEPLOYMENT)"
DEPLOYS=$(az cognitiveservices account deployment list -g "$RG" -n "$FOUNDRY" --query "[].name" -o tsv) \
  || die "Foundry $FOUNDRY not found in $RG"
grep -qx "$CHAT_DEPLOYMENT" <<<"$DEPLOYS" || die "deployment '$CHAT_DEPLOYMENT' not found in $FOUNDRY"
grep -qx "$EMBED_DEPLOYMENT" <<<"$DEPLOYS" || warn "no '$EMBED_DEPLOYMENT' deployment: RAG will use local keyword search"
AOAI_ENDPOINT=$(az cognitiveservices account show -g "$RG" -n "$FOUNDRY" \
  --query 'properties.endpoints."OpenAI Language Model Instance API"' -o tsv 2>/dev/null)
[[ -n "$AOAI_ENDPOINT" ]] || AOAI_ENDPOINT=$(az cognitiveservices account show -g "$RG" -n "$FOUNDRY" --query properties.endpoint -o tsv)
AOAI_KEY=$(az cognitiveservices account keys list -g "$RG" -n "$FOUNDRY" --query key1 -o tsv) \
  || die "cannot read Foundry keys (need Contributor on $FOUNDRY)"
ok "endpoint $AOAI_ENDPOINT"

# ------------------------------------------------------------------ monitoring
log "Log Analytics + Application Insights"
exists "$LAW" Microsoft.OperationalInsights/workspaces || \
  az monitor log-analytics workspace create -g "$RG" -n "$LAW" -l "$LOC" --tags "${TAGS[@]}" -o none || die "Log Analytics"
LAW_ID=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query customerId -o tsv)
LAW_KEY=$(az monitor log-analytics workspace get-shared-keys -g "$RG" -n "$LAW" --query primarySharedKey -o tsv)
LAW_RES=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query id -o tsv)
exists "$APPI" Microsoft.Insights/components || \
  az monitor app-insights component create -g "$RG" -a "$APPI" -l "$LOC" --workspace "$LAW_RES" --tags "${TAGS[@]}" -o none \
  || warn "App Insights not created (telemetry stays in Log Analytics console logs)"
APPI_CONN=$(az monitor app-insights component show -g "$RG" -a "$APPI" --query connectionString -o tsv 2>/dev/null || true)
ok "$LAW / $APPI"

# ------------------------------------------------------------------ data services
log "Azure AI Search ($SEARCH_SKU)"
if ! exists "$SRCH" Microsoft.Search/searchServices; then
  az search service create -g "$RG" -n "$SRCH" -l "$LOC" --sku "$SEARCH_SKU" --tags "${TAGS[@]}" -o none 2>/tmp/srch.err \
  || { warn "sku $SEARCH_SKU refused ($(head -c 160 /tmp/srch.err)); trying basic";
       az search service create -g "$RG" -n "$SRCH" -l "$LOC" --sku basic --tags "${TAGS[@]}" -o none || die "AI Search"; }
fi
SEARCH_KEY=$(az search admin-key show -g "$RG" --service-name "$SRCH" --query primaryKey -o tsv)
SEARCH_ENDPOINT="https://$SRCH.search.windows.net"
ok "$SRCH"

log "Cosmos DB (NoSQL, serverless) - takes 5-10 minutes the first time"
if ! exists "$COSMOS" Microsoft.DocumentDB/databaseAccounts; then
  az cosmosdb create -g "$RG" -n "$COSMOS" --locations regionName="$LOC" --capabilities EnableServerless \
    --default-consistency-level Session --tags "${TAGS[@]}" -o none || die "Cosmos DB"
fi
az cosmosdb sql database create -g "$RG" -a "$COSMOS" -n codeguardian -o none 2>/dev/null || true
for c in findings feedback runs overrides; do
  az cosmosdb sql container create -g "$RG" -a "$COSMOS" -d codeguardian -n "$c" -p /repo -o none 2>/dev/null || true
done
az cosmosdb sql container create -g "$RG" -a "$COSMOS" -d codeguardian -n deliveries -p /id --ttl 604800 -o none 2>/dev/null || true
COSMOS_KEY=$(az cosmosdb keys list -g "$RG" -n "$COSMOS" --query primaryMasterKey -o tsv)
COSMOS_ENDPOINT="https://$COSMOS.documents.azure.com:443/"
ok "$COSMOS"

log "Storage account (reports blob container + Azure Files shares)"
exists "$ST" Microsoft.Storage/storageAccounts || \
  az storage account create -g "$RG" -n "$ST" -l "$LOC" --sku Standard_LRS --min-tls-version TLS1_2 \
    --allow-blob-public-access false --tags "${TAGS[@]}" -o none || die "Storage"
ST_KEY=$(az storage account keys list -g "$RG" -n "$ST" --query [0].value -o tsv)
BLOB_CONN=$(az storage account show-connection-string -g "$RG" -n "$ST" --query connectionString -o tsv)
az storage container create --account-name "$ST" --account-key "$ST_KEY" -n reports -o none
az storage share-rm create -g "$RG" --storage-account "$ST" -n work --quota 20 -o none 2>/dev/null || true
az storage share-rm create -g "$RG" --storage-account "$ST" -n data --quota 5 -o none 2>/dev/null || true
ok "$ST"

# ------------------------------------------------------------------ identity + secrets
log "Managed identity and Key Vault (access-policy model, no role assignment needed)"
exists "$ID" Microsoft.ManagedIdentity/userAssignedIdentities || \
  az identity create -g "$RG" -n "$ID" --tags "${TAGS[@]}" -o none || die "managed identity"
ID_RES=$(az identity show -g "$RG" -n "$ID" --query id -o tsv)
ID_PRINCIPAL=$(az identity show -g "$RG" -n "$ID" --query principalId -o tsv)
ID_CLIENT=$(az identity show -g "$RG" -n "$ID" --query clientId -o tsv)
ME=$(az ad signed-in-user show --query id -o tsv 2>/dev/null || true)

SECRET_MODE=keyvault
if ! exists "$KV" Microsoft.KeyVault/vaults; then
  az keyvault create -g "$RG" -n "$KV" -l "$LOC" --enable-rbac-authorization false --tags "${TAGS[@]}" -o none 2>/tmp/kv.err \
  || az keyvault recover -n "$KV" -o none 2>/dev/null \
  || { warn "Key Vault not allowed ($(head -c 160 /tmp/kv.err)); secrets will be stored as Container App secrets";
       SECRET_MODE=inline; }
fi
if [[ "$SECRET_MODE" == keyvault ]]; then
  [[ -n "$ME" ]] && az keyvault set-policy -n "$KV" --object-id "$ME" --secret-permissions get list set delete -o none 2>/dev/null
  az keyvault set-policy -n "$KV" --object-id "$ID_PRINCIPAL" --secret-permissions get list -o none \
    || { warn "cannot set Key Vault access policy; using Container App secrets"; SECRET_MODE=inline; }
fi
KV_URI="https://$KV.vault.azure.net"

declare -A SECRET_VALUES
getset() {  # name generated-default -> keeps an existing Key Vault value
  local name=$1 val=$2 existing=""
  if [[ "$SECRET_MODE" == keyvault ]]; then
    existing=$(az keyvault secret show --vault-name "$KV" -n "$name" --query value -o tsv 2>/dev/null || true)
    if [[ -n "$existing" && "$3" == keep ]]; then val=$existing; else
      az keyvault secret set --vault-name "$KV" -n "$name" --value "$val" -o none || die "Key Vault secret $name"; fi
  fi
  SECRET_VALUES[$name]=$val
}
getset a2a-shared-secret "$(openssl rand -hex 32)" keep
getset webhook-secret "${WEBHOOK_SECRET:-$(openssl rand -hex 32)}" keep
getset orchestrator-api-key "$(openssl rand -hex 24)" keep
if [[ -n "${GITHUB_APP_PRIVATE_KEY_FILE:-}" ]]; then getset github-private-key "$(cat "$GITHUB_APP_PRIVATE_KEY_FILE")" replace
else getset github-private-key "not-configured" keep; fi
getset aoai-api-key "$AOAI_KEY" replace
getset search-api-key "$SEARCH_KEY" replace
getset cosmos-key "$COSMOS_KEY" replace
getset blob-connection-string "$BLOB_CONN" replace
ok "secrets stored ($SECRET_MODE)"

# ------------------------------------------------------------------ registry + images
log "Container Registry (admin credentials, no AcrPull role needed)"
exists "$ACR" Microsoft.ContainerRegistry/registries || \
  az acr create -g "$RG" -n "$ACR" --sku Basic --admin-enabled true --tags "${TAGS[@]}" -o none || die "ACR"
az acr update -n "$ACR" --admin-enabled true -o none
ACR_USER=$(az acr credential show -n "$ACR" --query username -o tsv)
ACR_PASS=$(az acr credential show -n "$ACR" --query "passwords[0].value" -o tsv)
IMAGES=(orchestrator:services/orchestrator/Dockerfile scanner-agent:services/scanner_agent/Dockerfile
        validator-agent:services/validator_agent/Dockerfile report-agent:services/report_agent/Dockerfile
        report-validator-agent:services/report_validator_agent/Dockerfile pr-gate-agent:services/pr_gate_agent/Dockerfile
        repo-mcp:mcp_servers/repo_mcp/Dockerfile analysis-mcp:mcp_servers/analysis_mcp/Dockerfile
        github-mcp:mcp_servers/github_mcp/Dockerfile)
if [[ "$BUILD_MODE" == acr ]]; then
  log "Building 9 images with ACR Tasks (tag $TAG) - about 10-15 minutes"
  for entry in "${IMAGES[@]}"; do
    img=${entry%%:*}; df=${entry#*:}
    az acr build -r "$ACR" -t "$img:$TAG" -t "$img:latest" -f "$df" . -o none --no-logs \
      || die "ACR Tasks build failed for $img. If ACR Tasks are blocked in your subscription, push the images
from your PC with infra/push_images.ps1 (ACR=$ACR, user=$ACR_USER) and re-run with BUILD_MODE=skip TAG_OVERRIDE=latest"
    ok "$img"
  done
else
  TAG=${TAG_OVERRIDE:-latest}
  warn "BUILD_MODE=skip: expecting images $ACR.azurecr.io/<name>:$TAG to exist already"
fi

# ------------------------------------------------------------------ container apps
log "Container Apps environment $CAE"
if ! exists "$CAE" Microsoft.App/managedEnvironments; then
  az containerapp env create -g "$RG" -n "$CAE" -l "$LOC" --logs-workspace-id "$LAW_ID" --logs-workspace-key "$LAW_KEY" \
    --tags "${TAGS[@]}" -o none || die "Container Apps environment (is the Microsoft.App provider registered? ask your trainer)"
fi
az containerapp env storage set -g "$RG" -n "$CAE" --storage-name work --azure-file-account-name "$ST" \
  --azure-file-account-key "$ST_KEY" --azure-file-share-name work --access-mode ReadWrite -o none
az containerapp env storage set -g "$RG" -n "$CAE" --storage-name data --azure-file-account-name "$ST" \
  --azure-file-account-key "$ST_KEY" --azure-file-share-name data --access-mode ReadWrite -o none
ENV_ID=$(az containerapp env show -g "$RG" -n "$CAE" --query id -o tsv)

SECRETS="
    - {name: acr-password, value: \"$ACR_PASS\"}"
for s in a2a-shared-secret webhook-secret orchestrator-api-key github-private-key aoai-api-key search-api-key cosmos-key blob-connection-string; do
  if [[ "$SECRET_MODE" == keyvault ]]; then
    SECRETS+="
    - {name: $s, keyVaultUrl: \"$KV_URI/secrets/$s\", identity: \"$ID_RES\"}"
  else
    v=${SECRET_VALUES[$s]//\\/\\\\}; v=${v//\"/\\\"}; v=${v//$'\n'/\\n}
    SECRETS+="
    - {name: $s, value: \"$v\"}"
  fi
done
COMMON_ENV="
      - {name: AZURE_CLIENT_ID, value: \"$ID_CLIENT\"}
      - {name: AOAI_ENDPOINT, value: \"$AOAI_ENDPOINT\"}
      - {name: CHAT_DEPLOYMENT, value: \"$CHAT_DEPLOYMENT\"}
      - {name: EMBED_DEPLOYMENT, value: \"$EMBED_DEPLOYMENT\"}
      - {name: SEARCH_ENDPOINT, value: \"$SEARCH_ENDPOINT\"}
      - {name: SEARCH_INDEX, value: cg-knowledge}
      - {name: COSMOS_ENDPOINT, value: \"$COSMOS_ENDPOINT\"}
      - {name: COSMOS_DB, value: codeguardian}
      - {name: BLOB_ACCOUNT_URL, value: \"https://$ST.blob.core.windows.net\"}
      - {name: REPORT_CONTAINER, value: reports}
      - {name: APPLICATIONINSIGHTS_CONNECTION_STRING, value: \"$APPI_CONN\"}
      - {name: REPO_MCP_URL, value: \"http://$P-repo-mcp/mcp\"}
      - {name: ANALYSIS_MCP_URL, value: \"http://$P-analysis-mcp/mcp\"}
      - {name: GITHUB_MCP_URL, value: \"http://$P-github-mcp/mcp\"}
      - {name: SCANNER_A2A_URL, value: \"http://$P-scanner-agent\"}
      - {name: VALIDATOR_A2A_URL, value: \"http://$P-validator-agent\"}
      - {name: REPORT_A2A_URL, value: \"http://$P-report-agent\"}
      - {name: REPORT_VALIDATOR_A2A_URL, value: \"http://$P-report-validator-agent\"}
      - {name: PRGATE_A2A_URL, value: \"http://$P-pr-gate-agent\"}
      - {name: CG_ALLOW_LOCAL_REPOS, value: \"false\"}
      - {name: CG_DATA_DIR, value: /tmp/cgdata}
      - {name: AUTO_INGEST, value: \"true\"}
      - {name: GITHUB_APP_ID, value: \"${GITHUB_APP_ID:-}\"}
      - {name: GITHUB_DRY_RUN, value: \"$GITHUB_DRY_RUN\"}
      - {name: FOUNDRY_PROJECT_ENDPOINT, value: \"${FOUNDRY_PROJECT_ENDPOINT:-}\"}
      - {name: FOUNDRY_AGENT_ID, value: \"${FOUNDRY_AGENT_ID:-}\"}
      - {name: A2A_SHARED_SECRET, secretRef: a2a-shared-secret}
      - {name: WEBHOOK_SECRET, secretRef: webhook-secret}
      - {name: ORCHESTRATOR_API_KEY, secretRef: orchestrator-api-key}
      - {name: GITHUB_PRIVATE_KEY, secretRef: github-private-key}
      - {name: AOAI_API_KEY, secretRef: aoai-api-key}
      - {name: SEARCH_API_KEY, secretRef: search-api-key}
      - {name: COSMOS_KEY, secretRef: cosmos-key}
      - {name: BLOB_CONNECTION_STRING, secretRef: blob-connection-string}"

deploy_app() {  # short-name image external cpu memory [volumes name:path,...]
  local name="$P-$1" image=$2 external=$3 cpu=$4 mem=$5 vols=${6:-} mounts="" volumes=""
  if [[ -n "$vols" ]]; then
    mounts="      volumeMounts:"; volumes="    volumes:"
    IFS=',' read -ra arr <<< "$vols"
    for v in "${arr[@]}"; do
      mounts+="
      - {volumeName: ${v%%:*}, mountPath: ${v#*:}}"
      volumes+="
    - {name: ${v%%:*}, storageType: AzureFile, storageName: ${v%%:*}}"
    done
  fi
  local f; f=$(mktemp /tmp/cg-XXXX.yaml)
  cat > "$f" <<YAML
location: $LOC
tags: {project: codeguardian, owner: $OWNER}
identity:
  type: UserAssigned
  userAssignedIdentities:
    "$ID_RES": {}
properties:
  managedEnvironmentId: $ENV_ID
  configuration:
    activeRevisionsMode: Single
    ingress: {external: $external, targetPort: 8000, transport: auto, allowInsecure: false}
    registries:
    - {server: $ACR.azurecr.io, username: $ACR_USER, passwordSecretRef: acr-password}
    secrets:$SECRETS
  template:
    containers:
    - name: $1
      image: $ACR.azurecr.io/$image:$TAG
      resources: {cpu: $cpu, memory: $mem}
      env:$COMMON_ENV
$mounts
      probes:
      - {type: Liveness, httpGet: {path: /health, port: 8000}, periodSeconds: 30, initialDelaySeconds: 20}
    scale:
      minReplicas: 1
      maxReplicas: 3
      rules:
      - {name: http-concurrency, http: {metadata: {concurrentRequests: "20"}}}
$volumes
YAML
  if az containerapp show -g "$RG" -n "$name" -o none 2>/dev/null; then
    az containerapp update -g "$RG" -n "$name" --yaml "$f" -o none; local rc=$?
  else
    az containerapp create -g "$RG" -n "$name" --yaml "$f" -o none; local rc=$?
  fi
  shred -u "$f" 2>/dev/null || rm -f "$f"   # the file may contain secret values
  [[ $rc -eq 0 ]] || die "deploying $name failed (see message above)"
  ok "$name (external=$external)"
}

log "Deploying 9 Container Apps (only the orchestrator is public)"
deploy_app repo-mcp repo-mcp false 0.5 1Gi "work:/work"
deploy_app analysis-mcp analysis-mcp false 1.0 2Gi "work:/work"
deploy_app github-mcp github-mcp false 0.25 0.5Gi
deploy_app scanner-agent scanner-agent false 0.5 1Gi
deploy_app validator-agent validator-agent false 0.5 1Gi
deploy_app report-agent report-agent false 0.5 1Gi
deploy_app report-validator-agent report-validator-agent false 0.5 1Gi
deploy_app pr-gate-agent pr-gate-agent false 0.25 0.5Gi
deploy_app orchestrator orchestrator true 0.5 1Gi "data:/data"

FQDN=$(az containerapp show -g "$RG" -n "$P-orchestrator" --query properties.configuration.ingress.fqdn -o tsv)
az containerapp update -g "$RG" -n "$P-orchestrator" --set-env-vars "PUBLIC_BASE_URL=https://$FQDN" -o none

cat <<DONE

==================================================================================
 CodeGuardian AI deployed into $RG (owner tag: $OWNER, secrets: $SECRET_MODE)
   Orchestrator : https://$FQDN
   Health       : curl https://$FQDN/health
   Webhook URL  : https://$FQDN/webhooks/github
DONE
if [[ "$SECRET_MODE" == keyvault ]]; then cat <<DONE
   API key      : az keyvault secret show --vault-name $KV -n orchestrator-api-key --query value -o tsv
   Webhook key  : az keyvault secret show --vault-name $KV -n webhook-secret --query value -o tsv
DONE
else cat <<DONE
   API key      : ${SECRET_VALUES[orchestrator-api-key]}
   Webhook key  : ${SECRET_VALUES[webhook-secret]}
   (save both now: they are regenerated if you re-run without Key Vault)
DONE
fi
cat <<DONE
 The knowledge base is loaded into $SRCH automatically on the orchestrator's first start.
 Remove only your resources later with:  OWNER=$OWNER RG=$RG bash infra/teardown_shared_rg.sh
==================================================================================
DONE
