#!/usr/bin/env bash
# CodeGuardian AI - repeatable Azure deployment (Phases 1 and 12).
#
#   az login && az account set -s <subscription>
#   export CHAT_MODEL=<model> CHAT_VERSION=<version> EMBED_MODEL=<embedding-model> EMBED_VERSION=<version>
#   bash infra/deploy.sh                 # everything into rg-codeguardian-dev
#   RG=rg-codeguardian-test bash infra/deploy.sh   # same thing in a new resource group
#
# Creates: ACR, Log Analytics, App Insights, Container Apps environment, Azure OpenAI (+ chat and
# embedding deployments), AI Search, Cosmos DB (NoSQL), Storage (reports blob + Azure Files),
# Key Vault (RBAC), one user-assigned managed identity with least-privilege roles, then builds
# every image with ACR Tasks (tagged with the git commit) and deploys 9 Container Apps:
# the orchestrator with EXTERNAL ingress, all agents and MCP servers with INTERNAL ingress only.
# No secret is stored in code or images: apps read Key Vault references via managed identity.
set -euo pipefail

RG=${RG:-rg-codeguardian-dev}
LOC=${LOC:-centralindia}
AOAI_LOC=${AOAI_LOC:-$LOC}               # pick a region where your model quota exists
SUF=${SUF:-$(echo -n "$RG$(az account show --query id -o tsv)" | sha1sum | cut -c1-6)}
CHAT_MODEL=${CHAT_MODEL:?set CHAT_MODEL to the chat model name available in your quota}
CHAT_VERSION=${CHAT_VERSION:?set CHAT_VERSION}
EMBED_MODEL=${EMBED_MODEL:?set EMBED_MODEL to the embedding model name}
EMBED_VERSION=${EMBED_VERSION:?set EMBED_VERSION}
CHAT_CAPACITY=${CHAT_CAPACITY:-30}
BUDGET_AMOUNT=${BUDGET_AMOUNT:-100}
TAG=$(git rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M)

ACR=acrcodeguard$SUF; LAW=law-codeguardian; APPI=appi-codeguardian; CAE=cae-codeguardian
AOAI=aoai-codeguard$SUF; SRCH=srch-codeguard$SUF; COSMOS=cosmos-codeguard$SUF; ST=stcodeguard$SUF
KV=kv-codeguard$SUF; ID=id-codeguard
cd "$(dirname "$0")/.."
log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }

az extension add -n containerapp --upgrade -y >/dev/null
az extension add -n application-insights --upgrade -y >/dev/null
for ns in Microsoft.App Microsoft.OperationalInsights Microsoft.CognitiveServices Microsoft.Search \
          Microsoft.DocumentDB Microsoft.KeyVault Microsoft.ContainerRegistry; do
  az provider register -n "$ns" >/dev/null
done

# ------------------------------------------------------------------ Phase 1: foundation
log "Resource group $RG ($LOC)"
az group create -n "$RG" -l "$LOC" -o none

log "Container Registry, Log Analytics, Application Insights, Container Apps environment"
az acr create -g "$RG" -n "$ACR" --sku Basic -o none
az monitor log-analytics workspace create -g "$RG" -n "$LAW" -l "$LOC" -o none
LAW_ID=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query customerId -o tsv)
LAW_KEY=$(az monitor log-analytics workspace get-shared-keys -g "$RG" -n "$LAW" --query primarySharedKey -o tsv)
LAW_RES=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query id -o tsv)
az monitor app-insights component create -g "$RG" -a "$APPI" -l "$LOC" --workspace "$LAW_RES" -o none
APPI_CONN=$(az monitor app-insights component show -g "$RG" -a "$APPI" --query connectionString -o tsv)
az containerapp env create -g "$RG" -n "$CAE" -l "$LOC" --logs-workspace-id "$LAW_ID" --logs-workspace-key "$LAW_KEY" -o none

log "Azure OpenAI + deployments (chat='chat', embedding='embed')"
az cognitiveservices account create -g "$RG" -n "$AOAI" -l "$AOAI_LOC" --kind OpenAI --sku S0 \
  --custom-domain "$AOAI" --yes -o none
az cognitiveservices account deployment create -g "$RG" -n "$AOAI" --deployment-name chat \
  --model-name "$CHAT_MODEL" --model-version "$CHAT_VERSION" --model-format OpenAI \
  --sku-name Standard --sku-capacity "$CHAT_CAPACITY" -o none
az cognitiveservices account deployment create -g "$RG" -n "$AOAI" --deployment-name embed \
  --model-name "$EMBED_MODEL" --model-version "$EMBED_VERSION" --model-format OpenAI \
  --sku-name Standard --sku-capacity 30 -o none
AOAI_ENDPOINT=$(az cognitiveservices account show -g "$RG" -n "$AOAI" --query properties.endpoint -o tsv)

log "AI Search (Entra ID auth enabled), Cosmos DB (NoSQL), Storage"
az search service create -g "$RG" -n "$SRCH" --sku basic -l "$LOC" -o none
az search service update -g "$RG" -n "$SRCH" --auth-options aadOrApiKey --aad-auth-failure-mode http401WithBearerChallenge -o none
az cosmosdb create -g "$RG" -n "$COSMOS" --locations regionName="$LOC" --default-consistency-level Session -o none
az cosmosdb sql database create -g "$RG" -a "$COSMOS" -n codeguardian -o none
for c in findings feedback runs overrides; do
  az cosmosdb sql container create -g "$RG" -a "$COSMOS" -d codeguardian -n "$c" -p /repo -o none
done
az cosmosdb sql container create -g "$RG" -a "$COSMOS" -d codeguardian -n deliveries -p /id --ttl 604800 -o none
az storage account create -g "$RG" -n "$ST" -l "$LOC" --sku Standard_LRS --min-tls-version TLS1_2 \
  --allow-blob-public-access false -o none
ST_KEY=$(az storage account keys list -g "$RG" -n "$ST" --query [0].value -o tsv)
az storage container create --account-name "$ST" --account-key "$ST_KEY" -n reports -o none
az storage share-rm create -g "$RG" --storage-account "$ST" -n work --quota 50 -o none
az storage share-rm create -g "$RG" --storage-account "$ST" -n data --quota 5 -o none
az containerapp env storage set -g "$RG" -n "$CAE" --storage-name work --azure-file-account-name "$ST" \
  --azure-file-account-key "$ST_KEY" --azure-file-share-name work --access-mode ReadWrite -o none
az containerapp env storage set -g "$RG" -n "$CAE" --storage-name data --azure-file-account-name "$ST" \
  --azure-file-account-key "$ST_KEY" --azure-file-share-name data --access-mode ReadWrite -o none

log "Key Vault (RBAC) and user-assigned managed identity"
az keyvault create -g "$RG" -n "$KV" -l "$LOC" --enable-rbac-authorization true -o none
az identity create -g "$RG" -n "$ID" -o none
ID_RES=$(az identity show -g "$RG" -n "$ID" --query id -o tsv)
ID_PRINCIPAL=$(az identity show -g "$RG" -n "$ID" --query principalId -o tsv)
ID_CLIENT=$(az identity show -g "$RG" -n "$ID" --query clientId -o tsv)
ME=$(az ad signed-in-user show --query id -o tsv)

role() { az role assignment create --assignee-object-id "$1" --assignee-principal-type "$2" --role "$3" --scope "$4" -o none 2>/dev/null || true; }
scope() { az resource show -g "$RG" -n "$1" --resource-type "$2" --query id -o tsv; }
log "Least-privilege role assignments for $ID"
role "$ID_PRINCIPAL" ServicePrincipal "Cognitive Services OpenAI User" "$(scope "$AOAI" Microsoft.CognitiveServices/accounts)"
role "$ID_PRINCIPAL" ServicePrincipal "Search Index Data Contributor" "$(scope "$SRCH" Microsoft.Search/searchServices)"
role "$ID_PRINCIPAL" ServicePrincipal "Storage Blob Data Contributor" "$(scope "$ST" Microsoft.Storage/storageAccounts)"
role "$ID_PRINCIPAL" ServicePrincipal "Key Vault Secrets User" "$(scope "$KV" Microsoft.KeyVault/vaults)"
role "$ID_PRINCIPAL" ServicePrincipal "AcrPull" "$(scope "$ACR" Microsoft.ContainerRegistry/registries)"
role "$ME" User "Key Vault Secrets Officer" "$(scope "$KV" Microsoft.KeyVault/vaults)"
# Cosmos DB data plane: built-in "Cosmos DB Built-in Data Contributor"
az cosmosdb sql role assignment create -g "$RG" -a "$COSMOS" --role-definition-id 00000000-0000-0000-0000-000000000002 \
  --principal-id "$ID_PRINCIPAL" --scope "/" -o none 2>/dev/null || true
# local ingestion / evaluation by the deploying user
role "$ME" User "Cognitive Services OpenAI User" "$(scope "$AOAI" Microsoft.CognitiveServices/accounts)"
role "$ME" User "Search Index Data Contributor" "$(scope "$SRCH" Microsoft.Search/searchServices)"
role "$ME" User "Search Service Contributor" "$(scope "$SRCH" Microsoft.Search/searchServices)"
sleep 30  # RBAC propagation

log "Secrets in Key Vault (generated if absent)"
put_secret() { az keyvault secret show --vault-name "$KV" -n "$1" -o none 2>/dev/null || \
  az keyvault secret set --vault-name "$KV" -n "$1" --value "$2" -o none; }
put_secret webhook-secret "${WEBHOOK_SECRET:-$(openssl rand -hex 32)}"
put_secret a2a-shared-secret "$(openssl rand -hex 32)"
put_secret orchestrator-api-key "$(openssl rand -hex 24)"
if [[ -n "${GITHUB_APP_PRIVATE_KEY_FILE:-}" ]]; then
  az keyvault secret set --vault-name "$KV" -n github-private-key --file "$GITHUB_APP_PRIVATE_KEY_FILE" -o none
else
  put_secret github-private-key "not-configured"
fi
KV_URI="https://$KV.vault.azure.net"

# ------------------------------------------------------------------ Phase 12: images
log "Building images with ACR Tasks (tag $TAG)"
build() { az acr build -r "$ACR" -t "$1:$TAG" -t "$1:latest" -f "$2" . -o none --no-logs; }
build orchestrator services/orchestrator/Dockerfile
build scanner-agent services/scanner_agent/Dockerfile
build validator-agent services/validator_agent/Dockerfile
build report-agent services/report_agent/Dockerfile
build report-validator-agent services/report_validator_agent/Dockerfile
build pr-gate-agent services/pr_gate_agent/Dockerfile
build repo-mcp mcp_servers/repo_mcp/Dockerfile
build analysis-mcp mcp_servers/analysis_mcp/Dockerfile
build github-mcp mcp_servers/github_mcp/Dockerfile

# ------------------------------------------------------------------ Phase 12: container apps
ENV_ID=$(az containerapp env show -g "$RG" -n "$CAE" --query id -o tsv)
COMMON_ENV="
      - {name: AZURE_CLIENT_ID, value: \"$ID_CLIENT\"}
      - {name: AOAI_ENDPOINT, value: \"$AOAI_ENDPOINT\"}
      - {name: CHAT_DEPLOYMENT, value: chat}
      - {name: EMBED_DEPLOYMENT, value: embed}
      - {name: SEARCH_ENDPOINT, value: \"https://$SRCH.search.windows.net\"}
      - {name: SEARCH_INDEX, value: cg-knowledge}
      - {name: COSMOS_ENDPOINT, value: \"https://$COSMOS.documents.azure.com:443/\"}
      - {name: COSMOS_DB, value: codeguardian}
      - {name: BLOB_ACCOUNT_URL, value: \"https://$ST.blob.core.windows.net\"}
      - {name: REPORT_CONTAINER, value: reports}
      - {name: KEYVAULT_URL, value: \"$KV_URI\"}
      - {name: APPLICATIONINSIGHTS_CONNECTION_STRING, value: \"$APPI_CONN\"}
      - {name: REPO_MCP_URL, value: \"http://repo-mcp/mcp\"}
      - {name: ANALYSIS_MCP_URL, value: \"http://analysis-mcp/mcp\"}
      - {name: GITHUB_MCP_URL, value: \"http://github-mcp/mcp\"}
      - {name: SCANNER_A2A_URL, value: \"http://scanner-agent\"}
      - {name: VALIDATOR_A2A_URL, value: \"http://validator-agent\"}
      - {name: REPORT_A2A_URL, value: \"http://report-agent\"}
      - {name: REPORT_VALIDATOR_A2A_URL, value: \"http://report-validator-agent\"}
      - {name: PRGATE_A2A_URL, value: \"http://pr-gate-agent\"}
      - {name: CG_ALLOW_LOCAL_REPOS, value: \"false\"}
      - {name: CG_DATA_DIR, value: /tmp/cgdata}
      - {name: FOUNDRY_PROJECT_ENDPOINT, value: \"${FOUNDRY_PROJECT_ENDPOINT:-}\"}
      - {name: FOUNDRY_AGENT_ID, value: \"${FOUNDRY_AGENT_ID:-}\"}
      - {name: GITHUB_APP_ID, value: \"${GITHUB_APP_ID:-}\"}
      - {name: GITHUB_DRY_RUN, value: \"${GITHUB_DRY_RUN:-false}\"}
      - {name: A2A_SHARED_SECRET, secretRef: a2a-shared-secret}
      - {name: WEBHOOK_SECRET, secretRef: webhook-secret}
      - {name: ORCHESTRATOR_API_KEY, secretRef: orchestrator-api-key}
      - {name: GITHUB_PRIVATE_KEY, secretRef: github-private-key}"
SECRETS=""
for s in a2a-shared-secret webhook-secret orchestrator-api-key github-private-key; do
  SECRETS+="
    - {name: $s, keyVaultUrl: \"$KV_URI/secrets/$s\", identity: \"$ID_RES\"}"
done

deploy_app() {  # name image ingress(external|internal) cpu memory volumes(csv name:path)
  local name=$1 image=$2 external=$3 cpu=$4 mem=$5 vols=${6:-}
  local mounts="" volumes=""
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
  cat > "/tmp/cg-$name.yaml" <<YAML
location: $LOC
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
    - {server: $ACR.azurecr.io, identity: "$ID_RES"}
    secrets:$SECRETS
  template:
    containers:
    - name: $name
      image: $ACR.azurecr.io/$image:$TAG
      resources: {cpu: $cpu, memory: $mem}
      env:$COMMON_ENV
$mounts
      probes:
      - {type: Liveness, httpGet: {path: /health, port: 8000}, periodSeconds: 30}
    scale:
      minReplicas: 1
      maxReplicas: 5
      rules:
      - {name: http-concurrency, http: {metadata: {concurrentRequests: "20"}}}
$volumes
YAML
  if az containerapp show -g "$RG" -n "$name" -o none 2>/dev/null; then
    az containerapp update -g "$RG" -n "$name" --yaml "/tmp/cg-$name.yaml" -o none
  else
    az containerapp create -g "$RG" -n "$name" --yaml "/tmp/cg-$name.yaml" -o none
  fi
  echo "   deployed $name (external=$external)"
}

log "Deploying Container Apps (internal ingress for agents and MCP servers)"
deploy_app repo-mcp repo-mcp false 0.5 1Gi "work:/work"
deploy_app analysis-mcp analysis-mcp false 1.0 2Gi "work:/work"
deploy_app github-mcp github-mcp false 0.25 0.5Gi
deploy_app scanner-agent scanner-agent false 0.5 1Gi
deploy_app validator-agent validator-agent false 0.5 1Gi
deploy_app report-agent report-agent false 0.5 1Gi
deploy_app report-validator-agent report-validator-agent false 0.5 1Gi
deploy_app pr-gate-agent pr-gate-agent false 0.25 0.5Gi
deploy_app orchestrator orchestrator true 0.5 1Gi "data:/data"

FQDN=$(az containerapp show -g "$RG" -n orchestrator --query properties.configuration.ingress.fqdn -o tsv)
az containerapp update -g "$RG" -n orchestrator --set-env-vars "PUBLIC_BASE_URL=https://$FQDN" -o none

log "Knowledge base -> Azure AI Search"
AOAI_ENDPOINT=$AOAI_ENDPOINT SEARCH_ENDPOINT="https://$SRCH.search.windows.net" python -m rag.ingest --azure \
  || echo "   (run 'python -m rag.ingest --azure' later with your az login once roles have propagated)"

log "Cost control: monthly budget alert on the resource group"
az consumption budget create --budget-name cg-budget --amount "$BUDGET_AMOUNT" --category cost --time-grain monthly \
  --start-date "$(date +%Y-%m-01)" --end-date "$(date -d '+1 year' +%Y-%m-01)" --resource-group "$RG" -o none 2>/dev/null \
  || echo "   (create the budget alert in Cost Management if your CLI lacks 'az consumption budget')"

cat <<DONE

CodeGuardian AI deployed.
  Orchestrator:    https://$FQDN
  Health:          curl https://$FQDN/health
  GitHub webhook:  https://$FQDN/webhooks/github   (content type: application/json)
  Webhook secret:  az keyvault secret show --vault-name $KV -n webhook-secret --query value -o tsv
  API key:         az keyvault secret show --vault-name $KV -n orchestrator-api-key --query value -o tsv
  Images tag:      $TAG
Next: configure the GitHub App (infra/github_setup.md) and branch protection; optionally create the
Foundry agent (infra/foundry/create_report_validator.py) and re-run with FOUNDRY_* set.
DONE
