# Fallback when ACR Tasks (az acr build) are blocked in your subscription: build the 9 images
# with Docker Desktop on your PC and push them to your registry, then re-run the deploy with
#   BUILD_MODE=skip TAG_OVERRIDE=latest OWNER=... FOUNDRY=... bash infra/deploy_shared_rg.sh
#
#   .\infra\push_images.ps1 -Acr acrcgamrxxxxx -User acrcgamrxxxxx -Password <password>
# Registry name, user and password are printed by:  az acr credential show -n <acr>
param([Parameter(Mandatory)][string]$Acr, [Parameter(Mandatory)][string]$User, [Parameter(Mandatory)][string]$Password)
$ErrorActionPreference = "Stop"
$server = "$Acr.azurecr.io"
$Password | docker login $server -u $User --password-stdin
$images = @{
  "orchestrator" = "services/orchestrator/Dockerfile"; "scanner-agent" = "services/scanner_agent/Dockerfile"
  "validator-agent" = "services/validator_agent/Dockerfile"; "report-agent" = "services/report_agent/Dockerfile"
  "report-validator-agent" = "services/report_validator_agent/Dockerfile"; "pr-gate-agent" = "services/pr_gate_agent/Dockerfile"
  "repo-mcp" = "mcp_servers/repo_mcp/Dockerfile"; "analysis-mcp" = "mcp_servers/analysis_mcp/Dockerfile"
  "github-mcp" = "mcp_servers/github_mcp/Dockerfile"
}
foreach ($name in $images.Keys) {
  Write-Host "==> $name"
  docker build -f $images[$name] -t "$server/${name}:latest" .
  docker push "$server/${name}:latest"
}
Write-Host "All images pushed to $server"
