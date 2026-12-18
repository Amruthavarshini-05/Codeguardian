# Deploying into a shared resource group (Contributor only)

Use this when your subscription gives you **one existing resource group** with the **Contributor** role
(you cannot create resource groups or role assignments) and you already have a **Foundry (AIServices)**
resource with two model deployments named `chat` and `embed`.

## What is different from `deploy.sh`
| Topic | deploy.sh (full rights) | deploy_shared_rg.sh (Contributor) |
|---|---|---|
| Resource group | creates its own | uses the existing one (`RG`) |
| Azure OpenAI | creates a resource + deployments | uses your Foundry (`FOUNDRY`) |
| Data-plane access | managed identity + RBAC roles (secretless) | keys stored in Key Vault, read by the apps' managed identity via access policies |
| Image pull | AcrPull role | ACR admin credentials (stored as an app secret) |
| Names | fixed | every name has your `OWNER` suffix and tag `owner=<OWNER>` |
| Teardown | deletes the resource group | deletes only resources tagged with your `OWNER` |
| Knowledge base | pushed by the script | loaded automatically by the orchestrator on first start |
| Foundry agent (Phase 11A) | apps call it with managed identity | create and test it with your own login (portal / Cloud Shell); apps use mechanical checks + Azure OpenAI judgement |

The code still prefers managed identity: keys are used only when the `*_KEY` variables are set.
Record this constraint in your design note; it is a property of the training subscription.

## Steps (Azure Cloud Shell, Bash)
```bash
unzip -q codeguardian-ai.zip && cd codeguardian-ai
OWNER=amr FOUNDRY=Amrutha-foundry RG=Clahan bash infra/deploy_shared_rg.sh 2>&1 | tee deploy.log
```
Takes 30-45 minutes (Cosmos DB and the 9 image builds are the slow parts).

If ACR Tasks are blocked ("TasksOperationsNotAllowed"), build and push from your PC with Docker Desktop:
```powershell
.\infra\push_images.ps1 -Acr <acr-name> -User <acr-user> -Password <acr-password>
```
then re-run in Cloud Shell with `BUILD_MODE=skip TAG_OVERRIDE=latest` added.

## After the demo
```bash
OWNER=amr RG=Clahan bash infra/teardown_shared_rg.sh --scale-to-zero   # stop app cost, keep everything
OWNER=amr RG=Clahan bash infra/teardown_shared_rg.sh                   # delete only your resources
```
