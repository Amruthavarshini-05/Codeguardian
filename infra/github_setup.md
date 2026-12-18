# GitHub App, webhook and branch protection (Phase 10)

## 1. Create the GitHub App
Settings → Developer settings → GitHub Apps → New GitHub App
* **Webhook URL**: `https://<orchestrator-fqdn>/webhooks/github`
* **Webhook secret**: value of Key Vault secret `webhook-secret`
* **Repository permissions** (least privilege): Pull requests: *Read & write*, Checks: *Read & write*, Contents: *Read-only*, Metadata: *Read-only*
* **Subscribe to events**: *Pull request*
* Generate a private key (.pem) and note the App ID; install the App on the test repository only.

Store the key and re-deploy so the apps pick it up:
```bash
GITHUB_APP_ID=<id> GITHUB_APP_PRIVATE_KEY_FILE=./codeguardian.private-key.pem bash infra/deploy.sh
```
Read-only cloning of private repositories uses the same installation token scoped to *Contents: read*;
write actions (checks, reviews, comments) happen only in github-mcp.

## 2. Branch protection (make the check control the merge button)
```bash
gh api -X PUT repos/<owner>/<repo>/branches/main/protection --input - <<'JSON'
{
  "required_status_checks": {"strict": true, "contexts": ["CodeGuardian AI"]},
  "enforce_admins": true,
  "required_pull_request_reviews": {"required_approving_review_count": 1},
  "restrictions": null
}
JSON
```
Treat the AI approval as one required control, not the only one: keep at least one human review.

## 3. Test
1. Open a PR that adds `cursor.execute(f"SELECT * FROM t WHERE id = {user_id}")` → check **failure**, review **REQUEST_CHANGES**, line annotation.
2. Open a PR that only edits `README.md` → check **success**, review **APPROVE**.
3. Override the first one:
```bash
curl -X POST https://<fqdn>/scans/<scan_id>/override -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
     -d '{"reviewer": "team-lead", "reason": "Accepted for hotfix, ticket SEC-123"}'
```
The override (user, reason, timestamp) is stored in Cosmos DB `overrides`.
