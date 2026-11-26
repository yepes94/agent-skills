# Connectors & Troubleshooting

`scripts/collect_pr_context.py` resolves PR and Jira sources automatically using this fallback chain:

## 1. PR / Diff Sources
1. **Azure DevOps CLI (`az`)** — preferred on work machines with SSO/Corp auth:
   - Requires `az` + `azure-devops` extension (`az extension add --name azure-devops`) and `az login` (or `az devops login`).
   - Supports `--pr https://dev.azure.com/{org}/{project}/_git/{repo}/pullrequest/{id}`, `*.visualstudio.com` URLs, bare numeric IDs inside a cloned repo, or omitting `--pr` to auto-detect the active PR for the current branch.
   - If the target repo is cloned locally (cwd or `--repo-dir`), `git diff` is used read-only for faster, richer diffs; otherwise blobs are fetched via `az devops invoke`.
2. **Azure DevOps REST (`ADO_PAT` / `AZURE_DEVOPS_EXT_PAT`)** — automatic fallback if `az` is missing.
3. **GitHub CLI (`gh`)** — automatic for `github.com/.../pull/<id>` URLs or GitHub remotes.
4. **Local Git (`GitLocalProvider`)** — always available offline or without PR metadata; pass `--base <ref> --head <ref>` if needed.

## 2. Jira / Spec Sources
1. **Manual override (`--spec-file` / `--spec-text`)** — highest priority when provided.
2. **Atlassian CLI (`acli`)** — preferred on work machines:
   - Runs `acli jira workitem view <KEY> --json` (and falls back cleanly if an older `acli --action getIssue` syntax is installed).
   - Converts Atlassian Document Format (ADF) descriptions and acceptance-criteria custom fields to clean Markdown, dropping ~90% of JSON metadata.
3. **Jira REST API (`JIRA_BASE_URL` + `JIRA_API_TOKEN` [+ `JIRA_EMAIL` for Cloud Basic auth])** — automatic fallback when `acli` is unavailable.

## Common Fixes
- **`az` extension missing**: `az extension add --name azure-devops`
- **`az` not logged in / wrong org**: `az devops configure --defaults organization=https://dev.azure.com/<ORG> project=<PROJECT>`
- **`acli` auth expired**: `acli jira auth login` (or pass `--spec-file ticket.md` for offline analysis)
- **No Jira key detected**: pass `--jira PROJ-123` explicitly.
