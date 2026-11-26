---
name: anti-slop-pr
description: "Anti-slop pull request analyzer and HTML brief generator for Azure DevOps (az), Jira (acli), GitHub (gh), and local git. Use when reviewing or explaining a PR, comparing PR changes against a Jira ticket or spec, summarizing business logic and production impact with minimal tokens, or generating a clean interactive HTML PR brief. Triggers: analyze PR, review PR, PR brief, anti-slop, Jira vs PR, resume esta PR, revisa esta PR, comparar PR con Jira, impacto en produccion."
---

# Anti-Slop PR

Analyze a PR + Jira spec with minimal token burn, verifiable citations, and zero slop. Separate deterministic collection (`0` LLM tokens) from synthesis (`1` pass -> slim JSON) and HTML rendering (`0` LLM tokens).

## Workflow

### 1. Collect Context & Factual Meta (0 LLM tokens)
Run the collector script from the target repo directory (or pass `--repo-dir` / `--pr` URL):

```bash
python3 ~/.agents/skills/anti-slop-pr/scripts/collect_pr_context.py \
  --pr "<PR_URL_OR_ID_OR_OMIT_FOR_BRANCH>" \
  [--jira "<ISSUE_KEY>"] [--spec-file "<PATH>"] \
  [--since "<PREV_SHA>"] [--max-diff-lines 500] [--max-lines-per-file 120] \
  --cache-dir /tmp/anti-slop-cache \
  --output /tmp/pr-context-pack.md \
  --meta-output /tmp/pr-meta.json
```

- If stdout prints `CACHE_HIT: <path>` for the same `(pr_id, head_sha)`, reuse that HTML directly (`0` LLM tokens) unless the user asked for a fresh run.
- Read `/tmp/pr-context-pack.md` once. Pay attention to `Static Signals`, `Tests Touched`, `CI / Policies`, and `Extracted Acceptance Criteria`.
- If a truncated P1 file is needed to verify a concrete risk or AC, do at most **1–2 targeted file reads**. Do not sweep the repo.
- If CLI/auth warnings appear, see [references/connectors.md](references/connectors.md) or re-run with `--spec-file` / `--base` / `--head`.

### 2. Synthesize Slim JSON (1 LLM pass, Anti-Slop + Zero Redundancy)
Read [references/report-schema.md](references/report-schema.md) and write **only** the slim JSON to `/tmp/pr-brief.json`:

1. **Skip factual `meta`**: `pr-meta.json` supplies `pr_id`, `pr_url`, `title`, `author`, `repo`, branches, `stats`, `jira`, `ci`, and `coverage`. Emit only `verdict` and `verdict_reason` under `meta`.
2. **Match language & dry register**: match the user's language (Spanish/English), sentence case, concrete nouns/mechanisms, zero AI virtue filler.
3. **1-to-1 AC validation**: address every `AC-N` from `Extracted Acceptance Criteria`, set `test_status` (`tested`/`untested`/`na`) from `Tests Touched`, and use `unverified` if behavior depends on unseen external code.
4. **Zero cross-section repetition**:
   - `tldr`: 2–3 sentences max. No file paths or symbol lists.
   - `requirements[].gap`: `null` when `status == "met"`. If an alert explains the issue, link it with `alert_ref` (0-based index) instead of repeating the paragraph.
   - `changes[]`: 2–5 intent groups. Files live only in `changes[].files`.
   - `alerts[]`: silence-by-default (`[]` on clean PRs). Only cite exact paths/lines present in the diff (`render_report.py` validates every citation against `pr-meta.json`). Max 2 `improvement` entries.

### 3. Render & Validate HTML (0 LLM tokens)
```bash
python3 ~/.agents/skills/anti-slop-pr/scripts/render_report.py /tmp/pr-brief.json \
  --meta /tmp/pr-meta.json \
  --cache-dir /tmp/anti-slop-cache \
  --output ./pr-brief.html [--open]
```

- Check stderr for `[citation-check]` warnings; fix any unverified path/line before delivering.
- Inside T3 Code chat, also render with `--embed` to `/tmp/pr-brief-embed.html`, inspect via `html_preview`, then call `html_render` with `contentHeight`.
- In your final reply, **do not restate the rendered report**. State only the output path and any missing credentials/spec.
