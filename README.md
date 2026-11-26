# agent-skills

Personal collection of reusable agent skills compatible with Claude Code, Codex, Antigravity, Cursor, and any agent following the open `SKILL.md` specification.

## Available Skills

| Skill | Description |
| :--- | :--- |
| [`anti-slop-pr`](skills/anti-slop-pr/SKILL.md) | Low-token PR analyzer and self-contained HTML brief generator for Azure DevOps (`az`), Jira (`acli`), GitHub (`gh`), and local `git`. |

## Install from Any PC

### Option 1: Skills CLI (Recommended)

```bash
npx skills add yepes94/agent-skills --skill anti-slop-pr -g
```

### Option 2: Direct Git Clone (No Node required)

```bash
git clone https://github.com/yepes94/agent-skills.git ~/.agent-skills-repo
mkdir -p ~/.agents/skills ~/.claude/skills ~/.codex/skills ~/.gemini/config/skills
ln -sfn ~/.agent-skills-repo/skills/anti-slop-pr ~/.agents/skills/anti-slop-pr
ln -sfn ~/.agent-skills-repo/skills/anti-slop-pr ~/.claude/skills/anti-slop-pr
ln -sfn ~/.agent-skills-repo/skills/anti-slop-pr ~/.codex/skills/anti-slop-pr
ln -sfn ~/.agent-skills-repo/skills/anti-slop-pr ~/.gemini/config/skills/anti-slop-pr
```

To pull updates later:

```bash
git -C ~/.agent-skills-repo pull
```

## Work PC Setup (`anti-slop-pr`)

- **Azure DevOps**: `az login` + `az extension add --name azure-devops` (or set `ADO_PAT`).
- **Jira**: `acli jira auth login` (or set `JIRA_BASE_URL` + `JIRA_API_TOKEN` [+ `JIRA_EMAIL`]).
- **Python**: Python 3.10+ (standard library only, zero external packages).
