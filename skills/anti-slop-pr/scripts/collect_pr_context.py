#!/usr/bin/env python3
"""Deterministic, zero-LLM-token PR + Jira context collector for anti-slop-pr (v3)."""

from __future__ import annotations

import argparse
import base64
import dataclasses
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SUBPROCESS_TIMEOUT = 25

FALSE_POSITIVE_KEYS = {
    "UTF-8", "UTF-16", "UTF-32", "SHA-1", "SHA-256", "SHA-384", "SHA-512",
    "HTTP-1", "HTTP-2", "HTTP-3", "TLS-1", "SSL-3", "BASE-64", "ARM-64",
    "X-86", "AMD-64", "ISO-8601", "ISO-3166", "ES-2022", "ES-2023", "ES-2024",
    "ES-6", "V-1", "V-2", "V-3", "AC-1", "AC-2", "AC-3", "AC-4", "AC-5",
}
FALSE_POSITIVE_PREFIXES = ("RFC-", "CVE-", "CWE-", "ISO-", "UTF-", "SHA-", "HTTP-", "TLS-")

NOISE_EXACT_FILENAMES = {
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock",
    "poetry.lock", "cargo.lock", "gemfile.lock", "composer.lock", "go.sum",
    "shrinkwrap.yaml", "npm-shrinkwrap.json", "pipfile.lock", "flake.lock",
}
NOISE_DIR_PARTS = {"dist", "build", ".next", "out", "coverage", "node_modules", ".nuxt", "target"}
NOISE_SUFFIXES = (
    ".lock", ".min.js", ".min.css", ".map", ".pb.go", ".pb.ts", ".pb.py",
    ".g.dart", ".freezed.dart", ".designer.cs", ".snap",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".pdf", ".zip", ".gz", ".tar",
)
NOISE_CONTAINS = (".generated.", ".gen.")

DEPENDENCY_FILENAMES = {
    "package.json", "pyproject.toml", "requirements.txt", "requirements-dev.txt",
    "go.mod", "cargo.toml", "gemfile", "composer.json", "pom.xml", "build.gradle",
}

BOT_AUTHOR_HINTS = (
    "azure pipelines", "microsoft.visualstudio", "build service", "dependabot",
    "renovate", "sonarqube", "sonarcloud", "codecov", "github-actions", "bot]",
)

PR_TEMPLATE_BOILERPLATE_RE = re.compile(
    r"^\s*(?:[-*]\s*\[[ ]\]\s.*|<!--.*?-->|#{1,4}\s*(?:description|descripción|checklist|testing|pruebas|related\s*issues?)\s*)$",
    re.IGNORECASE,
)

IMPORT_LINE_RE = re.compile(
    r"^[+-]\s*(?:import\s|from\s+\S+\s+import\s|export\s+(?:type\s+)?\{.*\}\s+from\s|using\s+[A-Za-z0-9_.]+;|#include\s|const\s+\w+\s*=\s*require\()"
)

HUNK_HEADER_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@(.*)$")


@dataclasses.dataclass
class ParsedPrTarget:
    provider: str  # "ado" | "github" | "local"
    pr_id: str | None = None
    org_url: str | None = None
    project: str | None = None
    repo: str | None = None
    owner: str | None = None
    url: str | None = None


@dataclasses.dataclass
class FileDiff:
    path: str
    change_type: str
    additions: int
    deletions: int
    diff_text: str
    tier: str
    symbols: list[str]
    hunk_ranges: list[list[int]] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class CiSummary:
    status: str  # "pass" | "fail" | "pending" | "unknown"
    checks: list[dict[str, str]]


@dataclasses.dataclass
class PrContext:
    provider: str
    pr_id: str
    url: str | None
    title: str
    description: str
    author: str
    repo: str
    source_branch: str
    target_branch: str
    commits: list[str]
    threads: list[str]
    files: list[FileDiff]
    noise_files: list[str]
    total_additions: int
    total_deletions: int
    total_files_changed: int
    head_sha: str | None = None
    base_sha: str | None = None
    ci: CiSummary | None = None


@dataclasses.dataclass
class JiraContext:
    key: str
    url: str | None
    title: str
    issue_type: str
    status: str
    priority: str
    parent: str | None
    description: str
    acceptance_criteria: str | None
    links: list[str]
    comments: list[str]


def run_cmd(
    args: list[str], cwd: str | None = None, timeout: int = SUBPROCESS_TIMEOUT
) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s: {' '.join(args[:4])}"
    except OSError as exc:
        return 127, "", str(exc)


def http_json(url: str, headers: dict[str, str], timeout: int = 20) -> tuple[Any, str | None]:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return json.loads(raw), None
            except json.JSONDecodeError:
                return raw, None
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:200]
        return None, f"HTTP {exc.code} on {url}: {body}"
    except Exception as exc:  # noqa: BLE001
        return None, f"Request failed on {url}: {exc}"


def normalize_branch(ref: str | None) -> str:
    if not ref:
        return ""
    for prefix in ("refs/heads/", "refs/remotes/origin/", "origin/"):
        if ref.startswith(prefix):
            return ref[len(prefix):]
    return ref


def slugify_cache_key(pr_id: str, head_sha: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9._-]+", "_", pr_id.strip()).strip("_") or "pr"
    return f"{s}_{head_sha[:12]}"


def tokenize(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]{2,}", (text or "").lower()) if len(t) > 2}


def text_similarity(a: str, b: str) -> tuple[float, float]:
    ta, tb = tokenize(a), tokenize(b)
    if not ta or not tb:
        return 0.0, 0.0
    inter = len(ta & tb)
    jaccard = inter / len(ta | tb)
    containment = inter / min(len(ta), len(tb))
    return jaccard, containment


def is_noise_file(path: str) -> bool:
    norm = path.strip().replace("\\", "/")
    lower = norm.lower()
    basename = lower.rsplit("/", 1)[-1]
    parts = set(lower.split("/")[:-1])
    if basename in NOISE_EXACT_FILENAMES:
        return True
    if parts & NOISE_DIR_PARTS:
        return True
    if any(lower.endswith(suf) for suf in NOISE_SUFFIXES):
        return True
    if any(tok in lower for tok in NOISE_CONTAINS):
        return True
    return False


def is_test_file(path: str) -> bool:
    lower = path.strip().replace("\\", "/").lower()
    basename = lower.rsplit("/", 1)[-1]
    parts = lower.split("/")
    return bool(
        any(p in {"test", "tests", "__tests__", "spec", "specs", "e2e"} for p in parts)
        or re.search(r"(?:^|[._-])(test|spec)\.[^/]+$", basename)
    )


def classify_file(path: str) -> str:
    lower = path.strip().replace("\\", "/").lower()
    basename = lower.rsplit("/", 1)[-1]
    parts = lower.split("/")

    if (
        is_test_file(path)
        or lower.endswith((".md", ".mdx", ".txt", ".rst", ".css", ".scss", ".sass", ".less"))
    ):
        return "P3"

    p1_markers = (
        "migration", "migrations", "schema", "schemas", "alembic", "prisma", "flyway", "liquibase",
        "controller", "controllers", "route", "routes", "router", "endpoint", "endpoints", "api",
        "handler", "handlers", "service", "services", "domain", "usecase", "usecases",
        "repository", "repositories", "model", "models", "entity", "entities",
        "contract", "contracts", "dto", "dtos", "middleware", "middlewares", "auth", "security",
        "permission", "permissions", "webhook", "webhooks", "worker", "workers",
        "job", "jobs", "queue", "queues", "config", "infra", "terraform",
        "helm", "k8s", ".github", "azure-pipelines", "dockerfile",
    )
    if (
        any(m in parts[:-1] for m in p1_markers)
        or any(m in basename for m in p1_markers)
        or basename in {"dockerfile", "docker-compose.yml", "docker-compose.yaml", ".env.example"}
        or basename in DEPENDENCY_FILENAMES
        or lower.endswith((".sql", ".proto", ".graphql", ".gql", ".openapi.yaml", ".openapi.json", ".csproj"))
    ):
        return "P1"

    return "P2"


def extract_hunk_ranges(diff_text: str) -> list[list[int]]:
    ranges: list[list[int]] = []
    for line in diff_text.splitlines():
        m = HUNK_HEADER_RE.match(line)
        if m:
            start = int(m.group(3))
            count = int(m.group(4)) if m.group(4) is not None else 1
            end = max(start, start + max(count, 1) - 1)
            ranges.append([start, end])
    return ranges


def compact_diff_block(raw_block: str) -> str:
    """Strip git diff boilerplate headers and collapse import-only hunks to save tokens."""
    lines = raw_block.splitlines()
    hunks: list[list[str]] = []
    current: list[str] | None = None
    for ln in lines:
        if ln.startswith("@@"):
            if current is not None:
                hunks.append(current)
            current = [ln]
        elif current is not None:
            current.append(ln)
    if current is not None:
        hunks.append(current)
    if not hunks:
        return raw_block.strip()

    out: list[str] = []
    for hk in hunks:
        header, body = hk[0], hk[1:]
        changed = [b for b in body if (b.startswith("+") or b.startswith("-")) and not b.startswith(("+++", "---"))]
        non_blank_changed = [b for b in changed if b[1:].strip()]
        if non_blank_changed and all(IMPORT_LINE_RE.match(b) for b in non_blank_changed):
            adds = sum(1 for b in non_blank_changed if b.startswith("+"))
            dels = sum(1 for b in non_blank_changed if b.startswith("-"))
            out.append(header)
            out.append(f"  [imports only: +{adds}/-{dels}]")
        else:
            out.extend(hk)
    return "\n".join(out).strip()


def extract_symbols_from_diff(diff_text: str) -> list[str]:
    symbols: list[str] = []
    seen: set[str] = set()
    for line in diff_text.splitlines():
        if line.startswith("@@"):
            m = re.search(r"@@[^@]+@@\s*(.+)$", line)
            if m:
                sym = m.group(1).strip()
                if sym and sym not in seen and len(sym) <= 80:
                    seen.add(sym)
                    symbols.append(sym)
        elif line.startswith("+") and not line.startswith("+++"):
            m = re.match(
                r"^\+\s*(?:export\s+)?(?:async\s+)?(?:def|class|function|interface|type|const|func|public|private|protected)\s+([A-Za-z0-9_]+)",
                line,
            )
            if m:
                sym = m.group(1)
                if sym not in seen:
                    seen.add(sym)
                    symbols.append(sym)
    return symbols[:6]


def extract_static_signals(files: list[FileDiff]) -> dict[str, list[str]]:
    env_vars: set[str] = set()
    migrations: set[str] = set()
    routes: set[str] = set()
    dependencies: set[str] = set()
    cron_jobs: set[str] = set()

    env_patterns = [
        re.compile(r"process\.env\.([A-Z][A-Z0-9_]{2,})"),
        re.compile(r"import\.meta\.env\.([A-Z][A-Z0-9_]{2,})"),
        re.compile(r"os\.(?:environ(?:\.get)?|getenv)\s*[\[(]\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]"),
        re.compile(r"(?:Configuration|IConfiguration|config)\s*\[\s*['\"]([A-Za-z0-9_:-]{3,})['\"]\s*\]"),
    ]
    route_re = re.compile(
        r"(?:router|app)\.(get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]|"
        r"@(?:Get|Post|Put|Patch|Delete|RequestMapping)\s*\(\s*['\"]([^'\"]*)['\"]|"
        r"\[Http(Get|Post|Put|Patch|Delete)(?:\s*\(\s*\"([^\"]*)\"\s*\))?\]",
        re.IGNORECASE,
    )
    ddl_re = re.compile(r"\b(CREATE\s+TABLE|ALTER\s+TABLE|DROP\s+TABLE|ADD\s+COLUMN|CREATE\s+(?:UNIQUE\s+)?INDEX)\b", re.IGNORECASE)
    cron_re = re.compile(r"(?:@Scheduled|cron\.schedule|scheduleJob|0\s+\d+\s+\*\s+\*\s+\*)", re.IGNORECASE)

    for f in files:
        lower = f.path.lower()
        base = lower.rsplit("/", 1)[-1]
        if base in DEPENDENCY_FILENAMES or lower.endswith(".csproj"):
            dependencies.add(f.path)
        if lower.endswith(".sql") or "migration" in lower:
            migrations.add(f.path)
        if "/jobs/" in f"/{lower}" or base.startswith("cleanup_") or "cron" in base:
            cron_jobs.add(f.path)

        for ln in f.diff_text.splitlines():
            if not (ln.startswith("+") and not ln.startswith("+++")):
                continue
            code = ln[1:]
            for ep in env_patterns:
                for m in ep.finditer(code):
                    env_vars.add(m.group(1))
            if ddl_re.search(code):
                migrations.add(f.path)
            rm = route_re.search(code)
            if rm:
                verb = (rm.group(1) or rm.group(4) or "ROUTE").upper()
                rpath = rm.group(2) or rm.group(3) or rm.group(5) or ""
                routes.add(f"{verb} {rpath}".strip() + f" ({f.path})")
            if cron_re.search(code):
                cron_jobs.add(f.path)

    return {
        "env_vars": sorted(env_vars)[:12],
        "migrations": sorted(migrations)[:10],
        "routes": sorted(routes)[:10],
        "dependencies": sorted(dependencies)[:10],
        "cron_jobs": sorted(cron_jobs)[:10],
    }


def extract_test_names(files: list[FileDiff]) -> list[dict[str, Any]]:
    patterns = [
        re.compile(r"^\+\s*(?:it|test)(?:\.only|\.skip)?\s*\(\s*['\"`]([^'\"`]{2,100})['\"`]"),
        re.compile(r"^\+\s*(?:async\s+)?def\s+(test_[A-Za-z0-9_]{2,100})\s*\("),
        re.compile(r"^\+\s*func\s+(Test[A-Za-z0-9_]{2,100})\s*\("),
        re.compile(r"^\+\s*(?:public|private|internal)\s+(?:async\s+)?(?:Task(?:<[^>]+>)?|void)\s+([A-Za-z0-9_]+(?:Should|When|Returns|Throws)[A-Za-z0-9_]*)\s*\("),
    ]
    out: list[dict[str, Any]] = []
    for f in files:
        if not is_test_file(f.path):
            continue
        names: list[str] = []
        seen: set[str] = set()
        for ln in f.diff_text.splitlines():
            if not (ln.startswith("+") and not ln.startswith("+++")):
                continue
            for pat in patterns:
                m = pat.match(ln)
                if m:
                    name = m.group(1).strip()
                    if name not in seen:
                        seen.add(name)
                        names.append(name)
                    break
            if len(names) >= 12:
                break
        if names:
            out.append({"file": f.path, "tests": names})
    return out


def extract_acceptance_criteria(jira_desc: str, jira_ac: str | None) -> list[dict[str, str]]:
    """Extract atomic AC bullets as AC-1, AC-2, ... for 1-to-1 verification."""
    source = (jira_ac or "").strip()
    if not source and jira_desc:
        m = re.search(
            r"(?:^|\n)#{1,4}\s*(?:acceptance\s*criteria|criterios\s*de\s*aceptaci[oó]n|requisitos|requirements)\b[^\n]*\n(.*?)(?=\n#{1,4}\s|\Z)",
            jira_desc,
            re.IGNORECASE | re.DOTALL,
        )
        if m:
            source = m.group(1).strip()
        else:
            # Fallback: extract checklist or bullet lines from description
            bullets = [ln for ln in jira_desc.splitlines() if re.match(r"^\s*(?:[-*•]|\d+[.)])\s+(?:\[[ xX]\]\s*)?\S", ln)]
            if len(bullets) >= 2:
                source = "\n".join(bullets)

    if not source:
        return []

    items: list[dict[str, str]] = []
    seen: set[str] = set()
    for ln in source.splitlines():
        m = re.match(r"^\s*(?:[-*•]|\d+[.)])\s+(?:\[[ xX]\]\s*)?(.+)$", ln)
        if not m:
            continue
        text = re.sub(r"\s+", " ", m.group(1)).strip()
        if len(text) < 6:
            continue
        norm = text.lower()
        if norm in seen:
            continue
        seen.add(norm)
        items.append({"id": f"AC-{len(items) + 1}", "text": text[:200]})
        if len(items) >= 12:
            break
    return items


def parse_git_remote(remote_url: str) -> ParsedPrTarget | None:
    u = remote_url.strip()
    if not u:
        return None
    m = re.match(r"^(?:ssh://)?git@ssh\.dev\.azure\.com[:/]v3/([^/]+)/([^/]+)/([^/]+?)(?:\.git)?/?$", u)
    if m:
        org, proj, repo = (urllib.parse.unquote(x) for x in m.groups())
        return ParsedPrTarget(provider="ado", org_url=f"https://dev.azure.com/{org}", project=proj, repo=repo)
    m = re.match(r"^https?://(?:[^@/]+@)?dev\.azure\.com/([^/]+)/([^/]+)/_git/([^/?#]+?)(?:\.git)?/?$", u)
    if m:
        org, proj, repo = (urllib.parse.unquote(x) for x in m.groups())
        return ParsedPrTarget(provider="ado", org_url=f"https://dev.azure.com/{org}", project=proj, repo=repo)
    m = re.match(r"^https?://(?:[^@/]+@)?([^.]+)\.visualstudio\.com/(?:DefaultCollection/)?([^/]+)/_git/([^/?#]+?)(?:\.git)?/?$", u)
    if m:
        org, proj, repo = (urllib.parse.unquote(x) for x in m.groups())
        return ParsedPrTarget(provider="ado", org_url=f"https://{org}.visualstudio.com", project=proj, repo=repo)
    m = re.match(r"^(?:https?://github\.com/|git@github\.com:)([^/]+)/([^/?#]+?)(?:\.git)?/?$", u)
    if m:
        owner, repo = m.groups()
        return ParsedPrTarget(provider="github", owner=owner, repo=repo)
    return None


def parse_pr_url(raw: str | None, repo_dir: str | None = None) -> ParsedPrTarget:
    if not raw:
        remote_target = detect_remote_target(repo_dir)
        return remote_target or ParsedPrTarget(provider="local")

    raw = raw.strip()
    m = re.match(
        r"^https?://(?:[^@/]+@)?dev\.azure\.com/([^/]+)/([^/]+)/_git/([^/]+)/pullrequest/(\d+)(?:[/?#].*)?$",
        raw,
        re.IGNORECASE,
    )
    if m:
        org, proj, repo, pr_id = m.groups()
        return ParsedPrTarget(
            provider="ado",
            pr_id=pr_id,
            org_url=f"https://dev.azure.com/{urllib.parse.unquote(org)}",
            project=urllib.parse.unquote(proj),
            repo=urllib.parse.unquote(repo),
            url=raw.split("?")[0],
        )

    m = re.match(
        r"^https?://(?:[^@/]+@)?([^.]+)\.visualstudio\.com/(?:DefaultCollection/)?([^/]+)/_git/([^/]+)/pullrequest/(\d+)(?:[/?#].*)?$",
        raw,
        re.IGNORECASE,
    )
    if m:
        org, proj, repo, pr_id = m.groups()
        return ParsedPrTarget(
            provider="ado",
            pr_id=pr_id,
            org_url=f"https://{urllib.parse.unquote(org)}.visualstudio.com",
            project=urllib.parse.unquote(proj),
            repo=urllib.parse.unquote(repo),
            url=raw.split("?")[0],
        )

    m = re.match(r"^https?://github\.com/([^/]+)/([^/]+)/pull/(\d+)(?:[/?#].*)?$", raw, re.IGNORECASE)
    if m:
        owner, repo, pr_id = m.groups()
        return ParsedPrTarget(
            provider="github",
            pr_id=pr_id,
            owner=owner,
            repo=repo,
            url=f"https://github.com/{owner}/{repo}/pull/{pr_id}",
        )

    m = re.match(r"^#?(\d+)$", raw)
    if m:
        pr_id = m.group(1)
        remote_target = detect_remote_target(repo_dir)
        if remote_target:
            remote_target.pr_id = pr_id
            return remote_target
        return ParsedPrTarget(provider="ado", pr_id=pr_id)

    return ParsedPrTarget(provider="local")


def detect_remote_target(repo_dir: str | None) -> ParsedPrTarget | None:
    if not shutil.which("git"):
        return None
    cwd = repo_dir or os.getcwd()
    rc, out, _ = run_cmd(["git", "remote", "get-url", "origin"], cwd=cwd)
    if rc != 0:
        return None
    return parse_git_remote(out)


def is_git_repo(repo_dir: str) -> bool:
    if not shutil.which("git"):
        return False
    rc, out, _ = run_cmd(["git", "rev-parse", "--is-inside-work-tree"], cwd=repo_dir)
    return rc == 0 and out.strip() == "true"


def split_unified_diff_by_file(raw_diff: str) -> list[tuple[str, str, str]]:
    if not raw_diff.strip():
        return []
    blocks = re.split(r"(?=^diff --git )", raw_diff, flags=re.MULTILINE)
    results: list[tuple[str, str, str]] = []
    for block in blocks:
        if not block.strip():
            continue
        lines = block.splitlines()
        header = lines[0]
        path = ""
        change_type = "edit"
        for ln in lines[:12]:
            if ln.startswith("new file mode"):
                change_type = "add"
            elif ln.startswith("deleted file mode"):
                change_type = "delete"
            elif ln.startswith("rename to "):
                change_type = "rename"
                path = ln[len("rename to "):].strip()
            elif ln.startswith("+++ b/"):
                path = ln[6:].strip()
            elif ln.startswith("--- a/") and not path:
                path = ln[6:].strip()
        if not path:
            m = re.match(r"^diff --git a/(.+?) b/(.+)$", header)
            if m:
                path = m.group(2) if m.group(2) != "/dev/null" else m.group(1)
        if path:
            results.append((path, change_type, block.rstrip()))
    return results


def count_diff_stats(diff_text: str) -> tuple[int, int]:
    adds = 0
    dels = 0
    for ln in diff_text.splitlines():
        if ln.startswith("+") and not ln.startswith("+++"):
            adds += 1
        elif ln.startswith("-") and not ln.startswith("---"):
            dels += 1
    return adds, dels


def build_file_diffs_from_raw(raw_diff: str) -> tuple[list[FileDiff], list[str]]:
    file_diffs: list[FileDiff] = []
    noise_files: list[str] = []
    for path, change_type, block in split_unified_diff_by_file(raw_diff):
        if is_noise_file(path):
            noise_files.append(path)
            continue
        adds, dels = count_diff_stats(block)
        compacted = compact_diff_block(block)
        file_diffs.append(
            FileDiff(
                path=path,
                change_type=change_type,
                additions=adds,
                deletions=dels,
                diff_text=compacted,
                tier=classify_file(path),
                symbols=extract_symbols_from_diff(block),
                hunk_ranges=extract_hunk_ranges(block),
            )
        )
    return file_diffs, noise_files


def prune_commits(raw_commits: list[str], pr_title: str) -> list[str]:
    pr_norm = re.sub(r"\s+", " ", (pr_title or "").strip().lower())
    out: list[str] = []
    seen: set[str] = set()
    noise_re = re.compile(
        r"^(?:merge\s+(?:branch|pull\s+request|remote-tracking)|merged\s+pr\b|wip\b|fixup!|squash!|lint\b|format(?:ting)?\b|prettier\b|typo\b|tmp\b)",
        re.IGNORECASE,
    )
    for msg in raw_commits:
        first_line = msg.splitlines()[0].strip() if msg else ""
        if not first_line or noise_re.match(first_line):
            continue
        norm = re.sub(r"\s+", " ", first_line.lower())
        if pr_norm and (norm == pr_norm or text_similarity(norm, pr_norm)[0] >= 0.80):
            continue
        if norm in seen:
            continue
        seen.add(norm)
        out.append(first_line[:140])
        if len(out) >= 12:
            break
    return out


def clean_pr_description(pr_desc: str) -> str:
    if not pr_desc:
        return ""
    cleaned_lines: list[str] = []
    text = re.sub(r"<!--.*?-->", "", pr_desc, flags=re.DOTALL)
    for ln in text.splitlines():
        if PR_TEMPLATE_BOILERPLATE_RE.match(ln):
            continue
        cleaned_lines.append(ln.rstrip())
    return re.sub(r"\n{3,}", "\n\n", "\n".join(cleaned_lines)).strip()


def dedupe_description(pr_desc: str, jira_desc: str) -> str:
    cleaned = clean_pr_description(pr_desc)
    if not cleaned:
        return "(none)"
    if jira_desc:
        jacc, cont = text_similarity(cleaned, jira_desc)
        if jacc >= 0.72 or cont >= 0.80:
            return "(same as Jira spec — omitted to avoid redundancy)"
    return cleaned[:1500]


def extract_jira_key(
    explicit_key: str | None,
    source_branch: str,
    title: str,
    description: str,
    commits: list[str],
) -> str | None:
    if explicit_key:
        return explicit_key.strip().upper()
    pattern = re.compile(r"\b([A-Z][A-Z0-9]{1,9}-\d+)\b")
    for blob in [source_branch, title, description, "\n".join(commits)]:
        if not blob:
            continue
        for match in pattern.finditer(blob):
            key = match.group(1)
            if key in FALSE_POSITIVE_KEYS or any(key.startswith(p) for p in FALSE_POSITIVE_PREFIXES):
                continue
            return key
    return None


def adf_to_markdown(node: Any, list_depth: int = 0) -> str:
    if node is None:
        return ""
    if isinstance(node, str):
        return node.strip()
    if not isinstance(node, dict):
        return str(node)

    ntype = node.get("type", "")
    content = node.get("content") or []

    if ntype == "text":
        txt = node.get("text", "")
        for mark in node.get("marks") or []:
            mtype = mark.get("type")
            if mtype == "code":
                txt = f"`{txt}`"
            elif mtype == "strong":
                txt = f"**{txt}**"
            elif mtype == "em":
                txt = f"*{txt}*"
            elif mtype == "strike":
                txt = f"~~{txt}~~"
            elif mtype == "link":
                href = (mark.get("attrs") or {}).get("href", "")
                if href:
                    txt = f"[{txt}]({href})"
        return txt

    if ntype == "hardBreak":
        return "\n"
    if ntype == "rule":
        return "\n---\n"
    if ntype == "inlineCard":
        return (node.get("attrs") or {}).get("url", "")
    if ntype == "mention":
        return (node.get("attrs") or {}).get("text", "@user")
    if ntype == "emoji":
        return (node.get("attrs") or {}).get("shortName", "")

    children_inline = "".join(adf_to_markdown(c, list_depth) for c in content)

    if ntype == "doc":
        blocks = [adf_to_markdown(c, 0) for c in content]
        return re.sub(r"\n{3,}", "\n\n", "\n\n".join(b for b in blocks if b)).strip()
    if ntype == "paragraph":
        return children_inline.strip()
    if ntype == "heading":
        level = min(6, max(1, int((node.get("attrs") or {}).get("level", 2))))
        return f"{'#' * level} {children_inline.strip()}"
    if ntype == "codeBlock":
        lang = (node.get("attrs") or {}).get("language", "")
        return f"```{lang}\n{children_inline.strip()}\n```"
    if ntype == "blockquote":
        inner = "\n".join(adf_to_markdown(c, list_depth) for c in content).strip()
        return "\n".join(f"> {ln}" for ln in inner.splitlines() if ln.strip())
    if ntype == "panel":
        ptype = ((node.get("attrs") or {}).get("panelType") or "note").upper()
        inner = "\n".join(adf_to_markdown(c, list_depth) for c in content).strip()
        return f"> **{ptype}**: {inner}"
    if ntype in {"bulletList", "orderedList"}:
        lines: list[str] = []
        for idx, item in enumerate(content, start=1):
            prefix = f"{idx}." if ntype == "orderedList" else "-"
            indent = "  " * list_depth
            item_parts = []
            for child in item.get("content") or []:
                if child.get("type") in {"bulletList", "orderedList"}:
                    item_parts.append(adf_to_markdown(child, list_depth + 1))
                else:
                    txt = adf_to_markdown(child, list_depth).strip()
                    if txt:
                        item_parts.append(txt)
            if item_parts:
                first, *rest = item_parts
                lines.append(f"{indent}{prefix} {first}")
                for r in rest:
                    lines.append(r)
        return "\n".join(lines)
    if ntype == "listItem":
        return "\n".join(adf_to_markdown(c, list_depth) for c in content).strip()
    if ntype == "table":
        rows: list[str] = []
        for r_idx, row in enumerate(content):
            cells = []
            for cell in row.get("content") or []:
                cell_txt = " ".join(
                    adf_to_markdown(c, 0).strip() for c in (cell.get("content") or [])
                ).replace("|", "\\|")
                cells.append(cell_txt)
            if cells:
                rows.append("| " + " | ".join(cells) + " |")
                if r_idx == 0:
                    rows.append("| " + " | ".join("---" for _ in cells) + " |")
        return "\n".join(rows)

    return children_inline


def try_local_git_diff(
    repo_dir: str, base_ref: str, head_ref: str, context_lines: int = 1
) -> tuple[list[FileDiff], list[str], list[str]] | None:
    if not is_git_repo(repo_dir):
        return None
    for ref in (base_ref, head_ref):
        if not ref:
            return None
        rc, _, _ = run_cmd(["git", "cat-file", "-e", f"{ref}^{{commit}}"], cwd=repo_dir)
        if rc != 0:
            return None
    u_flag = f"-U{max(0, context_lines)}"
    rc, diff_out, _ = run_cmd(
        ["git", "diff", "-M", "-w", u_flag, f"{base_ref}...{head_ref}"], cwd=repo_dir
    )
    if rc != 0:
        rc, diff_out, _ = run_cmd(
            ["git", "diff", "-M", "-w", u_flag, f"{base_ref}..{head_ref}"], cwd=repo_dir
        )
    if rc != 0:
        return None
    _, log_out, _ = run_cmd(
        ["git", "log", "--format=%s", f"{base_ref}..{head_ref}"], cwd=repo_dir
    )
    file_diffs, noise_files = build_file_diffs_from_raw(diff_out)
    commits = [ln.strip() for ln in log_out.splitlines() if ln.strip()]
    return file_diffs, noise_files, commits


def is_ado_human_thread(thread: dict[str, Any]) -> bool:
    if thread.get("isDeleted"):
        return False
    status = str(thread.get("status", "")).lower()
    if status in {"fixed", "closed", "wontfix", "bydesign", "2", "3", "4", "5"}:
        return False
    comments = [c for c in (thread.get("comments") or []) if not c.get("isDeleted")]
    if not comments:
        return False
    first = comments[0]
    ctype = str(first.get("commentType", "")).lower()
    if ctype in {"system", "2"}:
        return False
    author = first.get("author") or {}
    if author.get("isContainer"):
        return False
    display = str(author.get("displayName", "")).lower()
    if any(hint in display for hint in BOT_AUTHOR_HINTS):
        return False
    return bool(str(first.get("content", "")).strip())


def format_ado_threads(raw_threads: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for th in raw_threads:
        if not is_ado_human_thread(th):
            continue
        comments = [c for c in (th.get("comments") or []) if not c.get("isDeleted")]
        first = comments[0]
        author = (first.get("author") or {}).get("displayName") or "reviewer"
        ctx = th.get("threadContext") or {}
        fpath = ctx.get("filePath") or ""
        line = ((ctx.get("rightFileStart") or {}).get("line")) or ""
        loc = f"{fpath.lstrip('/')}:{line}" if fpath and line else fpath.lstrip("/")
        body = re.sub(r"\s+", " ", str(first.get("content", "")).strip())[:240]
        prefix = f"[{loc}] " if loc else ""
        out.append(f"{prefix}{author}: {body}")
        if len(out) >= 10:
            break
    return out


def summarize_ado_policies(raw_policies: Any) -> CiSummary | None:
    if not isinstance(raw_policies, list) or not raw_policies:
        return None
    checks: list[dict[str, str]] = []
    has_fail = False
    has_pending = False
    for pol in raw_policies:
        if not isinstance(pol, dict):
            continue
        cfg = pol.get("configuration") or {}
        if cfg.get("isEnabled") is False:
            continue
        ptype = ((cfg.get("type") or {}).get("displayName")) or "Policy"
        settings = cfg.get("settings") or {}
        name = settings.get("displayName") or settings.get("statusName") or ptype
        raw_st = str(pol.get("status") or "").lower()
        if raw_st in {"rejected", "broken", "failed"}:
            st = "fail"
            has_fail = True
        elif raw_st in {"approved", "succeeded", "notapplicable"}:
            st = "pass"
        else:
            st = "pending"
            has_pending = True
        checks.append({"name": str(name)[:60], "status": st})
    if not checks:
        return None
    overall = "fail" if has_fail else "pending" if has_pending else "pass"
    return CiSummary(status=overall, checks=checks[:10])


class AdoProvider:
    def __init__(self, target: ParsedPrTarget, repo_dir: str, context_lines: int, since_sha: str | None, warnings: list[str]) -> None:
        self.target = target
        self.repo_dir = repo_dir
        self.context_lines = context_lines
        self.since_sha = since_sha
        self.warnings = warnings
        self.has_az = bool(shutil.which("az"))
        self.pat = os.environ.get("ADO_PAT") or os.environ.get("AZURE_DEVOPS_EXT_PAT") or ""

    def _az_json(self, args: list[str]) -> Any:
        cmd = ["az", *args]
        if self.target.org_url and "--org" not in cmd and "--organization" not in cmd:
            cmd.extend(["--org", self.target.org_url])
        cmd.extend(["-o", "json"])
        rc, out, err = run_cmd(cmd, cwd=self.repo_dir)
        if rc != 0:
            self.warnings.append(f"az failed ({args[:3]}): {err.strip()[:180]}")
            return None
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out

    def _rest_json(self, path_and_query: str) -> Any:
        if not self.target.org_url or not self.pat:
            return None
        token = base64.b64encode(f":{self.pat}".encode("utf-8")).decode("ascii")
        url = f"{self.target.org_url.rstrip('/')}/{path_and_query.lstrip('/')}"
        data, err = http_json(url, {"Authorization": f"Basic {token}", "Accept": "application/json"})
        if err:
            self.warnings.append(err[:180])
            return None
        return data

    def _invoke_git(self, resource: str, route_params: list[str], query_params: list[str] | None = None) -> Any:
        if self.has_az:
            args = [
                "devops", "invoke", "--area", "git", "--resource", resource,
                "--http-method", "GET", "--api-version", "7.1",
                "--route-parameters", *route_params,
            ]
            if query_params:
                args.extend(["--query-parameters", *query_params])
            return self._az_json(args)
        return None

    def detect_active_pr_id(self, branch: str) -> str | None:
        if not self.has_az or not branch or branch in {"main", "master", "develop"}:
            return None
        args = ["repos", "pr", "list", "--source-branch", branch, "--status", "active"]
        if self.target.project:
            args.extend(["--project", self.target.project])
        if self.target.repo:
            args.extend(["--repository", self.target.repo])
        data = self._az_json(args)
        if isinstance(data, list) and data:
            return str(data[0].get("pullRequestId"))
        return None

    def fetch(self) -> PrContext | None:
        if not self.has_az and not self.pat:
            self.warnings.append("Neither `az` CLI nor ADO_PAT is available for Azure DevOps.")
            return None

        pr_id = self.target.pr_id
        if not pr_id and is_git_repo(self.repo_dir):
            rc, br, _ = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=self.repo_dir)
            if rc == 0:
                pr_id = self.detect_active_pr_id(br.strip())
        if not pr_id:
            return None

        pr_data: dict[str, Any] | None = None
        if self.has_az:
            res = self._az_json(["repos", "pr", "show", "--id", str(pr_id)])
            if isinstance(res, dict):
                pr_data = res
        elif self.pat and self.target.org_url:
            if self.target.project and self.target.repo:
                p = f"{urllib.parse.quote(self.target.project)}/_apis/git/repositories/{urllib.parse.quote(self.target.repo)}/pullrequests/{pr_id}?api-version=7.1"
            else:
                p = f"_apis/git/pullrequests/{pr_id}?api-version=7.1"
            res = self._rest_json(p)
            if isinstance(res, dict):
                pr_data = res

        if not pr_data:
            return None

        repo_obj = pr_data.get("repository") or {}
        proj_name = self.target.project or ((repo_obj.get("project") or {}).get("name") or "")
        repo_id = repo_obj.get("id") or self.target.repo or ""
        repo_name = repo_obj.get("name") or self.target.repo or "repo"
        title = str(pr_data.get("title") or "").strip()
        desc = str(pr_data.get("description") or "").strip()
        author = ((pr_data.get("createdBy") or {}).get("displayName")) or "unknown"
        src_branch = normalize_branch(pr_data.get("sourceRefName"))
        tgt_branch = normalize_branch(pr_data.get("targetRefName"))
        src_commit = ((pr_data.get("lastMergeSourceCommit") or {}).get("commitId")) or ""
        tgt_commit = ((pr_data.get("lastMergeTargetCommit") or {}).get("commitId")) or ""
        web_url = self.target.url or (
            f"{self.target.org_url.rstrip('/')}/{urllib.parse.quote(proj_name)}/_git/{urllib.parse.quote(repo_name)}/pullrequest/{pr_id}"
            if self.target.org_url and proj_name
            else None
        )

        # CI / Policy evaluations
        ci_summary: CiSummary | None = None
        if self.has_az:
            pol_data = self._az_json(["repos", "pr", "policy", "list", "--id", str(pr_id)])
            ci_summary = summarize_ado_policies(pol_data)

        # Threads
        threads: list[str] = []
        th_data = None
        if self.has_az and proj_name and repo_id:
            th_data = self._invoke_git(
                "pullRequestThreads",
                [f"project={proj_name}", f"repositoryId={repo_id}", f"pullRequestId={pr_id}"],
            )
        elif self.pat and proj_name and repo_id:
            th_data = self._rest_json(
                f"{urllib.parse.quote(proj_name)}/_apis/git/repositories/{urllib.parse.quote(repo_id)}/pullrequests/{pr_id}/threads?api-version=7.1"
            )
        if isinstance(th_data, dict):
            threads = format_ado_threads(th_data.get("value") or [])

        # Commits
        raw_commits: list[str] = []
        cm_data = None
        if self.has_az and proj_name and repo_id:
            cm_data = self._invoke_git(
                "pullRequestCommits",
                [f"project={proj_name}", f"repositoryId={repo_id}", f"pullRequestId={pr_id}"],
            )
        elif self.pat and proj_name and repo_id:
            cm_data = self._rest_json(
                f"{urllib.parse.quote(proj_name)}/_apis/git/repositories/{urllib.parse.quote(repo_id)}/pullrequests/{pr_id}/commits?api-version=7.1"
            )
        if isinstance(cm_data, dict):
            raw_commits = [str(c.get("comment") or "") for c in (cm_data.get("value") or [])]

        # Diffs: prefer local git checkout when commits exist locally
        file_diffs: list[FileDiff] = []
        noise_files: list[str] = []
        base_for_diff = self.since_sha or tgt_commit
        local_hit = None
        if src_commit and base_for_diff:
            local_hit = try_local_git_diff(self.repo_dir, base_for_diff, src_commit, self.context_lines)
        if not local_hit and src_branch and tgt_branch and not self.since_sha:
            local_hit = try_local_git_diff(self.repo_dir, f"origin/{tgt_branch}", f"origin/{src_branch}", self.context_lines)

        if local_hit:
            file_diffs, noise_files, local_commits = local_hit
            if not raw_commits:
                raw_commits = local_commits
        elif proj_name and repo_id and src_commit and base_for_diff:
            file_diffs, noise_files = self._fetch_remote_ado_diffs(proj_name, repo_id, base_for_diff, src_commit, pr_id)

        return PrContext(
            provider="Azure DevOps",
            pr_id=f"PR #{pr_id}",
            url=web_url,
            title=title,
            description=desc,
            author=author,
            repo=repo_name,
            source_branch=src_branch,
            target_branch=tgt_branch,
            commits=prune_commits(raw_commits, title),
            threads=threads,
            files=file_diffs,
            noise_files=noise_files,
            total_additions=sum(f.additions for f in file_diffs),
            total_deletions=sum(f.deletions for f in file_diffs),
            total_files_changed=len(file_diffs) + len(noise_files),
            head_sha=src_commit or None,
            base_sha=base_for_diff or None,
            ci=ci_summary,
        )

    def _fetch_blob(self, proj_name: str, repo_id: str, path: str, commit: str) -> str:
        if not path or not commit:
            return ""
        data = None
        if self.has_az:
            data = self._invoke_git(
                "items",
                [f"project={proj_name}", f"repositoryId={repo_id}"],
                [
                    f"path={path}",
                    f"versionDescriptor.version={commit}",
                    "versionDescriptor.versionType=commit",
                    "includeContent=true",
                ],
            )
        elif self.pat:
            q = urllib.parse.urlencode({
                "path": path,
                "versionDescriptor.version": commit,
                "versionDescriptor.versionType": "commit",
                "includeContent": "true",
                "api-version": "7.1",
            })
            data = self._rest_json(
                f"{urllib.parse.quote(proj_name)}/_apis/git/repositories/{urllib.parse.quote(repo_id)}/items?{q}"
            )
        if isinstance(data, dict):
            return str(data.get("content") or "")
        if isinstance(data, str):
            return data
        return ""

    def _fetch_remote_ado_diffs(
        self, proj_name: str, repo_id: str, tgt_commit: str, src_commit: str, pr_id: str
    ) -> tuple[list[FileDiff], list[str]]:
        it_data = None
        if self.has_az:
            it_data = self._invoke_git(
                "pullRequestIterations",
                [f"project={proj_name}", f"repositoryId={repo_id}", f"pullRequestId={pr_id}"],
            )
        elif self.pat:
            it_data = self._rest_json(
                f"{urllib.parse.quote(proj_name)}/_apis/git/repositories/{urllib.parse.quote(repo_id)}/pullrequests/{pr_id}/iterations?api-version=7.1"
            )
        iters = (it_data or {}).get("value") if isinstance(it_data, dict) else None
        if not iters:
            return [], []
        latest_id = max(int(i.get("id", 0)) for i in iters)

        ch_data = None
        if self.has_az:
            ch_data = self._invoke_git(
                "pullRequestIterationChanges",
                [
                    f"project={proj_name}",
                    f"repositoryId={repo_id}",
                    f"pullRequestId={pr_id}",
                    f"iterationId={latest_id}",
                ],
            )
        elif self.pat:
            ch_data = self._rest_json(
                f"{urllib.parse.quote(proj_name)}/_apis/git/repositories/{urllib.parse.quote(repo_id)}/pullrequests/{pr_id}/iterations/{latest_id}/changes?api-version=7.1"
            )
        entries = (ch_data or {}).get("changeEntries") if isinstance(ch_data, dict) else None
        if not entries:
            return [], []

        noise_files: list[str] = []
        candidates: list[tuple[str, str, str, str]] = []
        for entry in entries:
            item = entry.get("item") or {}
            if item.get("isFolder"):
                continue
            path = str(item.get("path") or "").lstrip("/")
            if not path:
                continue
            ctype = str(entry.get("changeType") or "edit").lower()
            if is_noise_file(path):
                noise_files.append(path)
                continue
            orig_path = str(entry.get("sourceServerItem") or item.get("path") or "").lstrip("/")
            candidates.append((classify_file(path), path, ctype, orig_path))

        tier_order = {"P1": 0, "P2": 1, "P3": 2}
        candidates.sort(key=lambda x: (tier_order.get(x[0], 9), x[1]))

        file_diffs: list[FileDiff] = []
        for tier, path, ctype, orig_path in candidates[:25]:
            old_txt = "" if "add" in ctype else self._fetch_blob(proj_name, repo_id, orig_path or path, tgt_commit)
            new_txt = "" if "delete" in ctype else self._fetch_blob(proj_name, repo_id, path, src_commit)
            diff_lines = list(
                difflib.unified_diff(
                    old_txt.splitlines(),
                    new_txt.splitlines(),
                    fromfile=f"a/{orig_path or path}",
                    tofile=f"b/{path}",
                    n=max(0, self.context_lines),
                    lineterm="",
                )
            )
            diff_text = "\n".join(diff_lines)
            adds, dels = count_diff_stats(diff_text)
            file_diffs.append(
                FileDiff(
                    path=path,
                    change_type=ctype,
                    additions=adds,
                    deletions=dels,
                    diff_text=compact_diff_block(diff_text),
                    tier=tier,
                    symbols=extract_symbols_from_diff(diff_text),
                    hunk_ranges=extract_hunk_ranges(diff_text),
                )
            )
        if len(candidates) > 25:
            self.warnings.append(f"Remote ADO diff capped at 25 priority files ({len(candidates)} total non-noise).")
        return file_diffs, noise_files


class GhProvider:
    def __init__(self, target: ParsedPrTarget, repo_dir: str, warnings: list[str]) -> None:
        self.target = target
        self.repo_dir = repo_dir
        self.warnings = warnings

    def fetch(self) -> PrContext | None:
        if not shutil.which("gh"):
            self.warnings.append("`gh` CLI not installed.")
            return None
        repo_flag = ["--repo", f"{self.target.owner}/{self.target.repo}"] if self.target.owner and self.target.repo else []
        pr_arg = [self.target.pr_id] if self.target.pr_id else []
        fields = "number,title,body,author,baseRefName,headRefName,headRefOid,url,commits,comments,reviews,statusCheckRollup"
        rc, out, err = run_cmd(["gh", "pr", "view", *pr_arg, *repo_flag, "--json", fields], cwd=self.repo_dir)
        if rc != 0:
            self.warnings.append(f"gh pr view failed: {err.strip()[:180]}")
            return None
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            return None

        pr_num = str(data.get("number") or self.target.pr_id or "")
        rc_d, raw_diff, err_d = run_cmd(["gh", "pr", "diff", pr_num, *repo_flag], cwd=self.repo_dir)
        if rc_d != 0:
            self.warnings.append(f"gh pr diff failed: {err_d.strip()[:180]}")
            raw_diff = ""

        file_diffs, noise_files = build_file_diffs_from_raw(raw_diff)
        commits_raw = [str(c.get("messageHeadline") or "") for c in (data.get("commits") or [])]
        threads: list[str] = []
        for rev in data.get("reviews") or []:
            body = str(rev.get("body") or "").strip()
            if body:
                user = (rev.get("author") or {}).get("login") or "reviewer"
                threads.append(f"{user} ({rev.get('state', '')}): {body[:220]}")
        for c in data.get("comments") or []:
            body = str(c.get("body") or "").strip()
            user = (c.get("author") or {}).get("login") or "user"
            if body and not any(b in user.lower() for b in ("bot", "actions", "codecov")):
                threads.append(f"{user}: {body[:220]}")

        ci_checks: list[dict[str, str]] = []
        has_fail = False
        has_pending = False
        for chk in data.get("statusCheckRollup") or []:
            name = chk.get("name") or chk.get("context") or "check"
            conc = str(chk.get("conclusion") or chk.get("state") or "").upper()
            if conc in {"FAILURE", "ERROR", "TIMED_OUT", "CANCELLED"}:
                st = "fail"
                has_fail = True
            elif conc in {"SUCCESS", "NEUTRAL", "SKIPPED"}:
                st = "pass"
            else:
                st = "pending"
                has_pending = True
            ci_checks.append({"name": str(name)[:60], "status": st})
        ci_summary = CiSummary(
            status="fail" if has_fail else "pending" if has_pending else "pass",
            checks=ci_checks[:10],
        ) if ci_checks else None

        title = str(data.get("title") or "").strip()
        return PrContext(
            provider="GitHub",
            pr_id=f"PR #{pr_num}",
            url=data.get("url") or self.target.url,
            title=title,
            description=str(data.get("body") or "").strip(),
            author=(data.get("author") or {}).get("login") or "unknown",
            repo=self.target.repo or "repo",
            source_branch=str(data.get("headRefName") or ""),
            target_branch=str(data.get("baseRefName") or ""),
            commits=prune_commits(commits_raw, title),
            threads=threads[:10],
            files=file_diffs,
            noise_files=noise_files,
            total_additions=sum(f.additions for f in file_diffs),
            total_deletions=sum(f.deletions for f in file_diffs),
            total_files_changed=len(file_diffs) + len(noise_files),
            head_sha=data.get("headRefOid"),
            ci=ci_summary,
        )


class GitLocalProvider:
    def __init__(self, repo_dir: str, base: str | None, head: str | None, context_lines: int, warnings: list[str]) -> None:
        self.repo_dir = repo_dir
        self.base = base
        self.head = head
        self.context_lines = context_lines
        self.warnings = warnings

    def _detect_base(self) -> str:
        if self.base:
            return self.base
        for cand in ("origin/main", "origin/master", "main", "master"):
            rc, _, _ = run_cmd(["git", "rev-parse", "--verify", cand], cwd=self.repo_dir)
            if rc == 0:
                return cand
        return "HEAD~1"

    def fetch(self) -> PrContext | None:
        if not is_git_repo(self.repo_dir):
            self.warnings.append(f"Not a git repository: {self.repo_dir}")
            return None
        head_ref = self.head or "HEAD"
        base_ref = self._detect_base()
        rc_b, branch_out, _ = run_cmd(["git", "rev-parse", "--abbrev-ref", head_ref], cwd=self.repo_dir)
        src_branch = branch_out.strip() if rc_b == 0 else head_ref

        if src_branch == normalize_branch(base_ref) and not self.base and not self.head:
            base_ref = "HEAD~1"

        _, head_sha_out, _ = run_cmd(["git", "rev-parse", head_ref], cwd=self.repo_dir)
        _, base_sha_out, _ = run_cmd(["git", "rev-parse", base_ref], cwd=self.repo_dir)
        u_flag = f"-U{max(0, self.context_lines)}"

        rc_d, diff_out, err_d = run_cmd(
            ["git", "diff", "-M", "-w", u_flag, f"{base_ref}...{head_ref}"], cwd=self.repo_dir
        )
        if rc_d != 0:
            rc_d, diff_out, err_d = run_cmd(
                ["git", "diff", "-M", "-w", u_flag, f"{base_ref}..{head_ref}"], cwd=self.repo_dir
            )
        if rc_d != 0:
            rc_d, diff_out, err_d = run_cmd(["git", "diff", "-M", "-w", u_flag, "HEAD"], cwd=self.repo_dir)
            if rc_d != 0:
                self.warnings.append(f"git diff failed: {err_d.strip()[:180]}")
                return None

        _, log_out, _ = run_cmd(["git", "log", "--format=%an%x1f%s", f"{base_ref}..{head_ref}"], cwd=self.repo_dir)
        commits_raw: list[str] = []
        author = "local"
        for ln in log_out.splitlines():
            parts = ln.split("\x1f", 1)
            if len(parts) == 2:
                if author == "local" and parts[0].strip():
                    author = parts[0].strip()
                commits_raw.append(parts[1].strip())

        title = commits_raw[0] if commits_raw else f"Changes on {src_branch}"
        repo_name = Path(self.repo_dir).resolve().name
        file_diffs, noise_files = build_file_diffs_from_raw(diff_out)
        return PrContext(
            provider="Git Local",
            pr_id=f"branch:{src_branch}",
            url=None,
            title=title,
            description="",
            author=author,
            repo=repo_name,
            source_branch=src_branch,
            target_branch=normalize_branch(base_ref),
            commits=prune_commits(commits_raw, title),
            threads=[],
            files=file_diffs,
            noise_files=noise_files,
            total_additions=sum(f.additions for f in file_diffs),
            total_deletions=sum(f.deletions for f in file_diffs),
            total_files_changed=len(file_diffs) + len(noise_files),
            head_sha=head_sha_out.strip() or None,
            base_sha=base_sha_out.strip() or None,
        )


def parse_jira_payload(key: str, raw: dict[str, Any], base_url: str | None = None) -> JiraContext:
    fields = raw.get("fields") if isinstance(raw.get("fields"), dict) else raw
    names_map = raw.get("names") if isinstance(raw.get("names"), dict) else {}

    title = str(fields.get("summary") or raw.get("summary") or "").strip()
    issue_type = str(((fields.get("issuetype") or {}).get("name")) or fields.get("issueType") or "")
    status = str(((fields.get("status") or {}).get("name")) or "")
    priority = str(((fields.get("priority") or {}).get("name")) or "")

    parent_obj = fields.get("parent") or {}
    parent = None
    if isinstance(parent_obj, dict) and parent_obj.get("key"):
        psummary = ((parent_obj.get("fields") or {}).get("summary")) or ""
        parent = f"{parent_obj['key']} {psummary}".strip()

    raw_desc = fields.get("description")
    description = adf_to_markdown(raw_desc) if isinstance(raw_desc, dict) else str(raw_desc or "").strip()

    ac_chunks: list[str] = []
    for k, val in fields.items():
        if not k.startswith("customfield_") and "acceptance" not in k.lower() and "criterio" not in k.lower():
            continue
        if not val:
            continue
        fname = str(names_map.get(k) or k).lower()
        rendered = adf_to_markdown(val) if isinstance(val, dict) else str(val).strip()
        if not rendered:
            continue
        looks_like_ac = (
            any(tok in fname for tok in ("acceptance", "criterio", "ac", "definition of done"))
            or ("- [ ]" in rendered or "given " in rendered.lower() or "cuando " in rendered.lower())
        )
        if looks_like_ac:
            ac_chunks.append(rendered)
    acceptance_criteria = "\n\n".join(ac_chunks)[:1400] if ac_chunks else None

    links: list[str] = []
    for lk in (fields.get("issuelinks") or [])[:8]:
        ltype = ((lk.get("type") or {}).get("outward")) or ((lk.get("type") or {}).get("name")) or "related"
        linked = lk.get("outwardIssue") or lk.get("inwardIssue") or {}
        if linked.get("key"):
            lsum = ((linked.get("fields") or {}).get("summary")) or ""
            links.append(f"{ltype}: {linked['key']} {lsum}".strip())

    raw_comments = []
    c_obj = fields.get("comment")
    if isinstance(c_obj, dict):
        raw_comments = c_obj.get("comments") or []
    elif isinstance(fields.get("comments"), list):
        raw_comments = fields.get("comments") or []

    comments: list[str] = []
    for c in reversed(raw_comments):
        author = str(((c.get("author") or {}).get("displayName")) or "user")
        if any(b in author.lower() for b in BOT_AUTHOR_HINTS):
            continue
        body_raw = c.get("body")
        body = adf_to_markdown(body_raw) if isinstance(body_raw, dict) else str(body_raw or "")
        body = re.sub(r"\s+", " ", body).strip()
        if body:
            comments.append(f"{author}: {body[:300]}")
        if len(comments) >= 5:
            break
    comments.reverse()

    url = None
    if base_url:
        url = f"{base_url.rstrip('/')}/browse/{key}"
    elif raw.get("self") and "/rest/api/" in str(raw.get("self")):
        root = str(raw["self"]).split("/rest/api/")[0]
        url = f"{root}/browse/{key}"

    return JiraContext(
        key=key,
        url=url,
        title=title,
        issue_type=issue_type,
        status=status,
        priority=priority,
        parent=parent,
        description=description[:2200],
        acceptance_criteria=acceptance_criteria,
        links=links,
        comments=comments,
    )


class JiraProvider:
    def __init__(self, warnings: list[str]) -> None:
        self.warnings = warnings
        self.has_acli = bool(shutil.which("acli"))
        self.base_url = (os.environ.get("JIRA_BASE_URL") or "").strip()
        self.email = (os.environ.get("JIRA_EMAIL") or "").strip()
        self.token = (os.environ.get("JIRA_API_TOKEN") or "").strip()

    def fetch(self, key: str) -> JiraContext | None:
        if self.has_acli:
            rc, out, err = run_cmd(["acli", "jira", "workitem", "view", key, "--json"])
            if rc == 0 and out.strip():
                try:
                    data = json.loads(out)
                    if isinstance(data, dict):
                        return parse_jira_payload(key, data, self.base_url or None)
                except json.JSONDecodeError:
                    pass
            rc2, out2, err2 = run_cmd(["acli", "jira", "--action", "getIssue", "--issue", key])
            if rc2 == 0 and out2.strip():
                return JiraContext(
                    key=key,
                    url=f"{self.base_url.rstrip('/')}/browse/{key}" if self.base_url else None,
                    title=key,
                    issue_type="",
                    status="",
                    priority="",
                    parent=None,
                    description=out2.strip()[:2200],
                    acceptance_criteria=None,
                    links=[],
                    comments=[],
                )
            self.warnings.append(f"acli failed for {key}: {(err or err2).strip()[:160]}")

        if self.base_url and self.token:
            headers = {"Accept": "application/json"}
            if self.email:
                b64 = base64.b64encode(f"{self.email}:{self.token}".encode("utf-8")).decode("ascii")
                headers["Authorization"] = f"Basic {b64}"
                ver = "3"
            else:
                headers["Authorization"] = f"Bearer {self.token}"
                ver = "2"
            url = f"{self.base_url.rstrip('/')}/rest/api/{ver}/issue/{urllib.parse.quote(key)}?expand=names"
            data, err = http_json(url, headers)
            if isinstance(data, dict):
                return parse_jira_payload(key, data, self.base_url)
            if err:
                self.warnings.append(err[:180])

        if not self.has_acli and not (self.base_url and self.token):
            self.warnings.append(f"Detected Jira key {key}, but neither `acli` nor JIRA_BASE_URL/JIRA_API_TOKEN is configured.")
        return None


def assemble_budgeted_diffs(
    files: list[FileDiff], max_diff_lines: int, max_lines_per_file: int
) -> tuple[list[FileDiff], list[FileDiff], list[str]]:
    tier_order = {"P1": 0, "P2": 1, "P3": 2}
    ordered = sorted(files, key=lambda f: (tier_order.get(f.tier, 9), -(f.additions + f.deletions), f.path))
    included: list[FileDiff] = []
    summarized: list[FileDiff] = []
    truncated_p1: list[str] = []
    used_lines = 0

    for f in ordered:
        lines = f.diff_text.splitlines()
        n = len(lines)
        remaining = max_diff_lines - used_lines
        if remaining >= 12 or not included:
            cap = min(max_lines_per_file, max(20, remaining))
            if n > cap:
                truncated = "\n".join(lines[:cap]) + f"\n... [truncated {n - cap} lines]"
                included.append(dataclasses.replace(f, diff_text=truncated))
                used_lines += cap
                if f.tier == "P1":
                    truncated_p1.append(f.path)
            else:
                included.append(f)
                used_lines += n
        else:
            summarized.append(f)
            if f.tier == "P1":
                truncated_p1.append(f.path)

    return included, summarized, truncated_p1


def build_meta_json(
    pr: PrContext | None,
    jira: JiraContext | None,
    repo_dir: str,
    included: list[FileDiff],
    summarized: list[FileDiff],
    truncated_p1: list[str],
    static_signals: dict[str, list[str]],
    test_names: list[dict[str, Any]],
    extracted_acs: list[dict[str, str]],
) -> dict[str, Any]:
    manifest: dict[str, Any] = {}
    if pr:
        for f in pr.files:
            manifest[f.path] = {
                "change_type": f.change_type,
                "tier": f.tier,
                "hunk_ranges": f.hunk_ranges,
            }
    return {
        "pr_id": pr.pr_id if pr else "PR",
        "pr_url": pr.url if pr else None,
        "provider": pr.provider if pr else None,
        "title": pr.title if pr else "PR Brief",
        "author": pr.author if pr else None,
        "repo": pr.repo if pr else None,
        "repo_dir": repo_dir if is_git_repo(repo_dir) else None,
        "source_branch": pr.source_branch if pr else None,
        "target_branch": pr.target_branch if pr else None,
        "head_sha": pr.head_sha if pr else None,
        "base_sha": pr.base_sha if pr else None,
        "stats": {
            "additions": pr.total_additions if pr else 0,
            "deletions": pr.total_deletions if pr else 0,
            "files_changed": pr.total_files_changed if pr else 0,
        },
        "jira": {
            "key": jira.key,
            "url": jira.url,
            "title": jira.title,
            "status": jira.status or None,
        } if jira else None,
        "ci": {
            "status": pr.ci.status,
            "checks": pr.ci.checks,
        } if (pr and pr.ci) else None,
        "coverage": {
            "included_diffs": len(included),
            "summarized": len(summarized),
            "filtered_noise": len(pr.noise_files) if pr else 0,
            "total_files": pr.total_files_changed if pr else 0,
            "has_jira": bool(jira),
            "truncated_p1": truncated_p1,
        },
        "static_signals": static_signals,
        "test_names": test_names,
        "extracted_acs": extracted_acs,
        "manifest": manifest,
    }


def render_context_pack(
    pr: PrContext | None,
    jira: JiraContext | None,
    spec_text: str | None,
    included: list[FileDiff],
    summarized: list[FileDiff],
    static_signals: dict[str, list[str]],
    test_names: list[dict[str, Any]],
    extracted_acs: list[dict[str, str]],
    warnings: list[str],
    since_sha: str | None,
) -> str:
    out: list[str] = ["# PR Context Pack", ""]

    if pr:
        out.append("## PR Metadata (already stored in pr-meta.json — do not repeat in LLM JSON)")
        out.append(f"- **Provider**: {pr.provider} | **ID**: {pr.pr_id}")
        if pr.url:
            out.append(f"- **URL**: {pr.url}")
        out.append(f"- **Title**: {pr.title}")
        out.append(f"- **Author**: {pr.author} | **Repo**: {pr.repo}")
        out.append(f"- **Branch**: `{pr.source_branch}` -> `{pr.target_branch}`" + (f" (incremental since `{since_sha[:10]}`)" if since_sha else ""))
        out.append(f"- **Totals**: +{pr.total_additions} -{pr.total_deletions} across {pr.total_files_changed} files")
        if pr.ci:
            chk_summary = ", ".join(f"{c['name']}={c['status']}" for c in pr.ci.checks[:6])
            out.append(f"- **CI / Policies**: `{pr.ci.status}` ({chk_summary})")
        jira_desc_for_dedupe = jira.description if jira else (spec_text or "")
        out.append(f"- **Description**: {dedupe_description(pr.description, jira_desc_for_dedupe)}")
        if pr.commits:
            out.append("- **Commits (pruned)**:")
            for c in pr.commits:
                out.append(f"  - {c}")
        if pr.threads:
            out.append("- **Active Review Threads**:")
            for t in pr.threads:
                out.append(f"  - {t}")
        out.append("")

    if jira:
        out.append(f"## Jira Spec ({jira.key})")
        if jira.url:
            out.append(f"- **URL**: {jira.url}")
        out.append(f"- **Summary**: {jira.title}")
        meta_bits = [b for b in (jira.issue_type, jira.status, jira.priority) if b]
        if meta_bits:
            out.append(f"- **Meta**: {' | '.join(meta_bits)}")
        if jira.parent:
            out.append(f"- **Parent**: {jira.parent}")
        if jira.description:
            out.append("\n### Description\n" + jira.description)
        if jira.acceptance_criteria:
            out.append("\n### Acceptance Criteria\n" + jira.acceptance_criteria)
        if jira.links:
            out.append("\n### Linked Issues")
            for lk in jira.links:
                out.append(f"- {lk}")
        if jira.comments:
            out.append("\n### Recent Comments")
            for cm in jira.comments:
                out.append(f"- {cm}")
        out.append("")
    elif spec_text:
        out.append("## Manual Spec")
        out.append(spec_text.strip()[:2500])
        out.append("")

    if extracted_acs:
        out.append("## Extracted Acceptance Criteria (validate 1-to-1)")
        for ac in extracted_acs:
            out.append(f"- **{ac['id']}**: {ac['text']}")
        out.append("")

    non_empty_signals = {k: v for k, v in static_signals.items() if v}
    if non_empty_signals:
        out.append("## Static Signals (0-token deterministic scan)")
        for k, vals in non_empty_signals.items():
            out.append(f"- **{k}**: {', '.join(vals)}")
        out.append("")

    if test_names:
        out.append("## Tests Touched (0-token scan across P3 files)")
        for item in test_names:
            out.append(f"- `{item['file']}`: {', '.join(item['tests'])}")
        out.append("")

    noise_count = len(pr.noise_files) if pr else 0
    if pr and (included or summarized):
        out.append("## Code Diffs (Prioritized P1 -> P3, compacted)")
        for f in included:
            sym = f" | symbols: {', '.join(f.symbols)}" if f.symbols else ""
            out.append(f"\n### [{f.tier}] `{f.path}` ({f.change_type}, +{f.additions}/-{f.deletions}{sym})")
            out.append("```diff")
            out.append(f.diff_text)
            out.append("```")
        if summarized:
            out.append("\n## Summarized Files (Outside Diff Budget)")
            for f in summarized:
                sym = f" | symbols: {', '.join(f.symbols)}" if f.symbols else ""
                out.append(f"- [{f.tier}] `{f.path}` (+{f.additions}/-{f.deletions}{sym})")
        if pr.noise_files:
            sample = ", ".join(pr.noise_files[:8])
            more = f" (+{len(pr.noise_files) - 8} more)" if len(pr.noise_files) > 8 else ""
            out.append(f"\n_Omitted {len(pr.noise_files)} noise/generated files: {sample}{more}_")
        out.append("")
    elif pr:
        out.append("## Code Diffs\n_(No non-noise diff hunks found)_\n")

    if warnings:
        out.append("## Collector Warnings")
        for w in warnings:
            out.append(f"- {w}")
        out.append("")

    body = "\n".join(out)
    est_tokens = max(1, len(body) // 4)
    footer = (
        f"---\n"
        f"Stats: ~{est_tokens} est_tokens | included_diffs={len(included)} | "
        f"summarized={len(summarized)} | filtered_noise={noise_count} | warnings={len(warnings)}"
    )
    return body + footer + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Collect compact PR + Jira context with zero LLM tokens.")
    p.add_argument("--pr", help="PR URL (ADO/GitHub) or numeric ID.")
    p.add_argument("--jira", help="Explicit Jira issue key (e.g. PAY-412).")
    p.add_argument("--spec-file", help="Path to local spec/ticket markdown/text file.")
    p.add_argument("--spec-text", help="Inline spec/ticket text.")
    p.add_argument("--repo-dir", default=os.getcwd(), help="Local git repo directory (default: cwd).")
    p.add_argument("--base", help="Base git ref for local diff mode.")
    p.add_argument("--head", help="Head git ref for local diff mode.")
    p.add_argument("--since", help="Incremental mode: diff only since this commit SHA.")
    p.add_argument("--org", help="Override Azure DevOps organization URL.")
    p.add_argument("--project", help="Override Azure DevOps project name.")
    p.add_argument("--repo", help="Override repository name.")
    p.add_argument("--context-lines", type=int, default=1, help="Unified diff context lines (default: 1).")
    p.add_argument("--max-diff-lines", type=int, default=500, help="Max total diff lines included (default: 500).")
    p.add_argument("--max-lines-per-file", type=int, default=120, help="Max diff lines per single file (default: 120).")
    p.add_argument("--cache-dir", help="Optional cache directory to detect unchanged (pr_id, head_sha) HTML hits.")
    p.add_argument("--output", help="Write output markdown to path instead of stdout.")
    p.add_argument("--meta-output", help="Write factual pr-meta.json to path.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    warnings: list[str] = []
    repo_dir = os.path.abspath(args.repo_dir)

    target = parse_pr_url(args.pr, repo_dir=repo_dir)
    if args.org:
        target.org_url = args.org
    if args.project:
        target.project = args.project
    if args.repo:
        target.repo = args.repo

    pr_ctx: PrContext | None = None
    if target.provider == "ado":
        pr_ctx = AdoProvider(target, repo_dir, args.context_lines, args.since, warnings).fetch()
    elif target.provider == "github":
        pr_ctx = GhProvider(target, repo_dir, warnings).fetch()

    if pr_ctx is None and is_git_repo(repo_dir):
        base_override = args.since or args.base
        pr_ctx = GitLocalProvider(repo_dir, base_override, args.head, args.context_lines, warnings).fetch()

    # Zero-token cache check if unchanged head_sha
    if args.cache_dir and pr_ctx and pr_ctx.head_sha and not args.since:
        cache_file = Path(args.cache_dir) / f"{slugify_cache_key(pr_ctx.pr_id, pr_ctx.head_sha)}.html"
        if cache_file.exists():
            print(f"CACHE_HIT: {cache_file}")
            return 0

    spec_text: str | None = args.spec_text
    if args.spec_file:
        spec_path = Path(args.spec_file)
        if spec_path.exists():
            spec_text = spec_path.read_text(encoding="utf-8", errors="replace")
        else:
            warnings.append(f"Spec file not found: {args.spec_file}")

    jira_ctx: JiraContext | None = None
    jira_key = extract_jira_key(
        args.jira,
        pr_ctx.source_branch if pr_ctx else "",
        pr_ctx.title if pr_ctx else "",
        pr_ctx.description if pr_ctx else "",
        pr_ctx.commits if pr_ctx else [],
    )
    if jira_key and not spec_text:
        jira_ctx = JiraProvider(warnings).fetch(jira_key)

    if pr_ctx is None and jira_ctx is None and not spec_text:
        sys.stderr.write("Error: could not collect PR, local git diff, or Jira/spec context.\n")
        for w in warnings:
            sys.stderr.write(f"  - {w}\n")
        return 1

    all_files = pr_ctx.files if pr_ctx else []
    static_signals = extract_static_signals(all_files)
    test_names = extract_test_names(all_files)
    extracted_acs = extract_acceptance_criteria(
        jira_ctx.description if jira_ctx else (spec_text or ""),
        jira_ctx.acceptance_criteria if jira_ctx else None,
    )
    included, summarized, truncated_p1 = assemble_budgeted_diffs(
        all_files,
        max(40, args.max_diff_lines),
        max(20, args.max_lines_per_file),
    )

    pack = render_context_pack(
        pr_ctx, jira_ctx, spec_text, included, summarized,
        static_signals, test_names, extracted_acs, warnings, args.since,
    )

    meta_obj = build_meta_json(
        pr_ctx, jira_ctx, repo_dir, included, summarized, truncated_p1,
        static_signals, test_names, extracted_acs,
    )

    meta_out_path = args.meta_output
    if not meta_out_path and args.output:
        p = Path(args.output)
        meta_out_path = str(p.with_suffix(".meta.json"))
    if meta_out_path:
        mp = Path(meta_out_path)
        mp.parent.mkdir(parents=True, exist_ok=True)
        mp.write_text(json.dumps(meta_obj, ensure_ascii=False, indent=2), encoding="utf-8")

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(pack, encoding="utf-8")
        print(f"Wrote context pack to {out_path} ({len(pack)} bytes)" + (f" and meta to {meta_out_path}" if meta_out_path else ""))
    else:
        sys.stdout.write(pack)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
