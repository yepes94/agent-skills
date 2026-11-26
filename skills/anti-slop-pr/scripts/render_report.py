#!/usr/bin/env python3
"""Merge factual pr-meta.json, validate citations, deduplicate, and render standalone HTML (v3)."""

from __future__ import annotations

import argparse
import html
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

FILLER_STRINGS = {
    "", "none", "n/a", "na", "ninguno", "ninguna", "sin cambios", "no aplica",
    "sin brechas", "ok", "cumplido", "yes", "si", "sí", "-", "—",
}

SEVERITY_RANK = {"critical": 0, "question": 1, "improvement": 2}
REQ_PRIORITY_RANK = {"missing": 0, "partial": 1, "unverified": 2, "extra": 3, "met": 4}
VALID_VERDICTS = {"approve", "approve_with_notes", "needs_discussion", "changes_requested"}
VALID_REQ_STATUS = {"met", "partial", "missing", "unverified", "extra"}
VALID_TEST_STATUS = {"tested", "untested", "na"}
VALID_DIFF_LINE_TYPES = {"ctx", "del", "add"}


def tokenize(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]{2,}", (text or "").lower()) if len(t) > 2}


def overlap_ratio(a: str, b: str) -> float:
    ta, tb = tokenize(a), tokenize(b)
    if not ta or not tb:
        return 0.0
    inter = len(ta & tb)
    return max(inter / len(ta | tb), inter / min(len(ta), len(tb)))


def is_filler(val: Any) -> bool:
    if val is None:
        return True
    s = re.sub(r"\s+", " ", str(val).strip().lower())
    return s in FILLER_STRINGS


def slugify_cache_key(pr_id: str, head_sha: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9._-]+", "_", pr_id.strip()).strip("_") or "pr"
    return f"{s}_{head_sha[:12]}"


def parse_citation(cite: str | None) -> tuple[str, int | None, int | None]:
    """Parse 'path/to/file.ts:14-31' or 'path/to/file.ts -> fn()' -> (path, start, end)."""
    if not cite:
        return "", None, None
    clean = cite.strip().split("->", 1)[0].strip().lstrip("/")
    m = re.match(r"^([^:\s]+):(\d+)(?:-(\d+))?", clean)
    if m:
        start = int(m.group(2))
        end = int(m.group(3)) if m.group(3) else start
        return m.group(1), start, end
    return clean.split()[0] if clean else "", None, None


def verify_citation(
    cite: str | None, manifest: dict[str, Any] | None, repo_dir: str | None
) -> bool | None:
    """Return True if verified in diff manifest/repo, False if not found, None if no manifest."""
    if not cite or not manifest:
        return None
    path, start, end = parse_citation(cite)
    if not path:
        return None

    # Exact or suffix match in diff manifest
    matched_entry = manifest.get(path)
    if matched_entry is None:
        for k, v in manifest.items():
            if k.endswith(f"/{path}") or path.endswith(f"/{k}"):
                matched_entry = v
                path = k
                break

    if matched_entry is not None:
        if start is None:
            return True
        ranges = matched_entry.get("hunk_ranges") or []
        if not ranges:
            return True
        for r_start, r_end in ranges:
            # Allow ±15 lines around touched hunks for surrounding function signatures
            if start <= (r_end + 15) and (end or start) >= max(1, r_start - 15):
                return True
        return False

    # Fallback: check if referenced file exists in local repo checkout (e.g. external context file)
    if repo_dir:
        candidate = Path(repo_dir) / path
        if candidate.is_file():
            if start is None:
                return True
            try:
                line_count = sum(1 for _ in candidate.open("r", encoding="utf-8", errors="ignore"))
                return 1 <= start <= line_count
            except OSError:
                return True
    return False


def sanitize_snippet(raw: Any, fallback_loc: str | None) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    raw_lines = raw.get("lines")
    if not isinstance(raw_lines, list) or not raw_lines:
        return None
    lines_out: list[dict[str, Any]] = []
    for ln in raw_lines[:8]:
        if not isinstance(ln, dict):
            continue
        ltype = str(ln.get("type") or "ctx").lower().strip()
        if ltype not in VALID_DIFF_LINE_TYPES:
            ltype = "ctx"

        def _parse_int(v: Any) -> int | None:
            if isinstance(v, bool) or v is None:
                return None
            if isinstance(v, int):
                return v
            if isinstance(v, str) and v.strip().isdigit():
                return int(v.strip())
            return None

        lines_out.append({
            "type": ltype,
            "old": _parse_int(ln.get("old")),
            "new": _parse_int(ln.get("new")),
            "code": str(ln.get("code") or ""),
        })
    if not lines_out:
        return None
    file_name = str(raw.get("file") or "").strip()
    if not file_name and fallback_loc:
        file_name = fallback_loc.split(":", 1)[0].strip()
    hunk = raw.get("hunk")
    return {
        "file": file_name,
        "hunk": str(hunk).strip() if hunk and not is_filler(hunk) else None,
        "lines": lines_out,
    }


def merge_factual_meta(raw: dict[str, Any], factual: dict[str, Any] | None) -> dict[str, Any]:
    if not factual:
        return raw
    merged = dict(raw)
    llm_meta = dict(merged.get("meta") or {})
    meta: dict[str, Any] = {
        "pr_id": factual.get("pr_id") or llm_meta.get("pr_id") or "PR",
        "pr_url": factual.get("pr_url") or llm_meta.get("pr_url"),
        "provider": factual.get("provider") or llm_meta.get("provider"),
        "title": factual.get("title") or llm_meta.get("title") or "PR Brief",
        "author": factual.get("author") or llm_meta.get("author"),
        "repo": factual.get("repo") or llm_meta.get("repo"),
        "repo_dir": factual.get("repo_dir") or llm_meta.get("repo_dir"),
        "source_branch": factual.get("source_branch") or llm_meta.get("source_branch"),
        "target_branch": factual.get("target_branch") or llm_meta.get("target_branch"),
        "head_sha": factual.get("head_sha") or llm_meta.get("head_sha"),
        "stats": factual.get("stats") or llm_meta.get("stats") or {},
        "jira": factual.get("jira") if factual.get("jira") is not None else llm_meta.get("jira"),
        "ci": factual.get("ci") if factual.get("ci") is not None else llm_meta.get("ci"),
        "coverage": factual.get("coverage") if factual.get("coverage") is not None else llm_meta.get("coverage"),
        "verdict": llm_meta.get("verdict") or "approve_with_notes",
        "verdict_reason": llm_meta.get("verdict_reason") or "",
    }
    merged["meta"] = meta
    return merged


def sanitize_report(
    raw: dict[str, Any], factual_meta: dict[str, Any] | None = None
) -> tuple[dict[str, Any], list[str]]:
    notices: list[str] = []
    data: dict[str, Any] = merge_factual_meta(raw, factual_meta)
    manifest = (factual_meta or {}).get("manifest") if isinstance(factual_meta, dict) else None
    repo_dir = (data.get("meta") or {}).get("repo_dir")

    # Meta normalization
    meta = dict(data.get("meta") or {})
    pr_title = str(meta.get("title") or "").strip()
    meta["title"] = pr_title or "PR Brief"
    if meta.get("verdict") not in VALID_VERDICTS:
        meta["verdict"] = "approve_with_notes"
    stats = dict(meta.get("stats") or {})
    meta["stats"] = {
        "additions": int(stats.get("additions") or 0),
        "deletions": int(stats.get("deletions") or 0),
        "files_changed": int(stats.get("files_changed") or 0),
    }

    jira = meta.get("jira")
    if isinstance(jira, dict) and jira.get("key"):
        j_title = str(jira.get("title") or "").strip()
        if not j_title or is_filler(j_title) or overlap_ratio(pr_title, j_title) >= 0.70:
            if j_title:
                notices.append("Suppressed redundant meta.jira.title (>=70% overlap with meta.title).")
            jira = {**jira, "title": None}
        meta["jira"] = jira
    else:
        meta["jira"] = None
    data["meta"] = meta

    # TL;DR length check
    tldr = str(data.get("tldr") or "").strip()
    if len(tldr) > 450:
        notices.append(f"tldr is {len(tldr)} chars (recommended <=420 chars for zero-slop conciseness).")
    data["tldr"] = tldr

    # Alerts first so requirements can cross-link by stable post-sort index
    alerts_in = [a for a in (data.get("alerts") or []) if isinstance(a, dict) and str(a.get("title") or "").strip()]
    alerts_indexed: list[tuple[int, dict[str, Any]]] = []
    for orig_idx, a in enumerate(alerts_in):
        sev = str(a.get("severity") or "question").lower().strip()
        if sev not in SEVERITY_RANK:
            sev = "question"
        loc = a.get("location")
        loc_str = str(loc).strip() if loc and not is_filler(loc) else None
        ask = a.get("ask")
        verified = verify_citation(loc_str, manifest, repo_dir)
        if verified is False:
            notices.append(f"[citation-check] Unverified alert location: {loc_str}")
        alerts_indexed.append((orig_idx, {
            "severity": sev,
            "title": str(a.get("title") or "").strip(),
            "detail": str(a.get("detail") or "").strip(),
            "location": loc_str,
            "citation_verified": verified,
            "ask": str(ask).strip() if ask and not is_filler(ask) else None,
            "snippet": sanitize_snippet(a.get("snippet"), loc_str),
        }))
    alerts_indexed.sort(key=lambda pair: SEVERITY_RANK[pair[1]["severity"]])

    alerts_out: list[dict[str, Any]] = []
    orig_to_new_alert: dict[int, int] = {}
    imp_count = 0
    for orig_idx, a in alerts_indexed:
        if a["severity"] == "improvement":
            imp_count += 1
            if imp_count > 2:
                continue
        orig_to_new_alert[orig_idx] = len(alerts_out)
        alerts_out.append(a)
    if imp_count > 2:
        notices.append(f"Trimmed {imp_count - 2} excess improvement alert(s) (max 2 allowed).")
    data["alerts"] = alerts_out

    # Requirements: validate citations, map alert_ref, sort non-met first, null filler gaps
    reqs_out: list[dict[str, Any]] = []
    for item in data.get("requirements") or []:
        if not isinstance(item, dict):
            continue
        req_txt = str(item.get("requirement") or "").strip()
        if not req_txt:
            continue
        status = str(item.get("status") or "met").lower().strip()
        if status not in VALID_REQ_STATUS:
            status = "partial"
        test_st = str(item.get("test_status") or "").lower().strip()
        if test_st not in VALID_TEST_STATUS:
            test_st = None
        ev = str(item.get("evidence") or "").strip() or None
        ev_verified = verify_citation(ev, manifest, repo_dir)
        if ev_verified is False:
            notices.append(f"[citation-check] Unverified requirement evidence: {ev}")

        alert_ref = item.get("alert_ref")
        mapped_ref: int | None = None
        if isinstance(alert_ref, int) and alert_ref in orig_to_new_alert:
            mapped_ref = orig_to_new_alert[alert_ref]

        gap = item.get("gap")
        if status == "met" or is_filler(gap):
            gap = None
        else:
            gap = str(gap).strip()
            # Suppress redundant gap prose if it duplicates the linked alert's title/detail
            if mapped_ref is not None:
                linked = alerts_out[mapped_ref]
                if overlap_ratio(gap, linked["title"] + " " + linked["detail"]) >= 0.65:
                    gap = None

        req_id = str(item.get("id") or "").strip() or None
        reqs_out.append({
            "id": req_id,
            "requirement": req_txt,
            "status": status,
            "test_status": test_st,
            "evidence": ev,
            "citation_verified": ev_verified,
            "gap": gap,
            "alert_ref": mapped_ref,
        })
    reqs_out.sort(key=lambda r: REQ_PRIORITY_RANK.get(r["status"], 9))
    data["requirements"] = reqs_out

    # Changes: deduplicate files per intent group
    changes_out: list[dict[str, Any]] = []
    for grp in data.get("changes") or []:
        if not isinstance(grp, dict) or not str(grp.get("intent") or "").strip():
            continue
        seen_paths: set[str] = set()
        files_out: list[dict[str, Any]] = []
        for f in grp.get("files") or []:
            if not isinstance(f, dict):
                continue
            fpath = str(f.get("path") or "").strip()
            if not fpath or fpath in seen_paths:
                continue
            seen_paths.add(fpath)
            files_out.append({
                "path": fpath,
                "role": str(f.get("role") or "").strip(),
            })
        mech = grp.get("mechanism")
        changes_out.append({
            "intent": str(grp.get("intent") or "").strip(),
            "why": str(grp.get("why") or "").strip(),
            "mechanism": str(mech).strip() if mech and not is_filler(mech) else None,
            "files": files_out,
        })
    data["changes"] = changes_out

    # Production impact
    prod = dict(data.get("production") or {})
    has_impact = bool(prod.get("has_runtime_impact"))
    if not has_impact:
        data["production"] = {"has_runtime_impact": False}
    else:
        clean_surfaces: list[dict[str, str]] = []
        seen_surf: set[tuple[str, str]] = set()
        for s in prod.get("surfaces") or []:
            if not isinstance(s, dict):
                continue
            kind = str(s.get("kind") or "api").lower().strip()
            detail = str(s.get("detail") or "").strip()
            if is_filler(detail):
                continue
            key = (kind, detail.lower())
            if key in seen_surf:
                continue
            seen_surf.add(key)
            clean_surfaces.append({"kind": kind, "detail": detail})

        bd = prod.get("behavior_delta")
        clean_bd = None
        if isinstance(bd, dict) and (not is_filler(bd.get("before")) or not is_filler(bd.get("after"))):
            clean_bd = {
                "before": str(bd.get("before") or "").strip(),
                "after": str(bd.get("after") or "").strip(),
            }

        iib = prod.get("if_it_breaks")
        clean_iib = None
        if isinstance(iib, dict) and (not is_filler(iib.get("check")) or not is_filler(iib.get("rollback"))):
            clean_iib = {
                "check": str(iib.get("check") or "").strip(),
                "rollback": str(iib.get("rollback") or "").strip(),
            }

        blast = prod.get("blast_radius")
        data["production"] = {
            "has_runtime_impact": True,
            "behavior_delta": clean_bd,
            "blast_radius": str(blast).strip() if blast and not is_filler(blast) else None,
            "surfaces": clean_surfaces,
            "if_it_breaks": clean_iib,
        }

    # Optional quick verification steps (max 3)
    steps_out: list[dict[str, str]] = []
    for st in (data.get("verification_steps") or [])[:3]:
        if not isinstance(st, dict):
            continue
        cmd = str(st.get("command") or "").strip()
        lbl = str(st.get("label") or "").strip()
        if not cmd and not lbl:
            continue
        steps_out.append({"label": lbl or "Comprobar", "command": cmd})
    data["verification_steps"] = steps_out

    return data, notices


def escape_json_for_html_script(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def open_in_browser(path: Path) -> None:
    system = platform.system()
    try:
        if system == "Darwin":
            subprocess.Popen(["open", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif system == "Windows":
            os.startfile(str(path))  # type: ignore[attr-defined]
        else:
            subprocess.Popen(["xdg-open", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"Warning: could not open browser automatically: {exc}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render anti-slop PR JSON into self-contained HTML.")
    parser.add_argument("input", help="Path to input JSON file, or '-' for stdin.")
    parser.add_argument("--meta", help="Optional factual pr-meta.json produced by collect_pr_context.py.")
    parser.add_argument("--cache-dir", help="Optional cache directory to store standalone HTML keyed by (pr_id, head_sha).")
    parser.add_argument("--output", "-o", required=True, help="Output HTML file path.")
    parser.add_argument("--embed", action="store_true", help="Render with data-embed='true' for inline host rendering.")
    parser.add_argument("--open", action="store_true", help="Open rendered HTML in the default browser.")
    args = parser.parse_args(argv)

    try:
        raw_text = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
        raw_obj = json.loads(raw_text)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"Error reading JSON input: {exc}\n")
        return 1

    if not isinstance(raw_obj, dict):
        sys.stderr.write("Error: root JSON value must be an object.\n")
        return 1

    factual_meta: dict[str, Any] | None = None
    if args.meta:
        try:
            factual_meta = json.loads(Path(args.meta).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"Warning: could not read --meta file {args.meta}: {exc}\n")

    sanitized, notices = sanitize_report(raw_obj, factual_meta)
    for note in notices:
        sys.stderr.write(f"[anti-slop-sanitizer] {note}\n")

    template_path = Path(__file__).resolve().parent.parent / "assets" / "template.html"
    if not template_path.exists():
        sys.stderr.write(f"Error: template not found at {template_path}\n")
        return 1

    tpl = template_path.read_text(encoding="utf-8")
    meta = sanitized["meta"]
    pr_id = meta.get("pr_id") or "PR"
    page_title = html.escape(f"{pr_id} · {meta.get('title', 'PR Brief')}")
    html_attrs = ' data-embed="true"' if args.embed else ""
    json_payload = escape_json_for_html_script(sanitized)

    rendered = (
        tpl.replace("{{HTML_ATTRS}}", html_attrs)
        .replace("{{PAGE_TITLE}}", page_title)
        .replace("{{REPORT_DATA_JSON}}", json_payload)
    )

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")
    print(f"Rendered HTML brief to {out_path}")

    if args.cache_dir and not args.embed and meta.get("head_sha"):
        cdir = Path(args.cache_dir)
        cdir.mkdir(parents=True, exist_ok=True)
        cfile = cdir / f"{slugify_cache_key(str(pr_id), str(meta['head_sha']))}.html"
        cfile.write_text(rendered, encoding="utf-8")

    if args.open and not args.embed:
        open_in_browser(out_path.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
