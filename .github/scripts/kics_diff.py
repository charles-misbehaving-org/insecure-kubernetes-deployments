#!/usr/bin/env python3
"""
kics_diff.py - Diff two KICS JSON scan results and generate a GitHub PR comment.

Usage:
    python3 kics_diff.py <base.json> <pr.json> <base_ref> <head_ref> <output.md>

Exits 0 always (finding new issues is expected; the workflow controls pass/fail).
"""
import json
import sys
from pathlib import Path

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "TRACE"]
SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
    "INFO":     "⚪",
    "TRACE":    "⚫",
}

# HTML comment used to find-and-update the comment on subsequent pushes.
MARKER = "<!-- kics-security-scan -->"

# GitHub PR comment hard limit is 65,536 chars.
MAX_CHARS = 60_000


def load(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        return {"queries": []}


def base_similarity_ids(results: dict) -> set:
    return {
        f["similarity_id"]
        for q in results.get("queries", [])
        for f in q.get("files", [])
    }


def new_findings(base: dict, pr: dict) -> list:
    """
    Return queries from `pr` that contain at least one finding whose
    similarity_id does not appear anywhere in `base`.  Each returned query
    dict has its `files` list filtered to only the truly-new findings.
    """
    base_sims = base_similarity_ids(base)
    sev_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    results = []
    for q in pr.get("queries", []):
        novel = [f for f in q.get("files", []) if f["similarity_id"] not in base_sims]
        if novel:
            results.append({**q, "files": novel})
    results.sort(key=lambda q: sev_rank.get(q.get("severity", ""), 99))
    return results


def finding_count(queries: list) -> int:
    return sum(len(q.get("files", [])) for q in queries)


def truncate_cell(text: str, limit: int = 80) -> str:
    text = text.replace("|", "\\|").replace("\n", " ").strip()
    return text[:limit] + "…" if len(text) > limit else text


def render_comment(base: dict, pr: dict, novel: list, base_ref: str, head_ref: str) -> str:
    total_base = finding_count(base.get("queries", []))
    total_pr   = finding_count(pr.get("queries", []))
    total_new  = finding_count(novel)

    sev_counts: dict[str, int] = {}
    for q in novel:
        s = q.get("severity", "UNKNOWN")
        sev_counts[s] = sev_counts.get(s, 0) + len(q["files"])

    lines = [
        MARKER,
        "## KICS IaC Security Scan",
        "",
        f"Comparing **`{base_ref}`** → **`{head_ref}`**",
        "",
        "| | Base branch | PR branch | New in this PR |",
        "|---|:---:|:---:|:---:|",
        f"| Findings | {total_base} | {total_pr} | **{total_new}** |",
        "",
    ]

    if not novel:
        lines.append("✅ **No new security findings introduced by this PR.**")
    else:
        sev_summary = " &nbsp;·&nbsp; ".join(
            f"{SEVERITY_EMOJI[s]} **{sev_counts[s]}** {s}"
            for s in SEVERITY_ORDER if s in sev_counts
        )
        lines += [
            f"> ⚠️ **{total_new} new finding(s) introduced by this PR**",
            f"> {sev_summary}",
            "",
        ]

        for sev in SEVERITY_ORDER:
            qs = [q for q in novel if q.get("severity") == sev]
            if not qs:
                continue
            count = sum(len(q["files"]) for q in qs)
            emoji = SEVERITY_EMOJI[sev]

            lines += [
                "<details>",
                f"<summary>{emoji} <strong>{sev}</strong> — {count} finding(s)</summary>",
                "",
            ]

            for q in qs:
                cwe = f" &nbsp;·&nbsp; CWE-{q['cwe']}" if q.get("cwe") else ""
                ref_link = f" &nbsp;·&nbsp; [Reference]({q['query_url']})" if q.get("query_url") else ""
                lines += [
                    f"#### {q['query_name']}",
                    f"> {q.get('description', '')}",
                    f"> `{q.get('category', '')}` &nbsp;·&nbsp; `{q.get('platform', '')}`{cwe}{ref_link}",
                    "",
                    "| File | Line | Resource | Issue type | Expected | Actual |",
                    "|------|-----:|----------|------------|----------|--------|",
                ]
                for f in q["files"]:
                    fname    = f["file_name"].lstrip("./\\")
                    resource = f.get("resource_name") or f.get("resource_type") or "—"
                    expected = truncate_cell(f.get("expected_value", ""))
                    actual   = truncate_cell(f.get("actual_value",   ""))
                    lines.append(
                        f"| `{fname}` | {f['line']} | `{resource}` "
                        f"| {f.get('issue_type', '')} | {expected} | {actual} |"
                    )
                lines.append("")

            lines += ["</details>", ""]

    lines += [
        "---",
        "<sub>Powered by [KICS](https://kics.io) — Keeping Infrastructure as Code Secure</sub>",
    ]

    body = "\n".join(lines)
    if len(body) > MAX_CHARS:
        note = (
            "\n\n> ⚠️ _Comment truncated — run KICS locally for full output: "
            "`kics scan -p . --report-formats json -o ./kics-results`_"
        )
        body = body[: MAX_CHARS - len(note)] + note
    return body


def main() -> None:
    if len(sys.argv) != 6:
        sys.exit(
            f"Usage: {sys.argv[0]} <base.json> <pr.json> <base_ref> <head_ref> <output.md>"
        )

    base_json, pr_json, base_ref, head_ref, output_md = sys.argv[1:]

    base  = load(base_json)
    pr    = load(pr_json)
    novel = new_findings(base, pr)

    comment = render_comment(base, pr, novel, base_ref, head_ref)
    Path(output_md).write_text(comment, encoding="utf-8")

    print(f"Base findings : {finding_count(base.get('queries', []))}")
    print(f"PR findings   : {finding_count(pr.get('queries', []))}")
    print(f"New findings  : {finding_count(novel)}")
    print(f"Comment → {output_md}")


if __name__ == "__main__":
    main()
