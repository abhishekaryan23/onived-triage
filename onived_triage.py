#!/usr/bin/env python3
"""
onived_triage.py — Zero-dependency CVE & SBOM triage CLI and GitHub Action.

Extracts CVE identifiers from CLI arguments, plain-text lists, or SBOM/scanner JSON
(CycloneDX, Trivy, Grype, SPDX) and prioritizes them via Onived Threat Intelligence
(`POST https://onived.org/api/triage`).
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

DEFAULT_ENDPOINT = "https://onived.org/api/triage"
SUPPORT_URL = "https://buymeacoffee.com/abhishekaryan23"
USER_AGENT = "onived-triage/1.0 (+https://github.com/abhishekaryan23/onived-triage)"
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
MAX_BATCH_CVES = 50


def extract_cves_from_text(text: str) -> list[str]:
    """Extracts unique, order-preserved uppercase CVE IDs from arbitrary text."""
    seen: set[str] = set()
    ordered: list[str] = []
    for match in CVE_RE.findall(text or ""):
        cid = match.upper()
        if cid not in seen:
            seen.add(cid)
            ordered.append(cid)
    return ordered


def extract_cves_from_sbom(raw_text: str) -> list[str]:
    """Extracts unique CVE IDs from CycloneDX, Trivy, Grype, SPDX JSON, or text fallback."""
    seen: set[str] = set()
    ordered: list[str] = []

    def _add(candidate: Any) -> None:
        if not isinstance(candidate, str):
            return
        for cid in extract_cves_from_text(candidate):
            if cid not in seen:
                seen.add(cid)
                ordered.append(cid)

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        return extract_cves_from_text(raw_text)

    if isinstance(data, dict):
        # CycloneDX: vulnerabilities[].id
        for vuln in data.get("vulnerabilities") or []:
            if isinstance(vuln, dict):
                _add(vuln.get("id"))
        # Trivy: Results[].Vulnerabilities[].VulnerabilityID
        for result in data.get("Results") or []:
            if isinstance(result, dict):
                for vuln in result.get("Vulnerabilities") or []:
                    if isinstance(vuln, dict):
                        _add(vuln.get("VulnerabilityID"))
        # Grype: matches[].vulnerability.id + matches[].relatedVulnerabilities[].id
        for m in data.get("matches") or []:
            if isinstance(m, dict):
                vuln = m.get("vulnerability")
                if isinstance(vuln, dict):
                    _add(vuln.get("id"))
                for rel in m.get("relatedVulnerabilities") or []:
                    if isinstance(rel, dict):
                        _add(rel.get("id"))
        # Pre-parsed list shapes (`cve_ids` / `ids`)
        for key in ("cve_ids", "ids"):
            vals = data.get(key)
            if isinstance(vals, list):
                for v in vals:
                    _add(v)

    if not ordered:
        return extract_cves_from_text(raw_text)
    return ordered


def collect_cve_ids(
    cves_arg: str = "",
    file_path: str = "",
    sbom_path: str = "",
    max_items: int = MAX_BATCH_CVES,
) -> list[str]:
    """Combines deduplicated CVE IDs across CLI string, text file, and SBOM inputs."""
    combined: list[str] = []
    seen: set[str] = set()

    def _extend(items: list[str]) -> None:
        for cid in items:
            if cid not in seen:
                seen.add(cid)
                combined.append(cid)

    if cves_arg:
        _extend(extract_cves_from_text(cves_arg))
    if file_path:
        _extend(extract_cves_from_text(Path(file_path).read_text(encoding="utf-8")))
    if sbom_path:
        _extend(extract_cves_from_sbom(Path(sbom_path).read_text(encoding="utf-8")))

    return combined[: max(1, int(max_items))]


def request_triage(
    cve_ids: list[str],
    endpoint: str = DEFAULT_ENDPOINT,
    timeout: float = 20.0,
    max_retries: int = 3,
    opener: Any = urllib.request.urlopen,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Calls Onived batch triage API with exponential backoff and Retry-After handling."""
    payload = json.dumps({"cve_ids": cve_ids[:MAX_BATCH_CVES]}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
    )

    last_exc: Exception | None = None
    for attempt in range(max_retries):
        try:
            with opener(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw)
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code in (429, 500, 502, 503, 504) and attempt < max_retries - 1:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    delay = float(retry_after) if retry_after else (2**attempt) + random.uniform(0.0, 0.5)
                except ValueError:
                    delay = float(2**attempt)
                sleeper(min(delay, 30.0))
                continue
            body = ""
            try:
                body = exc.read().decode("utf-8", errors="ignore")
            except Exception:
                pass
            raise RuntimeError(f"Onived triage API returned HTTP {exc.code}: {body[:300]}") from exc
        except urllib.error.URLError as exc:
            last_exc = exc
            if attempt < max_retries - 1:
                sleeper((2**attempt) + random.uniform(0.0, 0.5))
                continue
            raise RuntimeError(f"Failed to reach Onived triage API: {exc.reason}") from exc

    raise RuntimeError(f"Onived triage API failed after {max_retries} attempts: {last_exc}")


def render_markdown_report(report: dict[str, Any]) -> str:
    """Renders a concise, actionable Markdown triage summary for CLI and GitHub Step Summary."""
    summary = report.get("summary") or {}
    ranked = report.get("ranked") or []
    cutoff_nodes = report.get("recommended_cutoff_nodes") or []
    missing = report.get("missing_cve_ids") or []

    lines = [
        "## Onived CVE & SBOM Triage Report",
        "",
        (
            f"- **Matched:** {report.get('matched_count', len(ranked))}/{report.get('requested_count', len(ranked))} | "
            f"**P0 Emergency:** {summary.get('p0_emergency', 0)} | "
            f"**P1 Urgent:** {summary.get('p1_urgent', 0)} | "
            f"**CISA KEV:** {summary.get('kev_count', 0)} | "
            f"**Public PoC:** {summary.get('public_poc_count', 0)} | "
            f"**Active Exploit Chains:** {summary.get('active_chain_count', 0)}"
        ),
        "",
        "| CVE | Tier | Score | CVSS | EPSS | KEV | PoC | Cutoff Node | Advisory |",
        "|---|---|---:|---:|---:|:---:|:---:|:---:|---|",
    ]

    for item in ranked:
        cid = str(item.get("cve_id") or "")
        tier = str(item.get("priority_tier") or "P3_STANDARD")
        score = int(item.get("triage_score") or 0)
        cvss = float(item.get("cvss") or 0.0)
        epss = float(item.get("epss_score") or 0.0) * 100.0
        kev = "YES" if item.get("cisa_kev") else "no"
        poc = "YES" if item.get("has_public_poc") else "no"
        cutoff = "YES" if item.get("is_chain_cutoff_node") else "-"
        url = str(item.get("onived_url") or f"https://onived.org/cve/{cid.lower()}/")
        lines.append(
            f"| `{cid}` | **{tier}** | {score}/100 | {cvss:.1f} | {epss:.1f}% | {kev} | {poc} | {cutoff} | [Advisory]({url}) |"
        )

    if cutoff_nodes:
        lines.extend(["", "### High-Leverage Exploit Chain Cutoff Nodes"])
        for node in cutoff_nodes[:5]:
            lines.append(f"- `{node.get('cve_id')}`: {node.get('rationale')}")

    if missing:
        lines.extend(["", f"_Not yet indexed on Onived: {', '.join(missing)}_"])

    lines.extend(["", f"_Powered by [Onived Threat Intelligence](https://onived.org) • Support independent security tooling: {SUPPORT_URL}_"])
    return "\n".join(lines) + "\n"


def evaluate_policy(
    report: dict[str, Any],
    fail_on_kev: bool = False,
    fail_min_score: int | None = None,
) -> tuple[bool, list[str]]:
    """Checks optional CI policy gates (fail on KEV or score >= threshold)."""
    reasons: list[str] = []
    summary = report.get("summary") or {}
    ranked = report.get("ranked") or []

    kev_count = int(summary.get("kev_count") or 0)
    if fail_on_kev and kev_count > 0:
        reasons.append(f"Policy gate failed: {kev_count} CISA KEV vulnerability(s) detected.")

    if fail_min_score is not None and fail_min_score > 0:
        hits = [item.get("cve_id") for item in ranked if int(item.get("triage_score") or 0) >= fail_min_score]
        if hits:
            reasons.append(
                f"Policy gate failed: {len(hits)} CVE(s) reached triage score >= {fail_min_score}: {', '.join(hits[:5])}."
            )

    return len(reasons) == 0, reasons


def _write_github_outputs(output_path: str, report: dict[str, Any]) -> None:
    if not output_path:
        return
    summary = report.get("summary") or {}
    p = Path(output_path)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(f"kev-count={int(summary.get('kev_count') or 0)}\n")
        fh.write(f"p0-count={int(summary.get('p0_emergency') or 0)}\n")
        fh.write(f"matched-count={int(report.get('matched_count') or 0)}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prioritize CVEs and SBOM findings via Onived Threat Intelligence.")
    parser.add_argument("--cves", default="", help="Comma/space-separated CVE IDs (max 50)")
    parser.add_argument("--file", default="", help="Path to text/CSV file containing CVE IDs")
    parser.add_argument("--sbom", default="", help="Path to CycloneDX, Trivy, Grype, or SPDX JSON scan")
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT, help="Onived batch triage endpoint")
    parser.add_argument("--json", action="store_true", dest="json_output", help="Emit raw JSON report to stdout")
    parser.add_argument("--fail-on-kev", action="store_true", help="Exit 1 if any CVE is in CISA KEV")
    parser.add_argument("--fail-min-score", type=int, default=0, help="Exit 1 if any CVE reaches this triage score (1-100)")
    parser.add_argument("--summary-file", default="", help="Markdown summary path (defaults to GITHUB_STEP_SUMMARY when --write-summary is set)")
    parser.add_argument("--write-summary", action="store_true", help="Append Markdown report to GITHUB_STEP_SUMMARY or --summary-file")
    parser.add_argument("--write-github-output", action="store_true", help="Write kev-count, p0-count, matched-count to GITHUB_OUTPUT")
    args = parser.parse_args(argv)

    cve_ids = collect_cve_ids(cves_arg=args.cves, file_path=args.file, sbom_path=args.sbom)
    if not cve_ids:
        msg = "No CVE IDs found in provided inputs."
        if args.json_output:
            print(json.dumps({"requested_count": 0, "matched_count": 0, "ranked": [], "message": msg}))
        else:
            print(msg)
        if args.write_github_output:
            _write_github_outputs(os.getenv("GITHUB_OUTPUT", ""), {"matched_count": 0, "summary": {}})
        return 0

    report = request_triage(cve_ids, endpoint=args.endpoint)
    md = render_markdown_report(report)

    if args.json_output:
        print(json.dumps(report, indent=2))
    else:
        print(md, end="")

    summary_target = args.summary_file or (os.getenv("GITHUB_STEP_SUMMARY", "") if args.write_summary else "")
    if summary_target:
        with Path(summary_target).open("a", encoding="utf-8") as fh:
            fh.write(md)

    if args.write_github_output:
        _write_github_outputs(os.getenv("GITHUB_OUTPUT", ""), report)

    passed, reasons = evaluate_policy(
        report,
        fail_on_kev=args.fail_on_kev,
        fail_min_score=args.fail_min_score if args.fail_min_score > 0 else None,
    )
    if not passed:
        for r in reasons:
            print(r, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
