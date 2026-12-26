# onived-triage

Zero-dependency CVE & SBOM prioritization CLI and GitHub Action powered by [Onived Threat Intelligence](https://onived.org).

Prioritizes CVEs from CycloneDX, Trivy, Grype, SPDX JSON reports, or raw CVE lists using:
- **CISA KEV** active exploitation status
- **FIRST EPSS** 30-day exploitation probability & momentum
- **Public PoC / Nuclei** template availability
- **Multi-stage exploit-chain cutoff leverage** (`recommended_cutoff_nodes`)
- Direct links to human-readable advisories, clean `.md` context feeds, and Sigma/YARA/WAF rules

---

## GitHub Action Usage

```yaml
name: CVE Triage
on: [pull_request, workflow_dispatch]

jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: abhishekaryan23/onived-triage@main
        with:
          sbom: trivy-results.json
          fail-on-kev: "true"
          fail-min-score: "75"
```

---

## CLI Usage (Zero Dependencies — Python 3.9+ Stdlib Only)

```bash
# Direct CVE list
python3 onived_triage.py --cves CVE-2026-34197,CVE-2026-154418

# From Trivy / Grype / CycloneDX JSON output
python3 onived_triage.py --sbom sbom.json --fail-on-kev

# Machine-readable JSON output
python3 onived_triage.py --cves CVE-2026-34197 --json
```

---

## Connect AI Agents via Remote MCP

Onived exposes a public, stateless Streamable HTTP MCP server (`/.well-known/mcp.json`):

```json
{
  "mcpServers": {
    "onived-threat-intel": {
      "url": "https://onived.org/mcp"
    }
  }
}
```

Tools exposed: `lookup_cve`, `search_cves`, `get_threat_radar`, `get_exploit_chains`, `batch_triage_cves`.

- **Threat Radar (Pre-KEV Early Warnings):** https://onived.org/radar/
- **Live Daily Threat Feeds:** https://github.com/abhishekaryan23/onived-threat-feeds
- **OpenAPI 3.1 Spec:** https://onived.org/openapi.json
- **Agent Directory (`llms.txt`):** https://onived.org/llms.txt

---

## Support Independent Security Research

If `onived-triage` or Onived helps secure your pipeline or agents, please consider supporting independent development at:
- **Buy Me a Coffee:** https://buymeacoffee.com/abhishekaryan23
- **Sponsorship & High-Volume Access:** https://onived.org/sponsor
