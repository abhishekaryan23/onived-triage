import io
import json
import sys
import tempfile
import unittest
import urllib.error
from email.message import Message
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import onived_triage  # noqa: E402


class _MockResponse:
    def __init__(self, body: dict):
        self._raw = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestOnivedTriage(unittest.TestCase):
    def test_extracts_cyclonedx_trivy_grype_sboms(self):
        cdx = json.dumps({"vulnerabilities": [{"id": "CVE-2026-34197"}, {"id": "cve-2026-154418"}]})
        self.assertEqual(onived_triage.extract_cves_from_sbom(cdx), ["CVE-2026-34197", "CVE-2026-154418"])

        trivy = json.dumps(
            {
                "Results": [
                    {
                        "Vulnerabilities": [
                            {"VulnerabilityID": "CVE-2026-1111"},
                            {"VulnerabilityID": "CVE-2026-2222"},
                        ]
                    }
                ]
            }
        )
        self.assertEqual(onived_triage.extract_cves_from_sbom(trivy), ["CVE-2026-1111", "CVE-2026-2222"])

        grype = json.dumps(
            {
                "matches": [
                    {
                        "vulnerability": {"id": "CVE-2026-3333"},
                        "relatedVulnerabilities": [{"id": "CVE-2026-4444"}],
                    }
                ]
            }
        )
        self.assertEqual(onived_triage.extract_cves_from_sbom(grype), ["CVE-2026-3333", "CVE-2026-4444"])

    def test_retry_on_429_and_render_markdown_and_policy_gates(self):
        calls = {"n": 0}
        sample_report = {
            "requested_count": 2,
            "matched_count": 2,
            "missing_cve_ids": [],
            "summary": {
                "p0_emergency": 1,
                "p1_urgent": 1,
                "p2_elevated": 0,
                "p3_standard": 0,
                "kev_count": 1,
                "public_poc_count": 1,
                "active_chain_count": 2,
            },
            "ranked": [
                {
                    "cve_id": "CVE-2026-34197",
                    "priority_tier": "P0_EMERGENCY",
                    "triage_score": 95,
                    "cvss": 9.8,
                    "epss_score": 0.91,
                    "cisa_kev": True,
                    "has_public_poc": True,
                    "is_chain_cutoff_node": True,
                    "onived_url": "https://onived.org/cve/cve-2026-34197/",
                }
            ],
            "recommended_cutoff_nodes": [
                {
                    "cve_id": "CVE-2026-34197",
                    "chains_disrupted": 2,
                    "rationale": "Patching CVE-2026-34197 severs 2 exploit chain(s).",
                }
            ],
        }

        def fake_opener(req, timeout=20.0):
            calls["n"] += 1
            if calls["n"] == 1:
                hdrs = Message()
                hdrs["Retry-After"] = "1"
                raise urllib.error.HTTPError(
                    req.full_url,
                    429,
                    "Too Many Requests",
                    hdrs,
                    io.BytesIO(b"{}"),
                )
            return _MockResponse(sample_report)

        sleeps: list[float] = []
        res = onived_triage.request_triage(
            ["CVE-2026-34197"],
            opener=fake_opener,
            sleeper=sleeps.append,
        )
        self.assertEqual(calls["n"], 2)
        self.assertEqual(sleeps, [1.0])
        self.assertEqual(res["matched_count"], 2)

        md = onived_triage.render_markdown_report(sample_report)
        self.assertIn("CVE-2026-34197", md)
        self.assertIn("P0_EMERGENCY", md)
        self.assertIn("https://buymeacoffee.com/abhishekaryan23", md)

        ok_kev, reasons_kev = onived_triage.evaluate_policy(sample_report, fail_on_kev=True)
        self.assertFalse(ok_kev)
        self.assertTrue(reasons_kev)

        ok_score, reasons_score = onived_triage.evaluate_policy(sample_report, fail_min_score=90)
        self.assertFalse(ok_score)
        self.assertTrue(reasons_score)

    def test_empty_input_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty_file = Path(tmp) / "empty.txt"
            empty_file.write_text("no vulnerabilities listed here\n", encoding="utf-8")
            rc = onived_triage.main(["--file", str(empty_file), "--json"])
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
