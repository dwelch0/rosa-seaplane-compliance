import json
import re
import sys
import unittest
from unittest.mock import patch
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tool import checks, fedramp, render, sdr


class ReportBoundaryTests(unittest.TestCase):
    def test_denials_are_private_and_safe_to_embed(self):
        message = "</script><b>private fixture</b>"
        target = {"result":"fail", "denials":[{"rule":"fixture", "kind":"violation", "message":message}]}
        latest = {"run_id":"20261129T021503Z", "environment":"fixture", "covers_date":"2026-11-28",
                  "checks":{"merges-approved":{"kind":"event","result":"fail","targets":{"fixture-target":target}}}}
        doc, metrics = sdr.build(fedramp.ROOT, [latest], datetime(2026,11,29,tzinfo=timezone.utc))
        report = render.report(fedramp.ROOT, doc, metrics, [latest], [])
        self.assertNotIn(message,report)
        payload = re.search(r'<script type="application/json" id="data">(.*?)</script>',report).group(1)
        self.assertEqual(json.loads(payload)["run"],latest)
        shared = render.shared(doc,metrics)
        for private in ("private fixture","fixture-target"):
            self.assertNotIn(private,shared)

    def test_history_uses_actual_rule_mappings_and_latest_run_for_the_day(self):
        catalog = checks.load()
        rule = "VDR-TFR-MVX"
        catalog["aws-audit-logging"]["requirements"].append({"id": rule, "why": "Fixture mapping."})
        runs = [{"run_id": run_id, "environment": "fixture", "covers_date": day,
                 "checks": {"aws-audit-logging": {"result": result, "targets": {}}}}
                for run_id, day, result in [
                    ("20261127T010000Z", "2026-11-26", "pass"),
                    ("20261127T020000Z", "2026-11-26", "fail"),
                    ("20261129T010000Z", "2026-11-28", "incomplete"),
                ]]
        with patch.object(checks, "load", return_value=catalog):
            doc, metrics = sdr.build(fedramp.ROOT, runs, datetime(2026, 11, 29, tzinfo=timezone.utc))
            report = render.report(fedramp.ROOT, doc, metrics, runs, [])
        payload = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', report)[1])
        self.assertEqual(payload["ruleDays"], {rule: {"2026-11-26": "fail", "2026-11-28": "unknown"}})
        self.assertGreater(len(payload["rules"]), len(payload["ruleDays"]))

    def test_shared_assessment_formats_inline_text_and_escapes_markup(self):
        doc = {
            "metadata": {"version": "1", "lastUpdated": "2026-11-29", "updateSource": "fixture"},
            "certificationPackageOverviewUri": "https://example.invalid/package",
            "keySecurityIndicators": [],
            "fedRampRequirements": [{
                "frrID": "fixture", "frrImplementationStatus": "Implemented",
                "frrAssessment": ["Checked `<sample>`.", "**Verified** in <production>."],
            }],
        }
        html = render.shared(doc, {"ksis": {}})
        self.assertIn("<li>Checked <code>&lt;sample&gt;</code>.</li>", html)
        self.assertIn("<li><strong>Verified</strong> in &lt;production&gt;.</li>", html)
