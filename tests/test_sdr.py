import json
import re
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tool import checks, fedramp, history, leaks, render, sdr


class SDRTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ["checks", "fedramp", "sdr"]:
            shutil.copytree(fedramp.ROOT / name, self.root / name)
        self.now = datetime(2026, 11, 29, tzinfo=timezone.utc)
        self.catalog = checks.load(self.root)
        results = {key: {"kind": c["kind"], "result": "pass", "targets": {
            "sensitive-target": {"result": "pass", "denials": []}}} for key,c in self.catalog.items()}
        self.run = dict(run_id="20261129T021503Z", environment="fixture", covers_date="2026-11-28", checks=results)
        folder = self.root / "runs/2026-11-28/20261129T021503Z"
        folder.mkdir(parents=True)
        (folder / "results.json").write_text(json.dumps(self.run))

    def test_schema_coverage_counts_and_privacy(self):
        narratives = {
            "KSI-CMT-VTD": {"gaps": []},
            "KSI-CMT-RMV": {"gaps": []},
            "KSI-CMT-LMC": {"measures": ""},
            "KSI-IAM-SNU": {"measures": "Fixture credential check.", "gaps": ["Fixture coverage gap."]},
        }
        for key, fields in narratives.items():
            (self.root / f"sdr/ksi/{key}.yaml").write_text(
                yaml.safe_dump({"id": key, "reviewed": False, **fields})
            )
        doc, metrics = sdr.build(self.root, history.records(self.root), self.now)
        sdr.validate(doc, self.root)
        ksis = {r["ksiId"]:r for r in doc["keySecurityIndicators"]}
        self.assertEqual(len(ksis),46)
        self.assertEqual(ksis["KSI-CMT-VTD"]["ksiImplementationStatus"], "Implemented")
        self.assertEqual(ksis["KSI-IAM-SNU"]["ksiImplementationStatus"], "Partially Implemented")
        self.assertEqual(ksis["KSI-CMT-RMV"]["ksiImplementationStatus"], "Implemented")
        self.assertEqual(ksis["KSI-CMT-LMC"]["ksiImplementation"][0], "Not yet written.")
        self.assertTrue(ksis["KSI-IAM-SNU"]["ksiImplementation"][0].startswith("[Draft] "))
        self.assertTrue(all(r["ksiAssessment"] == [] for r in ksis.values()))
        self.assertEqual({r["frrID"] for r in doc["fedRampRequirements"]},
                         set(fedramp.applicable_rules(fedramp.dataset(), checks.sources(self.root)[1])))
        text = json.dumps([doc,metrics])
        leaks.guard(text)
        self.assertNotIn("sensitive-target",text)
        self.assertNotIn("evidenceLocation",text)
        self.assertEqual(metrics["ksis"]["KSI-IAM-SNU"]["last_30"]["pass"], 1)

    def test_missing_check_and_manual_or_automated_rule(self):
        self.run["checks"].pop("merges-approved")
        rule = "VDR-TFR-MVX"
        (self.root / f"sdr/rules/{rule}.yaml").write_text(f"id: {rule}\nstatus: Partially Implemented\n")
        def built():
            return sdr.build(self.root, [self.run], self.now, "https://example.invalid")[0]
        doc = built()
        def status(doc):
            return next(r["frrImplementationStatus"] for r in doc["fedRampRequirements"] if r["frrID"] == rule)
        self.assertEqual(status(doc), "Partially Implemented")
        self.assertIn("evidenceLocation",json.dumps(doc))
        row = next(r for r in doc["keySecurityIndicators"] if r["ksiId"] == "KSI-CMT-VTD")
        self.assertEqual(row["ksiImplementationStatus"], "Partially Implemented")
        p = self.root / "checks/no-long-term-keys/check.yaml"
        check = yaml.safe_load(p.read_text())
        check["requirements"].append({"id":rule,"why":"Fixture mapping."})
        p.write_text(yaml.safe_dump(check))
        self.assertEqual(status(built()), "Implemented")

    def test_source_schema_reports_the_file_and_invalid_field(self):
        for folder, key, fields, problem in [
            ("ksi", "KSI-CMT-VTD", "meausres: example", "meausres"),
            ("ksi", "KSI-CMT-VTD", "reviewed: 'false'", "$.reviewed"),
            ("ksi", "KSI-CMT-VTD", "gaps: pending", "$.gaps"),
            ("ksi", "KSI-CMT-VTD", "implementation: example", "implementation"),
            ("rules", "VDR-TFR-MVX", "status: Done", "$.status"),
            ("rules", "VDR-TFR-MVX", "automation: example", "automation"),
            ("rules", "VDR-TFR-MVX", "evidence: [{description: Procedure}]", "location"),
        ]:
            with self.subTest(fields=fields):
                path = self.root / "sdr" / folder / f"{key}.yaml"
                path.write_text(f"id: {key}\n{fields}\n")
                with self.assertRaises(ValueError) as caught:
                    checks.sources(self.root)
                self.assertIn(str(path), str(caught.exception))
                self.assertIn(problem, str(caught.exception))
                path.unlink()

    def test_coverage_reports_missing_and_unwritten_applicable_sources(self):
        ksi = "sdr/ksi/KSI-CMT-LMC.yaml"
        rule = "sdr/rules/VDR-TFR-MVX.yaml"
        (self.root / ksi).write_text("id: KSI-CMT-LMC\nmeasures: '  '\ngaps: ['']\n")
        (self.root / rule).unlink(missing_ok=True)

        def report():
            doc, metrics = sdr.build(self.root, [self.run], self.now)
            html = render.report(self.root, doc, metrics, [self.run], [])
            payload = json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', html)[1])
            return payload["documentation"]

        initial = report()
        self.assertEqual(initial["KSI-CMT-LMC"], "No text")
        self.assertEqual(initial["VDR-TFR-MVX"], "Missing file")
        (self.root / rule).write_text("id: VDR-TFR-MVX\nowner: team\nreviewed: true\nstatus: Implemented\n")
        self.assertEqual(report()["VDR-TFR-MVX"], "No text")

        (self.root / ksi).write_text("id: KSI-CMT-LMC\nreviewed: false\ngaps: [Alerting planned for phase B.]\n")
        (self.root / rule).write_text("id: VDR-TFR-MVX\nreviewed: true\nevidence: [{description: Review log, location: log}]\n")
        updated = report()
        self.assertEqual(updated["KSI-CMT-LMC"], "Draft")
        self.assertEqual(updated["VDR-TFR-MVX"], "Reviewed")
        with (self.root / "sdr/rules/not-applicable.yaml").open("a") as exclusions:
            exclusions.write("\nVDR-TFR-MVX: Outside the test scope.\n")
        (self.root / rule).unlink()
        self.assertNotIn("VDR-TFR-MVX", report())
