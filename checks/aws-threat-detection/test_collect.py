import json
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws import security_hub
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, set_env


FOLDER = Path(__file__).parent
REGION = "us-west-2"
CONTROL_IDS = {"GuardDuty.1", "GuardDuty.5", "Inspector.1", "Inspector.2", "Inspector.4"}
ACCOUNT_IDS = {"GuardDuty.1", "GuardDuty.5", "Inspector.1", "Inspector.2", "Inspector.4"}
OBSERVED_RESOURCE = "arn:aws:guardduty:us-west-2:example:detector/example-resource"
OBSERVED_CONTROL = "GuardDuty.1"


class ThreatControlCollectionTests(unittest.TestCase):
    def setUp(self):
        self.collect = runpy.run_path(str(FOLDER / "collect"))["collect"]
        self.enterContext(set_env(RSC_CHECK="aws-threat-detection", AWS_PROFILE="fixture-read"))
        self.enterContext(patch.object(security_hub.environment, "load", return_value={"regions": [REGION]}))
        self.enterContext(patch.object(security_hub, "read_exceptions", return_value={
            "exceptions": [], "provenance": {"local": True, "file": "exceptions.yaml"},
        }))

    def test_declared_threat_controls_have_expected_scopes(self):
        controls = security_hub.read_controls(FOLDER / "controls.yaml")
        self.assertEqual({row["id"] for row in controls}, CONTROL_IDS)
        self.assertEqual({row["id"] for row in controls if row["scope"] == "account"}, ACCOUNT_IDS)

    def test_threat_control_failure_retains_scoped_evidence(self):
        def metadata(*flags):
            ids = flags[flags.index("--security-control-ids") + 1:]
            self.assertEqual(set(ids), CONTROL_IDS)
            return {"SecurityControls": [{"SecurityControlId": id_, "SecurityControlStatus": "ENABLED",
                                          "Title": f"Fixture for {id_}", "SeverityRating": "HIGH"}
                                         for id_ in ids]}

        def findings(*flags):
            filters = json.loads(flags[flags.index("--filters") + 1])
            self.assertIn({"Comparison": "EQUALS", "Value": OBSERVED_CONTROL},
                          filters["ComplianceSecurityControlId"])
            return {"Findings": [{"Compliance": {"SecurityControlId": OBSERVED_CONTROL, "Status": "FAILED"},
                                  "Resources": [{"Id": OBSERVED_RESOURCE}],
                                  "UpdatedAt": "2026-01-03T03:04:05.000Z"}]}

        aws = FakeAws({("securityhub", "batch-get-security-controls", REGION): metadata,
                       ("securityhub", "get-findings", REGION): findings})
        with patch.object(security_hub, "Aws", return_value=aws), patch.object(security_hub, "require_hub") as ready:
            evidence = self.collect("example")
        ready.assert_called_once_with(aws, REGION)
        self.assertEqual(evidence["target"], "example")
        self.assertEqual(evidence["regions"][0]["region"], REGION)
        controls = {row["id"]: row for row in evidence["regions"][0]["controls"]}
        self.assertEqual(controls[OBSERVED_CONTROL]["scope"], "account")
        self.assertEqual(controls[OBSERVED_CONTROL]["findings"], [
            {"resource": OBSERVED_RESOURCE, "status": "FAILED", "updated_at": "2026-01-03T03:04:05.000Z"},
        ])

    def test_missing_threat_control_metadata_raises(self):
        aws = FakeAws({("securityhub", "batch-get-security-controls", REGION): {"SecurityControls": []}})
        with patch.object(security_hub, "Aws", return_value=aws), patch.object(security_hub, "require_hub"):
            with self.assertRaisesRegex(CollectionError, "control metadata"):
                self.collect("example")
