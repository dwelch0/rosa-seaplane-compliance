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
CONTROL_IDS = {
    "EC2.1", "EC2.3", "EC2.7", "EC2.182", "S3.1", "S3.2", "S3.3", "S3.5", "S3.8", "RDS.1", "RDS.2",
    "RDS.3", "RDS.27", "KMS.5", "SNS.4", "SQS.1", "SQS.3", "Lambda.1", "ELB.1", "ELB.17", "ELB.18",
    "APIGateway.11", "CloudFront.3",
}


class DataProtectionCollectionTests(unittest.TestCase):
    def setUp(self):
        self.collect = runpy.run_path(str(FOLDER / "collect"))["collect"]
        self.enterContext(set_env(RSC_CHECK="aws-data-protection", AWS_PROFILE="fixture-read"))
        self.enterContext(patch.object(security_hub.environment, "load", return_value={"regions": [REGION]}))
        self.enterContext(patch.object(security_hub, "read_exceptions", return_value={
            "exceptions": [], "provenance": {"local": True, "file": "exceptions.yaml"},
        }))

    def test_declared_data_protection_controls_include_account_settings(self):
        rows = security_hub.read_controls(FOLDER / "controls.yaml")
        self.assertEqual({row["id"] for row in rows}, CONTROL_IDS)
        self.assertEqual({row["id"] for row in rows if row["scope"] == "account"}, {"EC2.7", "EC2.182", "S3.1"})

    def test_ebs_default_encryption_failure_reaches_the_account_evidence(self):
        def metadata(*flags):
            ids = flags[flags.index("--security-control-ids") + 1:]
            self.assertEqual(set(ids), CONTROL_IDS)
            return {"SecurityControls": [{"SecurityControlId": id_, "SecurityControlStatus": "ENABLED",
                                          "Title": f"Fixture for {id_}", "SeverityRating": "HIGH"}
                                         for id_ in ids]}

        def findings(*flags):
            filters = json.loads(flags[flags.index("--filters") + 1])
            if not any(row["Value"] == "EC2.7" for row in filters["ComplianceSecurityControlId"]):
                return {"Findings": []}
            return {"Findings": [{"Compliance": {"SecurityControlId": "EC2.7", "Status": "FAILED"},
                                  "Resources": [{"Id": "example-account"}],
                                  "UpdatedAt": "2026-01-03T03:04:05.000Z"}]}

        aws = FakeAws({("securityhub", "batch-get-security-controls", REGION): metadata,
                       ("securityhub", "get-findings", REGION): findings})
        with patch.object(security_hub, "Aws", return_value=aws), patch.object(security_hub, "require_hub") as ready:
            evidence = self.collect("example")
        ready.assert_called_once_with(aws, REGION)
        controls = {row["id"]: row for row in evidence["regions"][0]["controls"]}
        self.assertEqual(controls["EC2.7"]["scope"], "account")
        self.assertEqual(controls["EC2.7"]["findings"], [
            {"resource": "example-account", "status": "FAILED", "updated_at": "2026-01-03T03:04:05.000Z"},
        ])
        self.assertEqual(controls["S3.1"]["findings"], [])

    def test_missing_data_protection_control_metadata_raises(self):
        aws = FakeAws({("securityhub", "batch-get-security-controls", REGION): {"SecurityControls": []}})
        with patch.object(security_hub, "Aws", return_value=aws), patch.object(security_hub, "require_hub"):
            with self.assertRaisesRegex(CollectionError, "control metadata"):
                self.collect("example")
