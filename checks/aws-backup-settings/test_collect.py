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
CONTROL_IDS = {"DynamoDB.2", "DynamoDB.6", "RDS.7", "RDS.8", "RDS.11", "ElastiCache.1", "Backup.1"}


class BackupSettingsCollectionTests(unittest.TestCase):
    def setUp(self):
        self.collect = runpy.run_path(str(FOLDER / "collect"))["collect"]
        self.enterContext(set_env(RSC_CHECK="aws-backup-settings", AWS_PROFILE="fixture-read"))
        self.enterContext(patch.object(security_hub.environment, "load", return_value={"regions": [REGION]}))
        self.enterContext(patch.object(security_hub, "read_exceptions", return_value={
            "exceptions": [], "provenance": {"local": True, "file": "exceptions.yaml"},
        }))

    def test_declared_backup_controls_cover_recovery_and_deletion_protection(self):
        rows = security_hub.read_controls(FOLDER / "controls.yaml")
        self.assertEqual({row["id"] for row in rows}, CONTROL_IDS)
        self.assertEqual({row["scope"] for row in rows}, {"resource"})

    def test_disabled_point_in_time_recovery_reaches_the_resource_evidence(self):
        def metadata(*flags):
            ids = flags[flags.index("--security-control-ids") + 1:]
            self.assertEqual(set(ids), CONTROL_IDS)
            return {"SecurityControls": [{"SecurityControlId": id_, "SecurityControlStatus": "ENABLED",
                                          "Title": f"Fixture for {id_}", "SeverityRating": "HIGH"}
                                         for id_ in ids]}

        def findings(*flags):
            filters = json.loads(flags[flags.index("--filters") + 1])
            if not any(row["Value"] == "DynamoDB.2" for row in filters["ComplianceSecurityControlId"]):
                return {"Findings": []}
            return {"Findings": [{"Compliance": {"SecurityControlId": "DynamoDB.2", "Status": "FAILED"},
                                  "Resources": [{"Id": "example-table"}],
                                  "UpdatedAt": "2026-01-03T03:04:05.000Z"}]}

        aws = FakeAws({("securityhub", "batch-get-security-controls", REGION): metadata,
                       ("securityhub", "get-findings", REGION): findings})
        with patch.object(security_hub, "Aws", return_value=aws), patch.object(security_hub, "require_hub") as ready:
            evidence = self.collect("example")
        ready.assert_called_once_with(aws, REGION)
        controls = {row["id"]: row for row in evidence["regions"][0]["controls"]}
        self.assertEqual(controls["DynamoDB.2"]["scope"], "resource")
        self.assertEqual(controls["DynamoDB.2"]["findings"], [
            {"resource": "example-table", "status": "FAILED", "updated_at": "2026-01-03T03:04:05.000Z"},
        ])
        self.assertEqual(controls["Backup.1"]["findings"], [])

    def test_missing_backup_control_metadata_raises(self):
        aws = FakeAws({("securityhub", "batch-get-security-controls", REGION): {"SecurityControls": []}})
        with patch.object(security_hub, "Aws", return_value=aws), patch.object(security_hub, "require_hub"):
            with self.assertRaisesRegex(CollectionError, "control metadata"):
                self.collect("example")
