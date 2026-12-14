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
CONTROL_IDS = {"IAM.1", "IAM.2", "IAM.4", "IAM.5", "IAM.6", "IAM.8", "IAM.21", "KMS.1", "KMS.2"}
ACCOUNT_IDS = {"IAM.4", "IAM.6"}
OBSERVED_RESOURCE = "arn:aws:iam::example:root/example-resource"
OBSERVED_CONTROL = "IAM.4"


class IdentityControlCollectionTests(unittest.TestCase):
    def setUp(self):
        self.namespace = runpy.run_path(str(FOLDER / "collect"))
        self.collect = self.namespace["collect"]
        self.enterContext(set_env(RSC_CHECK="aws-identity-baseline", AWS_PROFILE="fixture-read"))
        self.enterContext(patch.object(security_hub.environment, "load", return_value={"regions": [REGION]}))
        self.enterContext(patch.object(security_hub, "read_exceptions", return_value={
            "exceptions": [], "provenance": {"local": True, "file": "exceptions.yaml"},
        }))

    def test_declared_identity_controls_have_expected_scopes(self):
        controls = security_hub.read_controls(FOLDER / "controls.yaml")
        self.assertEqual({row["id"] for row in controls}, CONTROL_IDS)
        self.assertEqual({row["id"] for row in controls if row["scope"] == "account"}, ACCOUNT_IDS)

    def test_identity_control_failure_retains_scoped_evidence(self):
        def metadata(*flags):
            ids = flags[flags.index("--security-control-ids") + 1:]
            self.assertEqual(set(ids), CONTROL_IDS)
            return {"SecurityControls": [{"SecurityControlId": id_, "SecurityControlStatus": "ENABLED",
                                          "Title": f"Fixture for {id_}", "SeverityRating": "HIGH"}
                                         for id_ in ids]}

        def findings(*flags):
            filters = json.loads(flags[flags.index("--filters") + 1])
            if filters["ProductName"][0]["Value"] == "IAM Access Analyzer":
                return {"Findings": []}
            self.assertIn({"Comparison": "EQUALS", "Value": OBSERVED_CONTROL},
                          filters["ComplianceSecurityControlId"])
            return {"Findings": [{"Compliance": {"SecurityControlId": OBSERVED_CONTROL, "Status": "FAILED"},
                                  "Resources": [{"Id": OBSERVED_RESOURCE}],
                                  "UpdatedAt": "2026-01-03T03:04:05.000Z"}]}

        aws = FakeAws({("securityhub", "batch-get-security-controls", REGION): metadata,
                       ("securityhub", "get-findings", REGION): findings})
        with patch.object(security_hub, "Aws", return_value=aws), \
                patch.object(security_hub, "require_hub") as ready, \
                patch.dict(self.collect.__globals__, {"Aws": lambda _: aws}):
            evidence = self.collect("example")
        ready.assert_called_once_with(aws, REGION)
        self.assertEqual(evidence["target"], "example")
        self.assertEqual(evidence["regions"][0]["region"], REGION)
        controls = {row["id"]: row for row in evidence["regions"][0]["controls"]}
        self.assertEqual(controls[OBSERVED_CONTROL]["scope"], "account")
        self.assertEqual(controls[OBSERVED_CONTROL]["findings"], [
            {"resource": OBSERVED_RESOURCE, "status": "FAILED", "updated_at": "2026-01-03T03:04:05.000Z"},
        ])

    def test_missing_identity_control_metadata_raises(self):
        aws = FakeAws({("securityhub", "batch-get-security-controls", REGION): {"SecurityControls": []}})
        with patch.object(security_hub, "Aws", return_value=aws), patch.object(security_hub, "require_hub"):
            with self.assertRaisesRegex(CollectionError, "control metadata"):
                self.collect("example")

    def test_identity_collects_only_active_unused_access_reports(self):
        four_types = ["Unused Permission", "Unused IAM Role", "Unused IAM User Password", "Unused IAM User Access Key"]
        rows = [{"Types": [f"Software and Configuration Checks/AWS Security Best Practices/{kind}"],
                 "Resources": [{"Id": f"example-{index}"}]} for index, kind in enumerate(four_types)]
        rows.append({"Types": ["Effects/Data Exposure/External Access Granted"],
                     "Resources": [{"Id": "external-resource"}]})
        rows.append(rows[0])

        def findings(*flags):
            self.assertEqual(json.loads(flags[flags.index("--filters") + 1]), {
                "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
                "ProductName": [{"Value": "IAM Access Analyzer", "Comparison": "EQUALS"}],
            })
            return {"Findings": rows}

        aws = FakeAws({("securityhub", "get-findings", REGION): findings})
        with patch.dict(self.collect.__globals__, {
                "Aws": lambda _: aws, "collect_controls": lambda target, path: {"regions": [{"region": REGION}]}},
        ):
            regions = self.collect("example")["regions"]
        self.assertEqual(regions[0]["out_of_scope_access_findings"], 1)
        self.assertEqual(regions[0]["unused_access"], [
            {"resource": "example-0", "kind": "unused-permission"},
            {"resource": "example-1", "kind": "unused-role"},
            {"resource": "example-2", "kind": "unused-user-password"},
            {"resource": "example-3", "kind": "unused-user-access-key"},
        ])

    def test_unusable_unused_access_report_raises(self):
        rows = [{"Types": ["Software and Configuration Checks/AWS Security Best Practices/Unused IAM Role"],
                 "Resources": []}]
        aws = FakeAws({("securityhub", "get-findings", REGION): {"Findings": rows}})
        with self.assertRaisesRegex(CollectionError, "unused-access finding"):
            self.namespace["unused_access_findings"](aws, REGION)
