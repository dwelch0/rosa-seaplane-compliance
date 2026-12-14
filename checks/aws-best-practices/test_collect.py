import json
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws import security_hub
from collectors.aws.client import AwsError
from tests.fakes import FakeAws, set_env


REGION = "us-west-2"
FOLDER = Path(__file__).parent


def finding(control, sever, standards, *resources):
    return {
        "Compliance": {"Status": "FAILED", "SecurityControlId": control,
                       "AssociatedStandards": [{"StandardsId": value} for value in standards]},
        "Resources": [{"Id": resource} for resource in resources], "Severity": {"Label": sever},
        "Title": "Fixture control title",
    }


class BestPracticesCollectionTests(unittest.TestCase):
    def setUp(self):
        self.collect = runpy.run_path(str(FOLDER / "collect"))["collect"]
        self.enterContext(set_env(RSC_CHECK="aws-best-practices", AWS_PROFILE="fixture-read"))
        self.enterContext(patch.object(security_hub.environment, "load", return_value={
            "regions": [REGION], "thresholds": {"best-practices-fail-severities": ["HIGH", "CRITICAL"]},
        }))
        self.enterContext(patch.object(security_hub, "read_exceptions", return_value={
            "exceptions": [], "provenance": {"local": True, "file": "exceptions.yaml"},
        }))
        self.ready = self.enterContext(patch.object(security_hub, "require_hub"))

    def test_reads_only_active_failed_fsbp_findings_and_counts_all_accepted_severities(self):
        def findings(*flags):
            filters = json.loads(flags[flags.index("--filters") + 1])
            self.assertEqual(filters, {key: [{"Value": value, "Comparison": "EQUALS"}]
                                      for key, value in [("ComplianceStatus", "FAILED"), ("RecordState", "ACTIVE"),
                                                         ("ProductName", "Security Hub")]})
            return {"Findings": [finding("EC2.7", "HIGH", [security_hub.FSBP, security_hub.CIS], "example-a", "example-b"),
                                 finding("KMS.4", "LOW", [security_hub.FSBP], "example-low"),
                                 finding("ACM.1", "CRITICAL", [security_hub.CIS], "example-excluded")]}

        aws = FakeAws({("securityhub", "get-findings", REGION): findings})
        with patch.object(security_hub, "Aws", return_value=aws):
            evidence = self.collect("example")
        self.ready.assert_called_once_with(aws, REGION)
        region, = evidence["regions"]
        self.assertEqual(region["severity_counts"], {"HIGH": 1, "LOW": 1})
        self.assertEqual(region["outside_standard"], 1)
        self.assertEqual([(row["control"], row["resource"], row["severity"]) for row in region["findings"]],
                         [("EC2.7", "example-a", "HIGH"), ("EC2.7", "example-b", "HIGH"), ("KMS.4", "example-low", "LOW")])
        self.assertEqual(evidence["expected"]["fail_severities"], ["HIGH", "CRITICAL"])
        self.assertTrue(evidence["expected"]["provenance"]["local"])

    def test_failed_fsbp_read_raises(self):
        aws = FakeAws({("securityhub", "get-findings", REGION): AwsError("read failed")})
        with patch.object(security_hub, "Aws", return_value=aws), self.assertRaisesRegex(AwsError, "read failed"):
            self.collect("example")
