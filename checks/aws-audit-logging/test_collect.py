import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws import security_hub
from collectors.aws.client import AwsError
from tests.fakes import FakeAws, FakeGh, set_env


FOLDER = Path(__file__).parent
REGION = "us-west-2"


class AuditControlCollectionTests(unittest.TestCase):
    def setUp(self):
        self.collect = runpy.run_path(str(FOLDER / "collect"))["collect"]
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        approval = {"id": "reviewed", "kind": "security-control", "subject": "CloudTrail.1:example-resource",
                    "reason": "Fixture approval", "ticket": "TEST-1", "starts": "2026-01-02", "expires": "2026-01-04"}
        scopes = [
            {"environment": "fixture", "account": "audit", "region": REGION, "entries": [approval,
             {**approval, "id": "expired", "expires": "2026-01-03"}, {**approval, "id": "egress", "kind": "egress"}]},
            {"environment": "fixture", "account": "other", "entries": [{**approval, "id": "outside"}]},
            {"environment": "fixture", "region": "global", "entries": [
                {**approval, "id": "global", "subject": "ELB.5:example-load-balancer"}]},
        ]
        (directory / "exceptions.yaml").write_text(json.dumps({"version": 1, "scopes": scopes}))
        self.enterContext(set_env(RSC_RECORDS_LOCAL=directory, AWS_PROFILE="fixture-read",
                                  RSC_DATE="2026-01-03", RSC_CHECK="aws-audit-logging"))
        self.enterContext(patch.object(security_hub.environment, "load", return_value={
            "name": "fixture", "records": None, "regions": [REGION],
        }))

    def test_audit_controls_preserve_account_scope_and_register_provenance(self):
        control_ids = {row["id"] for row in security_hub.read_controls(FOLDER / "controls.yaml")}
        self.assertEqual(control_ids, {"CloudTrail.1", "CloudTrail.2", "CloudTrail.4", "CloudTrail.5", "CloudWatch.5",
                                       "EKS.8", "APIGateway.1", "APIGateway.9", "ELB.5", "CloudFront.5", "EC2.6"})

        def metadata(*flags):
            self.assertEqual(set(flags[flags.index("--security-control-ids") + 1:]), control_ids)
            return {"SecurityControls": [{"SecurityControlId": id_, "SecurityControlStatus": "ENABLED",
                                          "Title": f"Fixture for {id_}", "SeverityRating": "MEDIUM"}
                                         for id_ in sorted(control_ids)]}

        aws = FakeAws({
            ("securityhub", "describe-hub", REGION): {},
            ("securityhub", "get-enabled-standards", REGION): {"StandardsSubscriptions": [
                {"StandardsArn": f"arn:aws:securityhub:{REGION}::{standard}", "StandardsStatus": "READY"}
                for standard in sorted(security_hub.REQUIRED_STANDARDS)
            ]},
            ("securityhub", "batch-get-security-controls", REGION): metadata,
            ("securityhub", "get-findings", REGION): {"Findings": [{
                "Compliance": {"SecurityControlId": "CloudWatch.5", "Status": "NOT_AVAILABLE"},
                "Resources": [{"Id": "example-resource"}], "UpdatedAt": "2026-01-03T03:04:05.000Z",
            }]},
        })
        gh = FakeGh({})
        with patch.object(security_hub, "Aws", return_value=aws), patch.object(security_hub, "Gh", return_value=gh):
            evidence = self.collect("audit")
        self.assertEqual(evidence["target"], "audit")
        self.assertEqual(evidence["regions"][0]["region"], REGION)
        controls = {row["id"]: row for row in evidence["regions"][0]["controls"]}
        self.assertEqual({row["id"] for row in controls.values() if row["scope"] == "account"},
                         {"CloudTrail.1", "CloudWatch.5"})
        self.assertEqual(controls["CloudWatch.5"]["findings"], [
            {"resource": "example-resource", "status": "NOT_AVAILABLE", "updated_at": "2026-01-03T03:04:05.000Z"},
        ])
        self.assertEqual(evidence["expected"], {"exceptions": [
            {"subject": "CloudTrail.1:example-resource", "region": REGION},
            {"subject": "ELB.5:example-load-balancer", "region": None},
        ], "provenance": {"local": True, "file": "exceptions.yaml"}})
        self.assertEqual(gh.calls, [])

    def test_hub_access_error_keeps_audit_result_unverified(self):
        aws = FakeAws({("securityhub", "describe-hub", REGION): AwsError("access denied")})
        with patch.object(security_hub, "Aws", return_value=aws), patch.object(security_hub, "Gh", return_value=FakeGh({})):
            with self.assertRaisesRegex(AwsError, "access denied"):
                self.collect("audit")
