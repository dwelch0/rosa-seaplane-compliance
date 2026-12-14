import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collectors.aws.client import AwsError
from collectors.aws.security_hub import control_results, read_controls
from collectors.runtime import CollectionError
from tests.fakes import FakeAws


REGION = "us-west-2"
FOUNDATIONAL = "arn:aws:securityhub:::standards/aws-foundational-security-best-practices/v/1.0.0"
CIS = f"arn:aws:securityhub:{REGION}::standards/cis-aws-foundations-benchmark/v/1.4.0"


def hub(**replies):
    responses = {
        "describe-hub": {},
        "get-enabled-standards": {"StandardsSubscriptions": [
            {"StandardsArn": FOUNDATIONAL, "StandardsStatus": "READY"},
            {"StandardsArn": CIS, "StandardsStatus": "READY"},
        ]},
        **replies,
    }
    return FakeAws({("securityhub", operation, REGION): response for operation, response in responses.items()})


def metadata(id_, status="ENABLED"):
    return {"SecurityControlId": id_, "SecurityControlStatus": status,
            "Title": f"Fixture for {id_}", "SeverityRating": "MEDIUM"}


class SecurityHubReaderTests(unittest.TestCase):
    def test_control_reads_preserve_scope_batch_bounds_and_active_findings(self):
        ids = [f"Example.{number}" for number in range(1, 103)]
        controls = [{"id": id_, "scope": "resource"} for id_ in ids]
        controls[0]["scope"] = "account"

        def batch(flag, *requested):
            self.assertEqual(flag, "--region")
            self.assertEqual(requested[:2], (REGION, "--security-control-ids"))
            return {"SecurityControls": [metadata(id_, "DISABLED" if id_ == ids[-1] else "ENABLED")
                                         for id_ in reversed(requested[2:])]}

        def findings(*flags):
            filters = json.loads(flags[flags.index("--filters") + 1])
            self.assertEqual(filters["ProductName"], [{"Value": "Security Hub", "Comparison": "EQUALS"}])
            self.assertEqual(filters["RecordState"], [{"Value": "ACTIVE", "Comparison": "EQUALS"}])
            requested = [row["Value"] for row in filters["ComplianceSecurityControlId"]]
            self.assertTrue(all(row["Comparison"] == "EQUALS" for row in filters["ComplianceSecurityControlId"]))
            if ids[0] not in requested:
                return {"Findings": []}
            return {"Findings": [{"Compliance": {"SecurityControlId": ids[0], "Status": "FAILED"},
                                  "Resources": [{"Id": "example-resource"}],
                                  "UpdatedAt": "2026-01-02T03:04:05.000Z"}]}

        aws = hub(**{"batch-get-security-controls": batch, "get-findings": findings})
        results = control_results(aws, REGION, controls)
        self.assertEqual(results["region"], REGION)
        found = results["controls"]
        self.assertEqual([row["id"] for row in found], ids)
        self.assertEqual(found[0], {"id": ids[0], "scope": "account", "enabled": True,
                                    "title": f"Fixture for {ids[0]}", "severity": "MEDIUM",
                                    "findings": [{"resource": "example-resource", "status": "FAILED",
                                                  "updated_at": "2026-01-02T03:04:05.000Z"}]})
        self.assertFalse(found[-1]["enabled"])
        self.assertEqual(found[-1]["findings"], [])
        calls = {operation: [args for _, method, _, args in aws.calls if method == operation]
                 for operation in ("batch-get-security-controls", "get-findings")}
        self.assertEqual([len(args[3:]) for args in calls["batch-get-security-controls"]], [100, 2])
        self.assertEqual([len(json.loads(args[-1])["ComplianceSecurityControlId"])
                          for args in calls["get-findings"]], [20, 20, 20, 20, 20, 2])

    def test_absent_or_pending_standard_stops_before_controls(self):
        controls = [{"id": "Example.1", "scope": "account"}]
        for statuses in ([], [{"StandardsArn": CIS, "StandardsStatus": "PENDING"}],
                         [{"StandardsArn": CIS, "StandardsStatus": "READY"},
                          {"StandardsArn": FOUNDATIONAL, "StandardsStatus": "FAILED"}]):
            with self.subTest(statuses=statuses):
                aws = hub(**{"get-enabled-standards": {"StandardsSubscriptions": statuses}})
                with self.assertRaisesRegex(CollectionError, "standards.*READY"):
                    control_results(aws, REGION, controls)
                self.assertEqual([call[1] for call in aws.calls], ["describe-hub", "get-enabled-standards"])

    def test_missing_control_metadata_and_failed_hub_read_do_not_pass(self):
        controls = [{"id": "Example.1", "scope": "resource"}]
        for reply in ({"SecurityControls": []},
                      {"SecurityControls": [metadata("Example.1")],
                       "UnprocessedIds": [{"SecurityControlId": "Example.1"}]}):
            with self.subTest(reply=reply):
                aws = hub(**{"batch-get-security-controls": reply})
                with self.assertRaisesRegex(CollectionError, "control metadata"):
                    control_results(aws, REGION, controls)
        aws = hub(**{"describe-hub": AwsError("hub not enabled")})
        with self.assertRaisesRegex(AwsError, "hub not enabled"):
            control_results(aws, REGION, controls)

    def test_control_config_rejects_empty_duplicate_and_incomplete_rows(self):
        row = {"id": "Example.1", "scope": "resource", "measures": "Checks the fixture resource."}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "controls.yaml"
            path.write_text(json.dumps([row]))
            self.assertEqual(read_controls(path), [row])
            for invalid in ([], [row, row], [{"id": "Example.1", "scope": "resource"}],
                            [{**row, "scope": "global"}], [{**row, "id": "not a control"}]):
                with self.subTest(invalid=invalid):
                    path.write_text(json.dumps(invalid))
                    with self.assertRaises(CollectionError):
                        read_controls(path)
