import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws.client import AwsError
from collectors.aws.logs_insights import LogsInsightsError
from tests.fakes import FakeAws, set_env
from tool.environment import EnvironmentError_

GATEWAY = {"name": "example-gateway", "account": "example", "region": "us-west-2", "stage": "test-stage",
           "access-log-group": "/example/access", "authentication": "aws-iam"}
CONFIG = {"gateways": [GATEWAY]}
DESTINATION = "example-destination"
FORMAT = ('{"id":"$context.requestId","identity":"$context.identity.caller","verb":"$context.httpMethod",'
          '"path":"$context.resourcePath","http":"$context.status","at":"$context.requestTimeEpoch",'
          '"address":"$context.identity.sourceIp","integration":"$context.integration.status"}')
SAMPLE = {"interval": "2026-01-02 00:05:00.000", "records": "99", "forwarded": "95", "missing_caller": "1",
          "forbidden": "1", "throttled": "2", "server_errors": "3"}


def responses():
    return {
        ("apigateway", "get-rest-apis"): {"items": [{"id": "abc", "name": GATEWAY["name"]}]},
        ("apigateway", "get-stage"): {"accessLogSettings": {"destinationArn": DESTINATION, "format": FORMAT}},
        ("logs", "describe-log-groups"): {"logGroups": [{"logGroupName": GATEWAY["access-log-group"],
                                                         "arn": DESTINATION + ":*"}]},
        ("logs", "start-query"): {"queryId": "query"},
        ("logs", "get-query-results"): {"status": "Complete", "statistics": {"recordsMatched": 99},
                                         "results": [[{"field": key, "value": value} for key, value in {**SAMPLE, "unparsed": "0"}.items()]]},
    }


class AccessLogs(unittest.TestCase):
    def collect(self, aws, target="example/us-west-2/example-gateway/test-stage"):
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        with set_env(RSC_CHECK="api-gateway-access-logs", RSC_DATE="2026-01-02", AWS_PROFILE="example-ro"), \
                patch.dict(collector.__globals__, Aws=lambda _: aws), \
                patch.object(collector.__globals__["environment"], "load", return_value=CONFIG):
            return collector(target)

    def test_reads_configured_stage_and_aliases_fields_by_context_variable(self):
        aws = FakeAws(responses())
        result = self.collect(aws)
        gateway, = result["gateways"]
        self.assertEqual(gateway["fields"], ["caller", "integration_status", "method", "request_id",
                                             "request_time", "resource", "source_ip", "status"])
        self.assertEqual(gateway["destination"], gateway["expected"]["destination"])
        self.assertEqual(gateway["intervals"], [
            {"index": 1, **{key: int(value) for key, value in SAMPLE.items() if key != "interval"}},
        ])
        self.assertFalse(result["incomplete"])
        calls = {operation: args for _, operation, _, args in aws.calls}
        self.assertIn(GATEWAY["stage"], calls["get-stage"])
        query = calls["start-query"][calls["start-query"].index("--query-string") + 1]
        self.assertIn("entry.`identity`", query)
        self.assertIn("entry.`integration`", query)
        self.assertIn("by bin(5m)", query)
        for pattern in ("^403$", "^429$", "^5[0-9]{2}$"):
            self.assertIn(f"response like /{pattern}/", query)
        self.assertNotRegex(query, r"response\s*[<>=]")

    def test_undeclared_gateway_target_fails_before_reading_aws(self):
        aws = FakeAws({})
        with self.assertRaisesRegex(EnvironmentError_, "unknown gateway target"):
            self.collect(aws, "other-account")
        self.assertEqual(aws.calls, [])

    def test_reads_nested_integration_status_alias_and_keeps_context_variables(self):
        data = responses()
        data[("apigateway", "get-stage")]["accessLogSettings"]["format"] = FORMAT.replace(
            "$context.integration.status", "$context.integration.integrationStatus"
        )
        aws = FakeAws(data)
        gateway, = self.collect(aws)["gateways"]
        self.assertIn("integration_status", gateway["fields"])
        self.assertIn("$context.integration.integrationStatus", gateway["variables"])
        args, = [args for _, operation, _, args in aws.calls if operation == "start-query"]
        self.assertIn("entry.`integration`", args[args.index("--query-string") + 1])

    def test_missing_group_and_logging_configuration_are_observable(self):
        data = responses()
        data[("apigateway", "get-stage")] = {}
        data[("logs", "describe-log-groups")] = {"logGroups": []}
        aws = FakeAws(data)
        gateway, = self.collect(aws)["gateways"]
        self.assertEqual(gateway["destination"], "")
        self.assertEqual(gateway["expected"]["destination"], "")
        self.assertFalse(gateway["fields"])
        self.assertTrue(all(not row["records"] for row in gateway["intervals"]))
        self.assertFalse(any(operation == "start-query" for _, operation, _, _ in aws.calls))

    def test_reviews_access_logs_without_reading_request_metrics(self):
        aws = FakeAws(responses())
        self.assertEqual(self.collect(aws)["incomplete"], [])
        self.assertFalse(any(service == "cloudwatch" for service, _, _, _ in aws.calls))

    def test_unsupported_format_reports_classification_gap_without_losing_counts(self):
        data = responses()
        data[("apigateway", "get-stage")]["accessLogSettings"]["format"] = "plain $context.requestId"
        output = self.collect(FakeAws(data))
        self.assertIn("flat JSON", output["incomplete"][0])
        self.assertEqual(output["gateways"][0]["intervals"][0]["records"], 99)

    def test_capped_query_records_partial_evidence(self):
        with patch("collectors.aws.logs_insights.query", side_effect=LogsInsightsError("query reached the result cap")):
            output = self.collect(FakeAws(responses()))
        self.assertIn("row cap", output["incomplete"][0])
        self.assertEqual(output["gateways"][0]["intervals"], [])

    def test_record_that_does_not_match_current_format_leaves_coverage_incomplete(self):
        data = responses()
        fields = data[("logs", "get-query-results")]["results"][0]
        next(field for field in fields if field["field"] == "unparsed")["value"] = "2"
        evidence = self.collect(FakeAws(data))
        self.assertIn("2 records did not match", evidence["incomplete"][0])
        self.assertEqual(evidence["gateways"][0]["intervals"][0]["records"], 99)

    def test_denied_aws_read_fails_collection(self):
        data = responses()
        data[("apigateway", "get-stage")] = AwsError("AccessDenied")
        with self.assertRaisesRegex(AwsError, "AccessDenied"):
            self.collect(FakeAws(data))
