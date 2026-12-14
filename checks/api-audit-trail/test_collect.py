import json
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors import api_audit, loki
from collectors.aws import logs_insights
from collectors.runtime import CollectionError
from lib.day_window import day_for, parse_time
from tests.fakes import FakeAws, set_env
from tool import environment

DAY = "2026-10-01"
REGION, TARGET, GROUP = "us-east-1", "example/us-east-1/demo/prod", "/example/logs"
CALLER = "arn:aws:iam::" + "0" * 12 + ":user/example"
ARN = "arn:aws:logs:" + REGION + ":" + "0" * 12 + ":log-group:" + GROUP
BASE_NS = int(parse_time(day_for(DAY)["start"]).timestamp()) * loki.NANOSECOND
FIELDS = {
    "extendedRequestId": "$context.extendedRequestId", "userArn": "$context.identity.userArn",
    "httpMethod": "$context.httpMethod", "status": "$context.status",
    "integrationLatency": "$context.integrationLatency", "integrationStatus": "$context.integration.status",
}


def access_row(identifier, status="403", latency="1", integration="-", **fields):
    content = {"extendedRequestId": identifier, "userArn": CALLER, "httpMethod": "GET", "status": status,
               "integrationStatus": integration, "integrationLatency": latency,
               "requestId": "client-chosen-and-reused", "ignored": "body contents"} | fields
    return {"@timestamp": "2026-10-01 00:00:00.001", "@message": json.dumps(content)}


def app_row(identifier, **fields):
    content = {"event": api_audit.EVENT, "gateway_extended_request_id": identifier, "method": "GET",
               "caller_arn": CALLER, "operation": "/api/items/{id}", "authorization_decision": "deny",
               "resource_id": "example-uid", "status": 403, "time": "2026-10-01T01:59:59.987654321+02:00",
               "gateway_request_id": "client-chosen-and-reused"} | fields
    return BASE_NS - 1, json.dumps(content)


class FakeLoki:
    def __init__(self, rows=()):
        self.rows = rows
        self.calls = []

    def records(self, labels, text, start, end):
        self.calls.append((labels, text, start, end))
        return [row for row in self.rows if start <= row[0] < end][:loki.PAGE_SIZE]


class CollectionTests(unittest.TestCase):
    def collect(self, gateway_rows, client, fields=FIELDS, destination=ARN, now_ns=None):
        config = {
            "gateways": [{"account": "example", "name": "demo", "region": REGION, "stage": "prod",
                          "cluster-deletion-route": "/api/items/{id}", "access-log-group": GROUP}],
            "api-audit": {"cluster": "fixture", "namespace": "fixture-api", "container": "api",
                          "correlation-seconds": 120},
        }
        aws = FakeAws({
            ("apigateway", "get-rest-apis", REGION): {"items": [{"id": "test", "name": "demo"}]},
            ("apigateway", "get-stage", REGION): {"accessLogSettings": {"destinationArn": destination,
                                                                      "format": json.dumps(fields)}},
            ("logs", "describe-log-groups", REGION): {"logGroups": [{"logGroupName": GROUP, "arn": ARN + ":*"}]},
        })
        collect = runpy.run_path(str(CHECK / "collect"))["collect"]
        with set_env(RSC_CHECK="api-audit-trail", RSC_DATE=DAY), patch.object(logs_insights, "query") as read:
            if isinstance(gateway_rows, BaseException):
                read.side_effect = gateway_rows
            else:
                read.return_value = {"rows": gateway_rows}
            result = collect(TARGET, aws=aws, client=client, config=config, now_ns=now_ns)
            if read.called:
                assert read.call_args.kwargs["start"] == day_for(DAY)["start"]
                assert read.call_args.kwargs["end"] == day_for(DAY)["end"]
                assert read.call_args.kwargs["log_group"] == GROUP
            return result

    def test_exact_correlation_and_gateway_only_rejections(self):
        client = FakeLoki([app_row("matched")])
        result = self.collect([access_row("matched"), access_row("other", status="429", latency="-")], client)
        self.assertEqual(result["gateway"], {"records": 2, "forwarded": 1, "gateway_only": 1, "unclassified": 0})
        self.assertEqual(set(result["requests"]), {"matched"})
        event, = result["requests"]["matched"]["application"]
        self.assertEqual(event["time"], "2026-09-30T23:59:59.987654321Z")
        self.assertEqual((event["authorization"], event["status"]), ("deny", 403))
        self.assertNotIn("body contents", json.dumps(result))
        self.assertEqual(client.calls, [
            ({"cluster_name": "fixture", "namespace": "fixture-api", "container": "api"},
             '"api_request_completed"', BASE_NS - 120 * loki.NANOSECOND, BASE_NS + (86400 + 120) * loki.NANOSECOND),
        ])
        self.assertEqual(result["incomplete"], [])

    def test_incomplete_when_old_log_format_or_unclassified_record(self):
        result = self.collect([], FakeLoki(), fields={**FIELDS, "extendedRequestId": "$context.requestId"})
        self.assertIn("stage lacks", result["incomplete"][0])
        result = self.collect([access_row("-", integration="202"), access_row("bad", status="200", latency="-")], FakeLoki())
        self.assertEqual(result["gateway"]["unclassified"], 2)
        self.assertEqual(result["requests"], {})

    def test_caps_and_partial_application_windows_remain_explicit(self):
        cut = BASE_NS + (86400 + 60) * loki.NANOSECOND
        result = self.collect(logs_insights.LogsInsightsRowLimit([access_row("matched")]),
                              FakeLoki([app_row("matched")]), now_ns=cut)
        self.assertEqual(len(result["requests"]["matched"]["application"]), 1)
        self.assertFalse(result["application"]["complete"])
        self.assertEqual(len(result["incomplete"]), 2)

    def test_aborted_handler_event_retains_the_completion(self):
        result = self.collect([access_row("aborted")], FakeLoki([app_row("aborted", status=0)]))
        event, = result["requests"]["aborted"]["application"]
        self.assertEqual(event["status"], 0)
        self.assertTrue(result["application"]["complete"])

    def test_bad_app_shape_does_not_make_missing_evidence_definitive(self):
        result = self.collect([access_row("matched")], FakeLoki([app_row("matched", authorization_decision=[])]))
        self.assertFalse(result["application"]["complete"])
        self.assertEqual(result["application"]["unclassified"], 1)
        self.assertEqual(result["requests"]["matched"]["application"], [])

    def test_loki_splits_half_open_windows_and_preserves_partial_rows(self):
        rows = [(0, "a"), (loki.NANOSECOND, "b"), (loki.NANOSECOND + 1, "c")]
        client = FakeLoki(rows)
        with patch.object(loki, "PAGE_SIZE", 3):
            actual, complete = loki.read_window(client, {}, "", 0, loki.NANOSECOND * 2)
            self.assertTrue(complete)
            self.assertEqual(actual, rows)
        with patch.object(loki, "PAGE_SIZE", 2), patch.object(loki, "MAX_PAGES", 1):
            partial, complete = loki.read_window(FakeLoki(rows), {}, "", 0, loki.NANOSECOND * 2)
            self.assertFalse(complete)
            self.assertEqual(partial, rows[:2])

    def test_loki_rejects_wrong_stream_and_window(self):
        data = {"resultType": "streams", "result": [{"stream": {"namespace": "other"}, "values": [["2", "row"]]}]}
        with self.assertRaisesRegex(CollectionError, "outside the requested labels"):
            loki._entries(data, {"namespace": "expected"}, 0, 3)
        with self.assertRaisesRegex(CollectionError, "out-of-window"):
            loki._entries(data, {"namespace": "other"}, 0, 2)

    def test_audit_source_config_requires_exact_labels(self):
        env = environment.load("integration", {})
        for changes in ({"namespace": "*"}, {"cluster": "unknown"}, {"correlation-seconds": True}):
            with self.subTest(changes=changes), self.assertRaises(environment.EnvironmentError_):
                environment._api_audit(env["api-audit"] | changes, env["metrics"], "example.yaml")
