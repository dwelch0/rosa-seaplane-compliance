import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.prometheus import MetricsError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, set_env
from tool.environment import EnvironmentError_

CONFIG = {"gateways": [{"name": "example-ingress", "account": "example", "region": "us-west-2", "stage": "test-stage"}],
          "rate-limit": {"account": "example", "gateway": "example-ingress", "cluster": "example-cluster",
                         "namespace": "example-namespace", "service": "example-service", "group": "example-rules",
                         "rules": ["example-alert"], "alert": "example-alert", "enabled-metric": "example_enabled",
                         "running-pods-selector": {"metric": "example_phase", "labels": {"phase": "Running"},
                                                   "pod-name-prefix": "api-"}}}

START = 1767312000
SLOTS = range(START + 60, START + 86400 + 1, 60)


def aws_fixture():
    return FakeAws({
        ("apigateway", "get-rest-apis"): {"items": [{"id": "abc", "name": "example-ingress"},
                                                    {"id": "other", "name": "unrelated"}]},
        ("configure", "export-credentials"): {"AccessKeyId": "fake-key", "SecretAccessKey": "fake-value"},
    })


def row(value, **metric):
    return {"metric": metric, "value": [1767398399, value]}


def metrics_fixture(alert="1"):
    peaks = [] if alert is None else [row(alert)]
    return Mock(rules=Mock(return_value=[
        {"name": "example-rules", "interval": 60, "rules": [{"name": "example-alert", "health": "ok", "lastError": ""},
                                           {"name": "other-alert", "health": "ok"}]},
        {"name": "other-rules", "rules": [{"name": "example-alert", "health": "err"}]},
    ]), instant=Mock(side_effect=[peaks, [row("1", pod="api-one"), row("1", pod="api-two")],
                                  [row("0", pod="api-one"), row("1", pod="api-two")]]),
        range=Mock(side_effect=[[{"values": [[at, "14.5"] for at in SLOTS]}],
                                [{"values": [[at, "0"] for at in SLOTS]}]]))


class RateLimit(unittest.TestCase):
    def collect(self, aws, metrics, target="example/us-west-2/example-ingress/test-stage"):
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        connect = Mock(return_value=metrics)
        with set_env(RSC_CHECK="rate-limit-enforcement", RSC_DATE="2026-01-02", AWS_PROFILE="example-ro"), \
                patch.dict(collector.__globals__, Aws=lambda _: aws, RateMetrics=connect), \
                patch.object(collector.__globals__["environment"], "load", return_value=CONFIG):
            observed = collector(target)
        return observed, connect

    def test_reads_current_named_rules_and_daily_alert_and_pod_series(self):
        metrics = metrics_fixture()
        observed, connect = self.collect(aws_fixture(), metrics)
        item, = observed["observations"]
        self.assertEqual(item, {"rules": [{"name": "example-alert", "health": "ok", "last_error": ""}],
                                "alert_peak": 1, "running_pods": ["api-one", "api-two"],
                                "enabled": [{"pod": "api-one", "value": 0}, {"pod": "api-two", "value": 1}],
                                "evaluation": {"interval_seconds": 60, "age_samples": 1440, "failure_samples": 1440,
                                               "oldest_seconds": 14.5, "newest_seconds": 14.5, "highest_failure_delta": 0},
                                "expected": {"rules": ["example-alert"], "alert": "example-alert",
                                             "evaluation_samples": 1440}})
        self.assertEqual(connect.call_args.args[0], "https://abc.execute-api.us-west-2.amazonaws.com/test-stage")
        queries = [call.args[0] for call in metrics.instant.call_args_list]
        self.assertIn('ALERTS{cluster="example-cluster",alertname="example-alert",alertstate="firing"}[1d]', queries[0])
        self.assertIn('example_phase{phase="Running",cluster="example-cluster",namespace="example-namespace",', queries[1])
        self.assertIn(r'pod=~"api\\-.+"', queries[1])
        self.assertIn('example_enabled{cluster="example-cluster",namespace="example-namespace",service="example-service"}[1d]',
                      queries[2])
        self.assertTrue(all(call.args[1] == 1767398399 for call in metrics.instant.call_args_list))
        self.assertTrue(all("vector(0)" not in query for query in queries))

    def test_missing_alert_samples_remain_absent(self):
        evidence, _ = self.collect(aws_fixture(), metrics_fixture(alert=None))
        self.assertIsNone(evidence["observations"][0]["alert_peak"])

    def test_reads_exact_ruler_group_and_proves_all_minute_probes(self):
        metrics = metrics_fixture(alert=None)
        evidence, _ = self.collect(aws_fixture(), metrics)
        observed, = evidence["observations"]
        self.assertEqual(observed["evaluation"], {"interval_seconds": 60, "age_samples": 1440,
                                                 "failure_samples": 1440, "oldest_seconds": 14.5,
                                                 "newest_seconds": 14.5, "highest_failure_delta": 0})
        age, failure = metrics.range.call_args_list
        self.assertIn('prometheus_rule_group_last_evaluation_timestamp_seconds{cluster="example-cluster",rule_group=~', age.args[0])
        self.assertIn('prometheus_rule_evaluation_failures_total{cluster="example-cluster",rule_group=~', failure.args[0])
        self.assertIn(r'\\x3b', age.args[0])
        self.assertEqual(age.args[1:], (SLOTS.start, SLOTS[-1], SLOTS.step))

    def test_accepts_aligned_ruler_samples_and_keeps_instant_reads_inside_day(self):
        metrics = metrics_fixture(alert=None)
        end = START + 86400
        aligned = range(START + 60, end + 1, 60)
        metrics.range.side_effect = [[{"values": [[at, "14.5"] for at in aligned]}],
                                     [{"values": [[at, "0"] for at in aligned]}]]
        output, _ = self.collect(aws_fixture(), metrics)
        self.assertEqual(output["observations"][0]["evaluation"]["age_samples"], len(aligned))
        self.assertTrue(all(call.args[1:] == (aligned.start, end, 60) for call in metrics.range.call_args_list))
        self.assertTrue(all(call.args[1] == end - 1 for call in metrics.instant.call_args_list))

    def test_ruler_sample_gaps_remain_visible_without_zero_filling(self):
        metrics = metrics_fixture(alert=None)
        metrics.range.side_effect = [[{"values": [[at, "10"] for at in SLOTS[:-1]]}], []]
        evidence, _ = self.collect(aws_fixture(), metrics)
        evaluation = evidence["observations"][0]["evaluation"]
        self.assertEqual(evaluation["age_samples"], 1439)
        self.assertEqual(evaluation["failure_samples"], 0)
        self.assertIsNone(evaluation["highest_failure_delta"])

    def test_ruler_coverage_cannot_count_a_duplicate_timestamp_twice(self):
        metrics = metrics_fixture()
        metrics.range.side_effect = [[{"values": [[SLOTS[0], "14.5"], [SLOTS[0], "12.5"]]}]]
        with self.assertRaisesRegex(CollectionError, "unexpected timestamps"):
            self.collect(aws_fixture(), metrics)

    def test_limiter_sample_outside_binary_range_fails_collection(self):
        with self.assertRaisesRegex(CollectionError, "binary"):
            self.collect(aws_fixture(), metrics_fixture(alert="2"))

    def test_failed_metrics_request_fails_collection(self):
        metrics = metrics_fixture()
        metrics.instant.side_effect = MetricsError("query failed")
        with self.assertRaisesRegex(MetricsError, "query failed"):
            self.collect(aws_fixture(), metrics)

    def test_undeclared_rate_limit_gateway_fails_before_reading_aws(self):
        aws = FakeAws({})
        with self.assertRaisesRegex(EnvironmentError_, "unknown gateway target"):
            self.collect(aws, Mock(), target="unrelated")
        self.assertFalse(aws.calls)
