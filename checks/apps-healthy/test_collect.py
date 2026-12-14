import runpy
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws.client import AwsError
from collectors.prometheus import MetricsError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, set_env
from tool.checks import load

COLLECT = runpy.run_path(str(Path(__file__).with_name("collect")))["collect"]
ACCOUNT, REGION, CLUSTER = "metrics", "eu-central-1", "example-cluster"
CONFIG = {
    "metrics": {"account": ACCOUNT, "clusters": [CLUSTER]},
    "gateways": [{"name": "example-gateway", "account": ACCOUNT, "region": REGION, "stage": "stable",
                  "telemetry-write-routes": ["/receive"]}],
    "thresholds": {"app-unhealthy-minutes": 30},
}
CREDS = {"AccessKeyId": "fake-key", "SecretAccessKey": "fake-secret"}


def aws_fixture():
    return FakeAws({
        ("apigateway", "get-rest-apis", REGION): {"items": [
            {"name": "unrelated", "id": "other"}, {"name": "example-gateway", "id": "example-api"},
        ]},
        ("configure", "export-credentials"): CREDS,
    })


def row(name, value=1, **labels):
    return {"metric": {"name": name, "project": "default", **labels}, "value": [0, str(value)]}


class AppsHealthy(unittest.TestCase):
    def test_catalog_declares_metrics_account_and_missing_expected_inventory_limit(self):
        check = load()["apps-healthy"]
        self.assertEqual(check["account-from"], "metrics")
        self.assertTrue(any("expected application inventory" in limit for limit in check["limits"]))

    def collect(self, aws, metrics, account=ACCOUNT):
        factory = Mock(return_value=metrics)
        with set_env(RSC_CHECK="apps-healthy", RSC_DATE="2026-10-01", RSC_ACCOUNT=account,
                     AWS_PROFILE=f"rsc-{account}-ro"):
            evidence = COLLECT(CLUSTER, aws, factory, CONFIG)
        factory.assert_called_once_with(f"https://example-api.execute-api.{REGION}.amazonaws.com/stable",
                                        CREDS, REGION, timeout=30.0)
        return evidence

    def test_counts_per_app_and_retains_observed_auto_sync_values(self):
        aws = aws_fixture()
        metrics = Mock()
        metrics.instant.side_effect = [
            [row("second", 60), row("first", 1440)], [row("first", 1350)],
            [row("first", autosync_enabled="true"), row("first", autosync_enabled="false"), row("second")],
        ]
        evidence = self.collect(aws, metrics)
        self.assertEqual(evidence["covers_date"], "2026-10-01")
        self.assertEqual(evidence["applications"], [
            {"name": "first", "project": "default", "samples": 1440, "good_samples": 1350, "autosync": [False, True]},
            {"name": "second", "project": "default", "samples": 60, "good_samples": 0, "autosync": []},
        ])
        self.assertEqual(evidence["expected"], {"minutes": 1440, "minimum_samples": 1296, "unhealthy_minutes": 30})
        total, good, sync = [call.args for call in metrics.instant.call_args_list]
        expected_time = datetime(2026, 10, 1, 23, 59, 59, tzinfo=timezone.utc).timestamp()
        self.assertTrue(all(at == expected_time for _, at in (total, good, sync)))
        self.assertIn('group by (name, project) (argocd_app_info{cluster="example-cluster"})', total[0])
        self.assertIn("[1d:1m]", total[0])
        self.assertIn('health_status="Healthy",sync_status="Synced"', good[0])
        self.assertIn('unless group by (name, project)', good[0])
        self.assertIn('group by (name, project, autosync_enabled)', sync[0])

    def test_no_application_samples_are_explicit(self):
        metrics = Mock()
        metrics.instant.side_effect = [[], [], []]
        self.assertEqual(self.collect(aws_fixture(), metrics)["applications"], [])

    def test_duplicate_application_counts_fail_collection(self):
        metrics = Mock()
        metrics.instant.return_value = [row("first", 60), row("first", 61)]
        with self.assertRaisesRegex(CollectionError, "multiple counts"):
            self.collect(aws_fixture(), metrics)

    def test_unmatched_health_counts_fail_collection(self):
        metrics = Mock()
        metrics.instant.side_effect = [[row("first", 60)], [row("other", 60)], []]
        with self.assertRaisesRegex(CollectionError, "no matching application samples"):
            self.collect(aws_fixture(), metrics)

    def test_wrong_metrics_account_is_rejected(self):
        with self.assertRaisesRegex(CollectionError, "declared metrics account"):
            self.collect(aws_fixture(), Mock(), account="different")

    def test_failed_gateway_read_raises(self):
        error = AwsError("inventory denied")
        aws = FakeAws({("apigateway", "get-rest-apis", REGION): error})
        with self.assertRaisesRegex(AwsError, "inventory denied"):
            self.collect(aws, Mock())

    def test_failed_metrics_read_raises(self):
        metrics = Mock()
        metrics.instant.side_effect = MetricsError("query failed")
        with self.assertRaisesRegex(MetricsError, "query failed"):
            self.collect(aws_fixture(), metrics)
