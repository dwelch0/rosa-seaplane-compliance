import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws.client import AwsError
from collectors.prometheus import MetricsError
from tests.fakes import FakeAws, FakeGh, set_env

COLLECT = runpy.run_path(str(CHECK / "collect"))["collect"]
REGION = "eu-west-1"
HOSTED = "cluster-1a2b3c4d-1234-1234-1234-1a2b3c4d5e6f"
CONFIG = {"name": "example", "records": None}
PROVENANCE = {"local": True, "file": "exceptions.yaml"}
INSTANCE_A = "i-abcdeffe"
INSTANCE_B = "i-abcdefff"


def sample(value, **labels):
    return {"metric": labels, "value": [1, str(value)]}


def metrics(**override):
    inventory = {
        "deployment_spec_replicas": [sample(2, namespace="cluster-platform", deployment="worker"),
                                    sample(1, namespace=HOSTED + "-example", deployment="control-plane")],
        "deployment_status_replicas_available": [sample(2, namespace="cluster-platform", deployment="worker")],
        "statefulset_replicas": [sample(3, namespace="platform", statefulset="storage")],
        "statefulset_status_replicas_available": [sample(2, namespace="platform", statefulset="storage"),
                                                sample(1, namespace=HOSTED, statefulset="etcd")],
        "poddisruptionbudget_status_desired_healthy": [sample(2, namespace="platform", poddisruptionbudget="storage")],
        "poddisruptionbudget_status_current_healthy": [sample(2, namespace="platform", poddisruptionbudget="storage")],
        "node_info": [sample(1, node="alpha", provider_id=f"aws:///{REGION}a/{INSTANCE_A}"),
                      sample(1, node="beta", provider_id=f"aws:///{REGION}b/{INSTANCE_B}")],
        "node_labels": [sample(1, node="alpha", label_topology_kubernetes_io_zone=f"{REGION}a"),
                        sample(1, node="beta", label_topology_kubernetes_io_zone=f"{REGION}b")],
    }

    def instant(query, _at):
        assert '{cluster="workload-cluster"}' in query
        metric = query.split("{")[0].removeprefix("kube_")
        if metric in override:
            return override[metric]
        rows = inventory[metric]
        return rows + [sample(len(rows))]
    return Mock(instant=Mock(side_effect=instant))


class WorkloadRedundancy(unittest.TestCase):
    def collect(self, client, aws=None, entries=()):
        register = {"entries": entries, "provenance": PROVENANCE}
        gh = FakeGh({})
        with set_env(RSC_CHECK="workload-redundancy", RSC_DATE=None, RSC_REGION=REGION, RSC_ACCOUNT="example"):
            with patch.dict(COLLECT.__globals__, read_register=Mock(return_value=register)) as globals_:
                doc = COLLECT("workload-cluster", aws or FakeAws({}), gh, client, CONFIG)
                globals_["read_register"].assert_called_once_with(gh, None, "exceptions",
                                                                 environment="example", account="example", region=REGION)
                return doc

    def test_compares_workloads_and_budgets_and_counts_only_hosted_objects(self):
        exception = {"id": "singleton", "subject": "Deployment/cluster-platform/worker", "expires": "2026-05-01"}
        client = metrics()
        result = self.collect(client, entries=[{**exception, "kind": "workload-redundancy"},
                                               {**exception, "kind": "running-image"}])
        self.assertEqual(result["workloads"], [
            {"kind": "Deployment", "namespace": "cluster-platform", "name": "worker", "desired": 2, "current": 2},
            {"kind": "StatefulSet", "namespace": "platform", "name": "storage", "desired": 3, "current": 2},
        ])
        self.assertEqual(result["budgets"], [
            {"namespace": "platform", "name": "storage", "desired": 2, "current": 2},
        ])
        self.assertEqual(result["topology"], {"series_complete": True, "nodes": [
            {"name": "alpha", "zone": f"{REGION}a"}, {"name": "beta", "zone": f"{REGION}b"},
        ]})
        self.assertEqual(result["expected"], {"exceptions": [exception], "provenance": PROVENANCE})
        self.assertEqual(result["excluded_hosted_objects"], 2)
        self.assertEqual(result["incomplete"], [])
        self.assertEqual(len({call.args[1] for call in client.instant.call_args_list}), 1)

    def test_missing_node_labels_use_exact_instances_in_the_cluster_region(self):
        client = metrics(node_labels=[sample(0)])
        aws = FakeAws({("ec2", "describe-instances", REGION): {"Reservations": [{"Instances": [
            {"InstanceId": INSTANCE_A, "Placement": {"AvailabilityZone": f"{REGION}a"}},
            {"InstanceId": INSTANCE_B, "Placement": {"AvailabilityZone": f"{REGION}b"}},
        ]}]}})
        doc = self.collect(client, aws)
        self.assertEqual(doc["topology"]["nodes"], [
            {"name": "alpha", "zone": f"{REGION}a"}, {"name": "beta", "zone": f"{REGION}b"},
        ])
        self.assertEqual(doc["incomplete"], [])
        self.assertEqual(aws.calls, [("ec2", "describe-instances", REGION, (
            "--region", REGION, "--instance-ids", INSTANCE_A, INSTANCE_B,
        ))])

    def test_capped_and_missing_metrics_preserve_known_replica_counts(self):
        doc = self.collect(metrics(deployment_spec_replicas=[sample(0)], node_info=[
            sample(1, node="alpha"), sample(2),
        ]))
        self.assertEqual(doc["workloads"][0], {
            "kind": "Deployment", "namespace": "cluster-platform", "name": "worker", "desired": None, "current": 2,
        })
        self.assertEqual(doc["topology"], {"series_complete": False, "nodes": [{"name": "alpha", "zone": f"{REGION}a"}]})
        self.assertEqual(len(doc["incomplete"]), 2)
        self.assertIn("incomplete series inventory", doc["incomplete"][1])

    def test_missing_zone_sources_report_incomplete(self):
        doc = self.collect(metrics(node_labels=[sample(0)], node_info=[sample(1, node="alpha"), sample(1)]))
        self.assertIsNone(doc["topology"]["nodes"][0]["zone"])
        self.assertIn("could not establish a zone for every discovered node", doc["incomplete"])

    def test_metric_api_failure_raises(self):
        with self.assertRaisesRegex(MetricsError, "gateway failed"):
            self.collect(Mock(instant=Mock(side_effect=MetricsError("gateway failed"))))

    def test_ec2_api_failure_raises(self):
        aws = FakeAws({("ec2", "describe-instances"): AwsError("inventory denied")})
        with self.assertRaisesRegex(AwsError, "inventory denied"):
            self.collect(metrics(node_labels=[sample(0)]), aws)
