import hashlib
import json
import runpy
import sys
import tempfile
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
ACCOUNT_ID = "8" * 12
REGISTRIES = {"hosts": ["quay.io"], "ecr-account-parameter": "/example/registry-account"}
CONFIG = {"name": "example", "records": None, "approved-registries": REGISTRIES}
PROVENANCE = {"local": True, "file": "exceptions.yaml"}
PINNED = "quay.io/example/workload@sha256:" + "abcdef01" * 8
TAG = "quay.io/example/workload:current"


def sample(pod, uid, value="1", **labels):
    return {"metric": {"namespace": "platform", "pod": pod, "uid": uid, **labels}, "value": [1, value]}


def image(pod, uid, **labels):
    fields = {"container": "workload", "image_spec": TAG, "image": PINNED, "image_id": PINNED, **labels}
    return sample(pod, uid, **fields)


def metrics(phases, apps=(), init=()):
    inventory = {"kube_pod_status_phase": phases, "kube_pod_container_info": apps, "kube_pod_init_container_info": init}

    def instant(query, _at):
        assert 'cluster="workload-cluster"' in query
        rows = list(inventory[query.split("{")[0]])
        return rows + [{"metric": {}, "value": [1, str(len(rows))]}]
    return Mock(instant=Mock(side_effect=instant))


class RunningImages(unittest.TestCase):
    def collect(self, client, aws=None, entries=(), file=None):
        if aws is None:
            aws = FakeAws({("ssm", "get-parameter", REGION): {"Parameter": {"Value": ACCOUNT_ID}}})
        register = {"entries": entries, "provenance": PROVENANCE}
        gh = FakeGh({})
        with set_env(RSC_CHECK="running-images", RSC_DATE=None, RSC_REGION=REGION, RSC_ACCOUNT="example",
                     RSC_ECR_ACCOUNT_FILE=file):
            with patch.dict(COLLECT.__globals__, read_register=Mock(return_value=register)) as globals_:
                doc = COLLECT("workload-cluster", aws, gh, client, CONFIG)
                globals_["read_register"].assert_called_once_with(gh, None, "exceptions",
                                                                 environment="example", account="example", region=REGION)
                return doc

    def test_running_regular_and_init_container_observations_are_deduplicated_by_uid(self):
        client = metrics(
            [sample("worker", "uid-one"), sample("other", "uid-two"), sample("pending", "idle", "0")],
            [image("worker", "uid-one"), image("worker", "uid-one"), image("other", "uid-two"),
             image("worker", "stale"), image("pending", "idle")],
            [image("worker", "uid-one", container="setup", image_spec=PINNED)],
        )
        exception = {"id": "test", "subject": TAG, "expires": "2026-05-01"}
        doc = self.collect(client, entries=[{**exception, "kind": "running-image"}, {**exception, "kind": "node-image"}])
        self.assertEqual(doc["images"], [
            {"kind": "app", "reference": TAG, "image": PINNED, "image_id": PINNED, "count": 2, "containers": [
                {"namespace": "platform", "pod": "other", "uid": "uid-two", "name": "workload"},
                {"namespace": "platform", "pod": "worker", "uid": "uid-one", "name": "workload"},
            ]},
            {"kind": "init", "reference": PINNED, "image": PINNED, "image_id": PINNED, "count": 1, "containers": [
                {"namespace": "platform", "pod": "worker", "uid": "uid-one", "name": "setup"},
            ]},
        ])
        self.assertEqual(doc["excluded_containers"], 2)
        self.assertEqual(doc["incomplete"], [])
        self.assertEqual(doc["expected"]["exceptions"], [exception])
        self.assertEqual(doc["expected"]["private_registry"], {
            "host": f"{ACCOUNT_ID}.dkr.ecr.{REGION}.amazonaws.com", "region": REGION,
        })
        self.assertEqual(doc["expected"]["provenance"]["exceptions"], PROVENANCE)

    def test_missing_and_blank_images_remain_incomplete(self):
        doc = self.collect(metrics([sample("worker", "uid-one"), sample("missing", "uid-two")],
                                   [image("worker", "uid-one", image="", image_id="")]))
        self.assertEqual(doc["images"][0]["reference"], TAG)
        self.assertEqual(doc["images"][0]["image_id"], "")
        self.assertEqual(len(doc["incomplete"]), 2)
        self.assertIn("is missing a declared image, observed image or image ID", doc["incomplete"][0])
        self.assertIn("running pod platform/missing has no app container observations", doc["incomplete"][1])

    def test_conflicting_image_observations_keep_both_references(self):
        doc = self.collect(metrics([sample("worker", "uid-one")],
                                   [image("worker", "uid-one"), image("worker", "uid-one", image_spec=PINNED)]))
        self.assertEqual({entry["reference"] for entry in doc["images"]}, {TAG, PINNED})
        self.assertIn("has conflicting image observations", doc["incomplete"][0])

    def test_empty_phase_feed_is_incomplete(self):
        doc = self.collect(metrics([], [image("worker", "uid-one")]))
        self.assertEqual(doc["images"], [])
        self.assertEqual(doc["incomplete"], ["no pod phase inventory was available"])

    def test_private_deployment_file_resolves_account_when_parameter_cannot_be_read(self):
        aws = FakeAws({("ssm", "get-parameter", REGION): AwsError("AccessDeniedException")})
        with tempfile.TemporaryDirectory(dir=CHECK) as folder:
            path = Path(folder) / "account.json"
            contents = json.dumps({"ecr_account_id": ACCOUNT_ID}).encode()
            path.write_bytes(contents)
            doc = self.collect(metrics([sample("worker", "uid-one")], [image("worker", "uid-one")]), aws, file=path)
        self.assertEqual(aws.calls, [("ssm", "get-parameter", REGION, ("--name", "/example/registry-account", "--region", REGION))])
        self.assertEqual(doc["expected"]["private_registry"]["host"], f"{ACCOUNT_ID}.dkr.ecr.{REGION}.amazonaws.com")
        self.assertEqual(doc["expected"]["provenance"]["private_registry"], {
            "parameter": "unavailable", "deployment_file": "resolved", "file_sha256": hashlib.sha256(contents).hexdigest(),
        })
        self.assertEqual(doc["incomplete"], [])

    def test_missing_private_registry_keeps_independent_inventory_and_reports_gap(self):
        aws = FakeAws({("ssm", "get-parameter", REGION): AwsError("AccessDeniedException")})
        doc = self.collect(metrics([sample("worker", "uid-one")], [image("worker", "uid-one")]), aws)
        self.assertEqual(doc["images"][0]["reference"], TAG)
        self.assertIsNone(doc["expected"]["private_registry"]["host"])
        self.assertIn("private registry account is unresolved", doc["incomplete"][0])

    def test_metric_api_failure_raises(self):
        with self.assertRaisesRegex(MetricsError, "gateway failed"):
            self.collect(Mock(instant=Mock(side_effect=MetricsError("gateway failed"))))
