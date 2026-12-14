import hashlib
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

FOLDER = Path(__file__).parent
sys.path.insert(0, str(FOLDER.resolve().parents[1]))

from collectors.runtime import CollectionError
from lib.day_window import day_for, parse_time
from tests.fakes import set_env
from tool import environment


DAY = "2026-10-01"
START = int(parse_time(day_for(DAY)["start"]).timestamp())
DESTINATION = "example.example.svc.cluster.local:443"
CONTROL = {"path": "allowed", "source_namespace": "app", "expected": "allow", "destination": DESTINATION}
DENIED = {**CONTROL, "source_namespace": "guest", "path": "denied", "expected": "deny", "control_path": "allowed"}


def expected(labels):
    return {key: value for key, value in labels.items() if key != "destination"} | {
        "destination_sha256": hashlib.sha256(labels["destination"].encode()).hexdigest(),
    }


class ProbeCollectionTests(unittest.TestCase):
    def setUp(self):
        self.module = runpy.run_path(str(FOLDER / "collect"))
        self.collect = self.module["collect"]
        self.enterContext(set_env(RSC_CHECK="network-path-probes", RSC_DATE=DAY))
        self.enterContext(patch.dict(self.collect.__globals__, configured_window=day_for))
        self.config = {"network-probe-paths": {"example": [expected(CONTROL), expected(DENIED)]},
                       "thresholds": {"network-probe-max-gap-seconds": 120}}

    def test_exact_control_is_joined_by_destination_and_utc_minute(self):
        client = Mock()
        client.instant.return_value = [
            {"metric": CONTROL, "values": [[START + 1, "1"], [START + 61, "0"]]},
            {"metric": DENIED, "values": [[START + 2, "0"], [START + 62, "0"],
                                         [START + 86400, "1"]]},
            {"metric": {**CONTROL, "source_namespace": "other"}, "values": [[START + 61, "1"]]},
        ]
        evidence = self.collect("example", client=client, config=self.config)
        client.instant.assert_called_once_with('probe_success{cluster="example"}[1d]', START + 86400)
        self.assertEqual(evidence["unmatched_series"], ["allowed"])
        allowed, denied = evidence["paths"]
        self.assertEqual(allowed["failures_with_live_peer"], 0)
        self.assertEqual((denied["samples"], denied["successes"], denied["failures_with_live_control"]), (2, 0, 1))
        self.assertEqual(denied["max_gap_seconds"], 86400 - 62)

    def test_a_reviewed_peer_reports_health_for_a_failed_path(self):
        peer = {**CONTROL, "path": "peer", "source_namespace": "another"}
        self.config["network-probe-paths"]["example"].append(expected(peer))
        client = Mock()
        client.instant.return_value = [
            {"metric": CONTROL, "values": [[START + 60, "0"]]},
            {"metric": peer, "values": [[START + 61, "1"]]},
        ]
        evidence = self.collect("example", client=client, config=self.config)
        self.assertEqual(evidence["paths"][0]["failures_with_live_peer"], 1)

    def test_invalid_source_sample_fails_collection(self):
        client = Mock()
        client.instant.return_value = [{"metric": CONTROL, "values": [[START + 1, "NaN"]]}]
        with self.assertRaisesRegex(CollectionError, "nonbinary"):
            self.collect("example", client=client, config=self.config)

    def test_matrix_requires_exact_same_destination_and_independent_control(self):
        clusters = [{"name": "example"}]
        allow, deny = expected(CONTROL), expected(DENIED)
        block = {"example": [allow, deny]}
        self.assertEqual(environment._probe_paths(block, clusters, "example.yaml"), block)
        for changes in ({"destination_sha256": "0" * 64}, {"control_path": "missing"},
                        {"source_namespace": allow["source_namespace"]}):
            with self.subTest(changes=changes), self.assertRaises(environment.EnvironmentError_):
                environment._probe_paths({"example": [allow, deny | changes]}, clusters, "example.yaml")
