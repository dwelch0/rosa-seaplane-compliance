import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, FakeGh, set_env

loader = SourceFileLoader("eks_configuration_collect", str(Path(__file__).with_name("collect")))
collector = module_from_spec(spec_from_loader(loader.name, loader))
loader.exec_module(collector)
ACCOUNT = "example-ops"
REGION = "us-west-1"
TARGET = "example"
PRINCIPAL = f"arn:aws:iam::{'1' * 12}:role/example-operator"
POLICY = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy"
INSIGHT = {
    "id": "sample", "name": "Node versions", "category": "UPGRADE_READINESS",
    "insightStatus": {"status": "WARNING"},
    "lastRefreshTime": "2026-01-02T09:30:00+02:00", "lastTransitionTime": "2026-01-01T05:30:00Z",
}


def response(mode="API", **detail):
    return {
        ("eks", "describe-cluster"): {"cluster": {"name": TARGET, "accessConfig": {"authenticationMode": mode}}},
        ("eks", "list-access-entries"): {"accessEntries": [PRINCIPAL]},
        ("eks", "list-associated-access-policies"): {"associatedAccessPolicies": [
            {"policyArn": POLICY, "accessScope": {"type": "cluster"}},
            {"policyArn": POLICY, "accessScope": {"type": "namespace", "namespaces": ["workload"]}},
        ]},
        ("eks", "list-insights"): {"insights": [{"id": INSIGHT["id"]}]},
        ("eks", "describe-insight"): {"insight": {**INSIGHT, **detail}},
    }


class ClusterCollection(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).parent)))
        entry = {"id": "example", "kind": "cluster-admin", "cluster": TARGET, "principal": PRINCIPAL}
        (directory / "privileged-access.yaml").write_text(yaml.safe_dump({"version": 1, "scopes": [
            {"environment": "integration", "account": ACCOUNT, "region": REGION, "entries": [
                entry, {**entry, "id": "elsewhere", "cluster": "other", "principal": "another-principal"},
            ]},
            {"environment": "integration", "account": "other", "entries": [
                {**entry, "id": "other-account", "principal": "other-account-principal"},
            ]},
        ]}))
        self.enterContext(set_env(RSC_RECORDS_LOCAL=directory, RSC_CHECK="eks-cluster-configuration", RSC_DATE=None,
                                  RSC_REGION=REGION, RSC_ACCOUNT=ACCOUNT, AWS_PROFILE="example-ro"))
        self.gh = FakeGh({})
        self.enterContext(patch.object(collector, "Gh", return_value=self.gh))
        self.enterContext(patch.object(collector.environment, "load", return_value={
            "name": "integration", "records": None,
            "thresholds": {"insight-warning-days": 31, "insight-max-age-hours": 47},
        }))

    def collect(self, aws):
        with patch.object(collector, "Aws", return_value=aws):
            doc = collector.collect(TARGET)
        self.assertEqual(self.gh.calls, [])
        return doc

    def test_reads_policies_insights_and_scoped_approval(self):
        aws = FakeAws(response(mode="API_AND_CONFIG_MAP"))
        doc = self.collect(aws)
        self.assertEqual(doc["authentication_mode"], "API_AND_CONFIG_MAP")
        self.assertEqual(doc["access_policies"], [
            {"principal": PRINCIPAL, "policy_arn": POLICY, "scope": {"type": "cluster", "namespaces": []}},
            {"principal": PRINCIPAL, "policy_arn": POLICY, "scope": {"type": "namespace", "namespaces": ["workload"]}},
        ])
        self.assertEqual(doc["insights"], [{
            "id": "sample", "name": "Node versions", "category": "UPGRADE_READINESS", "status": "WARNING",
            "refreshed_at": "2026-01-02T07:30:00Z", "transitioned_at": "2026-01-01T05:30:00Z",
        }])
        self.assertEqual(doc["expected"], {
            "cluster_admins": [PRINCIPAL], "warning_days": 31, "refresh_hours": 47,
            "provenance": {"local": True, "file": "privileged-access.yaml"},
        })
        self.assertEqual([operation for _, operation, _, _ in aws.calls], [
            "describe-cluster", "list-access-entries", "list-associated-access-policies",
            "list-insights", "describe-insight",
        ])
        self.assertTrue(all(region == REGION and REGION in args for _, _, region, args in aws.calls))

    def test_config_map_mode_has_no_api_access_entries(self):
        aws = FakeAws(response("CONFIG_MAP"))
        doc = self.collect(aws)
        self.assertEqual((doc["authentication_mode"], doc["access_policies"]), ("CONFIG_MAP", []))
        self.assertNotIn("list-access-entries", [call[1] for call in aws.calls])

    def test_denied_aws_read_fails_collection(self):
        responses = response()
        responses["eks", "describe-insight"] = AwsError("access denied")
        with self.assertRaisesRegex(AwsError, "access denied"):
            self.collect(FakeAws(responses))

    def test_unknown_and_empty_insights_keep_authentication_and_access_evidence(self):
        empty = {**response(), ("eks", "list-insights"): {"insights": []}}
        unknown = response("API_AND_CONFIG_MAP", insightStatus={"status": "UNKNOWN"},
                           lastRefreshTime=None, lastTransitionTime=None)
        document = self.collect(FakeAws(unknown))
        self.assertEqual(document["authentication_mode"], "API_AND_CONFIG_MAP")
        self.assertEqual(len(document["access_policies"]), 2)
        self.assertEqual(document["insights"][0]["status"], "UNKNOWN")
        self.assertIsNone(document["insights"][0]["refreshed_at"])
        self.assertIsNone(document["insights"][0]["transitioned_at"])
        self.assertEqual(self.collect(FakeAws(empty))["insights"], [])

    def test_rejects_mismatched_insight_identity(self):
        with self.assertRaisesRegex(CollectionError, "does not match the listed insight"):
            self.collect(FakeAws(response(id="different")))
