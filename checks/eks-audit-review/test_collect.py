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

from collectors.aws import eks_audit
from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, FakeGh, set_env

loader = SourceFileLoader("eks_audit_collect", str(Path(__file__).with_name("collect")))
collector = module_from_spec(spec_from_loader(loader.name, loader))
loader.exec_module(collector)
DATE = "2026-01-02"
CLUSTER = {"name": "example", "account": "example-ops", "region": "us-west-1", "audit-log-group": "/audit/example"}
ACTOR = "iam:role/example-controller"
HOUR = {"hour": f"{DATE} 00:00:00.000", "records": "42", "events": "42"}
ACTIVITY = {
    "actor": ACTOR, "impersonated_user": "system:serviceaccount:example:controller", "node_authenticated": "1",
    "category": "write", "count": "4", "first_ms": str(1767312000 * 1000), "last_ms": str(1767315600 * 1000),
}
SAMPLE = {
    "audit_id": "sample-1", "time_ms": ACTIVITY["first_ms"], "actor": ACTOR, "verb": "get",
    "resource": "pods", "namespace": "example", "name": "example-pod",
}


def response(*rows, matched=42):
    return {"status": "Complete", "statistics": {"recordsMatched": matched, "resultCount": len(rows)},
            "results": [[{"field": name, "value": value} for name, value in row.items()] for row in rows]}


def fake_aws(*pages):
    return FakeAws({("logs", "start-query"): [{"queryId": f"query-{index}"} for index in range(len(pages))],
                    ("logs", "get-query-results"): list(pages)})


def scope(*entries, account=None):
    row = {"environment": "integration", "entries": list(entries)}
    if account is not None:
        row["account"] = account
    return row


class AuditCollection(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).parent)))
        automation = {
            "id": "example", "actor": ACTOR, "class": "node", "node-authenticated": True, "may-change-rbac": False,
            "source-reference": "https://example.test/automation",
        }
        active = {"id": "demo", "kind": "cluster-activity", "subject": ACTOR, "reason": "review",
                  "ticket": "DEMO-1", "starts": DATE, "expires": "2026-01-03"}
        provisional = {**automation, "source-reference": "Initial configuration"}
        self.write_register(directory, "cluster-automation", scope(provisional, account=CLUSTER["account"]),
                            scope({**automation, "id": "outside"}, account="other"))
        self.write_register(directory, "exceptions", scope(active, {**active, "id": "expired",
                            "starts": "2026-01-01", "expires": DATE}, {**active, "id": "egress", "kind": "egress"}))
        self.gh = FakeGh({})
        self.enterContext(set_env(RSC_RECORDS_LOCAL=directory, RSC_CHECK="eks-audit-review", RSC_DATE=DATE,
                                  RSC_REGION=CLUSTER["region"], RSC_ACCOUNT=CLUSTER["account"], AWS_PROFILE="example-ro"))
        self.enterContext(patch.object(collector, "Gh", return_value=self.gh))
        self.enterContext(patch.object(collector.environment, "load", return_value={
            "name": "integration", "records": None, "clusters": [CLUSTER],
        }))

    def write_register(self, directory, name, *scopes):
        (directory / f"{name}.yaml").write_text(yaml.safe_dump({"version": 1, "scopes": list(scopes)}))

    def collect(self, aws):
        with patch.object(collector, "Aws", return_value=aws):
            result = collector.collect(CLUSTER["name"])
        self.assertEqual(self.gh.calls, [])
        return result

    def queries(self, aws):
        return [args[args.index("--query-string") + 1] for _, operation, _, args in aws.calls
                if operation == "start-query"]

    def test_normalizes_hourly_counts_and_activity_without_detail(self):
        aws = fake_aws(response(HOUR), response(ACTIVITY))
        doc = self.collect(aws)
        self.assertEqual(doc["cluster"], {key: CLUSTER[key] for key in ("name", "account", "region")})
        self.assertEqual(doc["covers_date"], DATE)
        self.assertEqual(doc["coverage"]["hours"], [{"start": f"{DATE}T00:00:00Z", "events": 42}])
        self.assertEqual(doc["groups"], [{
            "actor": ACTOR, "impersonated_user": ACTIVITY["impersonated_user"], "node_authenticated": True,
            "category": "write", "count": 4, "first": f"{DATE}T00:00:00Z", "last": f"{DATE}T01:00:00Z",
        }])
        self.assertEqual((doc["samples"], doc["incomplete"]), ([], []))
        self.assertEqual([entry["id"] for entry in doc["expected"]["automation"]], ["example"])
        self.assertEqual([entry["id"] for entry in doc["expected"]["exceptions"]], ["demo"])
        self.assertEqual(doc["expected"]["provenance"]["exceptions"], {"local": True, "file": "exceptions.yaml"})
        coverage, groups = self.queries(aws)
        self.assertIn("by bin(1h)", coverage)
        self.assertIn("unnest categories into category", groups)
        _, _, region, args = aws.calls[0]
        self.assertEqual(region, CLUSTER["region"])
        self.assertEqual(args[args.index("--log-group-name") + 1], CLUSTER["audit-log-group"])

    def test_activity_query_excludes_local_reviews_and_health_paths_and_labels_unknown_iam_arns(self):
        aws = fake_aws(response(HOUR), response(ACTIVITY))
        self.collect(aws)
        activity = self.queries(aws)[1]
        self.assertIn("localsubjectaccessreviews", activity)
        self.assertIn(r"(healthz|livez|readyz)(\/|[?]|$)", activity)
        self.assertIn("(?<arn_type>", activity)
        self.assertIn('concat("iam:unrecognized:", arn_type)', activity)
        self.assertIn('coalesce(e.user.extra.arn[0], "") as provider_arn', activity)
        self.assertIn('if(iam_principal = "", username, iam_principal) as observed_identity', activity)
        self.assertIn("parse observed_identity", activity)

    def test_interactive_or_security_attributes_fetch_one_bounded_sample(self):
        for category in ("interactive", "anonymous", "legacy-token"):
            with self.subTest(category=category):
                aws = fake_aws(response(HOUR), response({**ACTIVITY, "category": category}), response(SAMPLE))
                doc = self.collect(aws)
                expected = {key: value for key, value in SAMPLE.items() if key != "time_ms"}
                self.assertEqual(doc["samples"], [{**expected, "time": f"{DATE}T00:00:00Z"}])
                self.assertIn("limit 50", self.queries(aws)[2])

    def test_activity_row_cap_keeps_coverage_and_reports_incomplete(self):
        aws = fake_aws(response(HOUR), response(ACTIVITY, ACTIVITY))
        with patch.object(eks_audit.logs_insights, "MAX_RESULTS", 2):
            doc = self.collect(aws)
        self.assertEqual(doc["coverage"]["hours"][0]["events"], 42)
        self.assertEqual([group["actor"] for group in doc["groups"]], [ACTOR, ACTOR])
        self.assertEqual(len(doc["incomplete"]), 1)
        self.assertIn("result cap", doc["incomplete"][0])

    def test_failed_query_raises(self):
        aws = fake_aws(AwsError("access denied"))
        with self.assertRaisesRegex(CollectionError, "access denied"):
            self.collect(aws)

    def test_unrecognized_records_do_not_count_as_complete_coverage(self):
        aws = fake_aws(response({**HOUR, "events": "41"}))
        with self.assertRaisesRegex(CollectionError, "unrecognized records"):
            self.collect(aws)
