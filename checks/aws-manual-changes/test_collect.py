import json
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws import cloud_changes, logs_insights
from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from lib.day_window import day_for
from tests.fakes import FakeAws, FakeGh, set_env
DAY = "2026-10-01"
START, END = DAY + "T00:00:00Z", "2026-10-02T00:00:00Z"
REGION, SECOND, DISABLED = "eu-west-1", "eu-west-2", "eu-south-2"
OWNER, EXTERNAL = "0" * 12, "1" * 12
GROUP = "/example/trail"
REGISTER = {"entries": [{"id": "sample", "actor": "iam:role/example-runner", "region": SECOND,
                         "class": "deployment", "status": "approved", "source-reference": "https://example.test/runner",
                         "allowed-sensitive-events": ["ec2.amazonaws.com:AuthorizeSecurityGroupIngress"]}],
            "provenance": {"local": True, "file": "cloud-automation.yaml"}}
SESSION = {"type": "AssumedRole", "accountId": OWNER, "sessionContext": {
    "sessionIssuer": {"type": "Role", "arn": f"arn:aws:iam::{OWNER}:role/path/example-runner"}}}

def event(identifier, **extra):
    return {"eventID": identifier, "eventSource": "ec2.amazonaws.com", "eventName": "CreateTags",
            "eventTime": START, "awsRegion": REGION, "eventCategory": "Management", "readOnly": False,
            "recipientAccountId": OWNER, "userIdentity": SESSION, **extra}


def row(value):
    return {"EventId": value["eventID"], "EventSource": value["eventSource"], "EventName": value["eventName"],
            "EventTime": value["eventTime"], "CloudTrailEvent": json.dumps(value)}


def log(*events):
    return {"status": "Complete", "statistics": {"recordsMatched": len(events)},
            "results": [[{"field": "@message", "value": json.dumps(event)}] for event in events]}


def source(history=None):
    return {("ec2", "describe-regions", REGION): {"Regions": [
        {"RegionName": REGION, "OptInStatus": "opt-in-not-required"},
        {"RegionName": SECOND, "OptInStatus": "opted-in"},
        {"RegionName": DISABLED, "OptInStatus": "not-opted-in"},
    ]}, ("sts", "get-caller-identity"): {"Account": OWNER},
        ("cloudtrail", "lookup-events", REGION): history if history is not None else {"Events": []},
        ("cloudtrail", "lookup-events", SECOND): {"Events": []}}


class CloudChanges(unittest.TestCase):
    def collect(self, aws, trails=()):
        config = {"name": "integration", "records": {}, "regions": [REGION], "trail-log-groups": list(trails)}
        collect = runpy.run_path(str(CHECK / "collect"))["collect"]
        with (
            set_env(RSC_CHECK="aws-manual-changes", RSC_DATE=DAY, AWS_PROFILE="example-ro"),
            patch.dict(collect.__globals__, Aws=lambda _: aws, Gh=lambda: FakeGh({}),
                       read_register=lambda *_args, **_kwargs: REGISTER, configured_window=day_for),
            patch.object(collect.__globals__["environment"], "load", return_value=config),
        ):
            return collect("example")

    def test_scans_every_enabled_region_and_groups_distinct_successful_writes(self):
        def history(*args):
            self.assertIn("AttributeKey=ReadOnly,AttributeValue=false", args)
            self.assertIn(START, args)
            self.assertIn(END, args)
            if "--next-token" in args:
                self.assertEqual(args[-1], "page-two")
                return {"Events": [row(event("later", eventTime=DAY + "T09:30:25Z")), row(event("one"))]}
            return {"Events": [row(event("one")), row(event("end", eventTime=END)),
                               row(event("read", readOnly=True)), row(event("denied", errorCode="AccessDenied")),
                               row(event("data", eventCategory="Data"))], "NextToken": "page-two"}

        result = self.collect(FakeAws(source(history)))
        first, second = result["scans"]
        self.assertEqual((first["region"], second["region"], result["incomplete"]), (REGION, SECOND, []))
        self.assertEqual(first["source"], "event-history")
        self.assertEqual(first["excluded"], 5)
        self.assertEqual(first["changes"], [{"actor": "iam:role/example-runner", "count": 2,
                         "event_name": "CreateTags", "event_source": "ec2.amazonaws.com",
                         "first": START, "last": DAY + "T09:30:25Z"}])
        self.assertEqual(result["expected"]["automation"][0]["region"], SECOND)

    def test_normalizes_user_service_and_cross_account_role_without_name_collision(self):
        identities = [
            {"type": "IAMUser", "userName": "sample", "accountId": OWNER, "invokedBy": "example.amazonaws.com"},
            {"type": "AWSService", "invokedBy": "example.amazonaws.com"},
            {"type": "AssumedRole", "arn": f"arn:aws:sts::{EXTERNAL}:assumed-role/example-runner/session"},
            {"type": "Root", "principalId": "sample-root"},
        ]
        result = self.collect(FakeAws(source({"Events": [
            row(event(str(i), userIdentity=identity)) for i, identity in enumerate(identities)]})))
        self.assertEqual({change["actor"] for change in result["scans"][0]["changes"]},
                         {"iam:user/sample", "aws-service:example.amazonaws.com",
                          f"external:{EXTERNAL}:iam:role/example-runner", "identity:Root:sample-root"})

    def test_legacy_service_event_requires_the_provider_event_type(self):
        identity = {"accountId": OWNER, "invokedBy": "example.amazonaws.com"}
        self.assertEqual(cloud_changes.actor(identity, OWNER, "AwsServiceEvent"), "aws-service:example.amazonaws.com")
        self.assertEqual(cloud_changes.actor(identity, OWNER, "AwsApiCall"), "identity:Unknown:example.amazonaws.com")

    def test_reads_declared_logs_for_their_region_only(self):
        responses = source()
        del responses[("cloudtrail", "lookup-events", REGION)]
        responses[("logs", "start-query", REGION)] = {"queryId": "sample-query"}
        responses[("logs", "get-query-results", REGION)] = log(event("first"), event("other", awsRegion=SECOND))
        evidence = self.collect(FakeAws(responses), [{"account": "example", "region": REGION, "log-group": GROUP}])
        first, second = evidence["scans"]
        self.assertEqual((first["source"], first["excluded"], first["changes"][0]["count"]), ("trail-logs", 1, 1))
        self.assertEqual(second["source"], "event-history")

    def test_denied_optional_log_group_falls_back_to_history(self):
        responses = source({"Events": [row(event("first"))]})
        responses[("logs", "start-query", REGION)] = AwsError("AccessDeniedException")
        evidence = self.collect(FakeAws(responses), [{"account": "example", "region": REGION, "log-group": GROUP}])
        self.assertEqual(evidence["scans"][0]["source"], "event-history")
        self.assertEqual(evidence["scans"][0]["changes"][0]["count"], 1)

    def test_quiet_trail_cannot_hide_event_history_writes(self):
        responses = source({"Events": [row(event("first"))]})
        responses[("logs", "start-query", REGION)] = {"queryId": "sample-query"}
        responses[("logs", "get-query-results", REGION)] = log()
        evidence = self.collect(FakeAws(responses), [{"account": "example", "region": REGION, "log-group": GROUP}])
        self.assertEqual(evidence["scans"][0]["source"], "event-history")
        self.assertEqual(evidence["scans"][0]["changes"][0]["count"], 1)

    def test_retains_observed_writes_on_caps(self):
        history = {"Events": [row(event("first"))], "NextToken": "next"}
        with patch.object(cloud_changes, "MAX_PAGES", 1):
            evidence = self.collect(FakeAws(source(history)))
        self.assertEqual(evidence["scans"][0]["changes"][0]["count"], 1)
        self.assertEqual(evidence["incomplete"], [f"{REGION}: CloudTrail event history reached its 1-page limit"])
        responses = source()
        responses[("logs", "start-query", REGION)] = {"queryId": "sample-query"}
        responses[("logs", "get-query-results", REGION)] = log(event("first"))
        with patch.object(logs_insights, "MAX_RESULTS", 1):
            evidence = self.collect(FakeAws(responses), [{"account": "example", "region": REGION, "log-group": GROUP}])
        self.assertEqual(evidence["scans"][0]["changes"][0]["count"], 1)
        self.assertTrue(evidence["incomplete"][0].startswith(f"{REGION}: {GROUP}:"))

    def test_failed_required_read_or_projection_raises(self):
        with self.assertRaisesRegex(AwsError, "AccessDenied"):
            self.collect(FakeAws(source(AwsError("AccessDenied"))))
        invalid = {**row(event("first")), "EventId": "wrong"}
        with self.assertRaisesRegex(CollectionError, "identifiers"):
            self.collect(FakeAws(source({"Events": [invalid]})))
