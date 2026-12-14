"""Offline finding routes, notification targets and alarm facts."""
import json
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws import alert_inventory
from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, set_env

REGION = "us-east-1"
ACCOUNT = "0" * 11 + "1"
TOPIC = f"arn:aws:sns:{REGION}:{ACCOUNT}:example"
LIST_RULES = ("events", "list-rules", REGION)
LIST_TARGETS = ("events", "list-targets-by-rule", REGION)
LIST_ALARMS = ("cloudwatch", "describe-alarms", REGION)
LIST_SUBSCRIPTIONS = ("sns", "list-subscriptions-by-topic", REGION)
GUARD = {"source": ["aws.guardduty"], "detail-type": ["GuardDuty Finding"]}
SECURITY = {"source": ["aws.securityhub"], "detail-type": ["Findings Imported V2"]}


def event_rule(name, pattern, state="ENABLED"):
    return {"Name": name, "State": state, "EventPattern": json.dumps(pattern)}


def targets(*args):
    return {"Targets": [{"Arn": TOPIC}]} if args[-1] in ("guard", "security") else {"Targets": []}


def fixture():
    metric = {"AlarmName": "metric-example", "StateValue": "ALARM", "AlarmActions": [TOPIC],
              "ActionsEnabled": True, "StateTransitionedTimestamp": "2026-12-01T05:00:00+00:00"}
    composite = {"AlarmName": "composite-example", "StateValue": "INSUFFICIENT_DATA",
                 "AlarmActions": [], "ActionsEnabled": True, "StateUpdatedTimestamp": "2026-12-01T06:00:00Z"}
    return {
        ("sts", "get-caller-identity"): {"Account": ACCOUNT},
        LIST_RULES: {"Rules": [
            event_rule("guard", GUARD), event_rule("security", SECURITY, "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"),
            event_rule("filtered", {**SECURITY, "detail": {"findings": {"severity_id": [4]}}}),
            event_rule("unrelated", {**GUARD, "detail-type": ["other"]}),
            {"Name": "daily-schedule", "State": "ENABLED", "ScheduleExpression": "rate(1 day)"},
        ]},
        LIST_TARGETS: targets,
        LIST_ALARMS: {"MetricAlarms": [metric], "CompositeAlarms": [composite]},
        LIST_SUBSCRIPTIONS: {"Subscriptions": [
            {"TopicArn": TOPIC, "SubscriptionArn": TOPIC + ":example"},
            {"TopicArn": TOPIC, "SubscriptionArn": "PendingConfirmation"},
        ]},
    }


class AutomatedReviewTests(unittest.TestCase):
    def collect(self, aws):
        config = {"regions": [REGION], "thresholds": {"alarm-insufficient-data-hours": 24,
                                                      "finding-route-min-severity": "high"}}
        collect = runpy.run_path(str(CHECK / "collect"))["collect"]
        with (
            set_env(RSC_CHECK="automated-log-review-coverage", AWS_PROFILE="example-ro"),
            patch.dict(collect.__globals__, Aws=lambda _: aws),
            patch.object(collect.__globals__["environment"], "load", return_value=config),
        ):
            return collect("example")

    def test_normalizes_matching_routes_topics_and_metric_and_composite_alarms(self):
        aws = FakeAws(fixture())
        evidence = self.collect(aws)
        item, = evidence["regions"]
        self.assertEqual(item["other_rules"], 2)
        self.assertEqual([row["matched_sources"] for row in item["routes"]], [["guardduty"], ["security-hub"], []])
        self.assertEqual(item["routes"][2]["filtered_sources"], ["security-hub"])
        self.assertTrue(item["routes"][1]["enabled"])
        self.assertEqual([row["state"] for row in item["alarms"]], ["alarm", "insufficient-data"])
        self.assertEqual(item["alarms"][0]["state_since"], "2026-12-01T05:00:00Z")
        self.assertEqual(evidence["topics"], [{"arn": TOPIC, "total": 2, "confirmed": 1}])
        self.assertEqual(evidence["expected"]["finding_min_severity"], "high")
        self.assertEqual(sum(call[:3] == LIST_SUBSCRIPTIONS for call in aws.calls), 1)
        self.assertNotIn("unrelated", {call[-1][-1] for call in aws.calls if call[:3] == LIST_TARGETS})

    def test_metadata_operators_and_conjunctive_branches(self):
        pattern = {"region": [REGION], "$or": [
            {"source": [{"prefix": {"equals-ignore-case": "AWS.GUARDDUTY"}}]},
            {"source": [{"wildcard": "aws.security*"}], "detail-type": ["GuardDuty Finding"]},
        ]}
        self.assertEqual(alert_inventory.finding_matches(pattern, REGION, ACCOUNT, "high"),
                         {"guardduty": 2, "security-hub": 0})
        self.assertEqual(alert_inventory.finding_matches({**pattern, "account": ["different"]}, REGION, ACCOUNT, "high"),
                         {"guardduty": 0, "security-hub": 0})
        negative = {**SECURITY, "detail-type": [{"anything-but": {"prefix": ["Security", "Findings"]}}]}
        self.assertEqual(alert_inventory.finding_matches(negative, REGION, ACCOUNT, "high")["security-hub"], 0)

    def test_unknown_payload_filters_never_establish_a_match_for_the_whole_source(self):
        filtered = {**GUARD, "detail.severity": [{"numeric": [">=", 7]}]}
        self.assertEqual(alert_inventory.finding_matches(filtered, REGION, ACCOUNT, "high"), {"guardduty": 1, "security-hub": 0})
        self.assertEqual(alert_inventory.finding_matches({**GUARD, "absent": [None]}, REGION, ACCOUNT, "high")["guardduty"], 0)
        self.assertEqual(alert_inventory.finding_matches({**GUARD, "id": [{"exists": False}]},
                                                            REGION, ACCOUNT, "high")["guardduty"], 0)

    def test_severity_filters_are_proven_only_from_the_configured_minimum_up(self):
        guard = {**GUARD, "detail": {"severity": [{"numeric": [">=", 7]}]}}
        security = {"source": ["aws.securityhub"], "detail-type": ["Security Hub Findings - Imported"], "detail": {
            "findings": {"Severity": {"Label": ["CRITICAL", "HIGH"]}, "Workflow": {"Status": ["NEW"]},
                         "RecordState": ["ACTIVE"], "ProductName": [{"anything-but": "GuardDuty"}],
                         "Compliance": {"Status": [{"exists": False}]}}}}
        for pattern, source in ((guard, "guardduty"), (security, "security-hub")):
            with self.subTest(source=source):
                self.assertEqual(alert_inventory.finding_matches(pattern, REGION, ACCOUNT, "high")[source], 2)
                self.assertEqual(alert_inventory.finding_matches(pattern, REGION, ACCOUNT, "medium")[source], 1)
        narrower = (
            {**GUARD, "detail": {"severity": [{"numeric": [">", 7, "<", 9]}]}},
            {**security, "detail": {"findings": {"Severity": {"Label": ["HIGH"]}}}},
            {**security, "detail": {"findings": {"Compliance": {"Status": ["FAILED"]}}}},
            {**security, "detail": {"findings": {"ProductName": [{"prefix": "Guard"}]}}},
        )
        for pattern in narrower:
            with self.subTest(pattern=pattern):
                self.assertEqual(max(alert_inventory.finding_matches(pattern, REGION, ACCOUNT, "high").values()), 1)

    def test_routes_scoped_to_the_observed_account_are_proven(self):
        guard = {**GUARD, "account": [ACCOUNT], "detail": {"accountId": [ACCOUNT]}}
        security = {"source": ["aws.securityhub"], "account": [ACCOUNT],
                    "detail-type": ["Security Hub Findings - Imported", "Security Hub Findings - Custom Action"],
                    "detail": {"findings": {"AwsAccountId": [ACCOUNT], "ProductName": [
                        {"anything-but": ["Config", "IAM Access Analyzer", "Inspector"]}]}}}
        self.assertEqual(alert_inventory.finding_matches(guard, REGION, ACCOUNT, "low")["guardduty"], 2)
        self.assertEqual(alert_inventory.finding_matches(security, REGION, ACCOUNT, "low")["security-hub"], 2)
        other = {**GUARD, "detail": {"accountId": ["0" * 12]}}
        self.assertEqual(alert_inventory.finding_matches(other, REGION, ACCOUNT, "high")["guardduty"], 1)

    def test_required_reads_fail_and_pagination_caps_do_not_prove_coverage(self):
        for call in (LIST_RULES, LIST_TARGETS, LIST_ALARMS, LIST_SUBSCRIPTIONS):
            with self.subTest(call=call), self.assertRaisesRegex(AwsError, "AccessDenied"):
                self.collect(FakeAws({**fixture(), call: AwsError("AccessDenied")}))
        with self.assertRaisesRegex(CollectionError, "unconsumed pages"):
            self.collect(FakeAws({**fixture(), LIST_ALARMS: {"MetricAlarms": [], "NextToken": "more"}}))
