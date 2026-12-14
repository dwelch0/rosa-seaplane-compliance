import json
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws import sts_activity
from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, FakeGh, set_env

DAY = "2026-10-01"
AT = DAY + "T12:00:00Z"
REGION, SECOND, DISABLED = "eu-west-1", "eu-west-2", "ap-east-1"
ACCOUNT = "0" * 12
PREFIX = f"arn:aws:iam::{ACCOUNT}:"
CALLER = PREFIX + "user/example"
ADMIN, APPROVED, ORDINARY = (PREFIX + "role/path/" + name for name in ("admin", "reviewed", "reader"))
START, END = DAY + "T00:00:00Z", "2026-10-02T00:00:00Z"


def session(arn, event_id, *, when=AT, action="AssumeRole", error=None, identity=None):
    event = {"eventName": action, "eventSource": "sts.amazonaws.com", "eventTime": when, "eventID": event_id,
             "requestParameters": {"roleArn": arn, "durationSeconds": 7200, "sourceIdentity": "example"},
             "userIdentity": identity or {"type": "IAMUser", "arn": CALLER}}
    if error is not None:
        event["errorCode"] = error
    if action == "AssumeRoleWithSAML":
        event["responseElements"] = {"credentials": {"expiration": "Oct 01, 2026, 01:00:00 PM"}}
    return {"EventName": action, "EventSource": "sts.amazonaws.com", "EventTime": when, "EventId": event_id,
            "CloudTrailEvent": json.dumps(event)}


def source(region_reader, second_reader=None):
    return {
        ("ec2", "describe-regions", REGION): {"Regions": [
            {"RegionName": REGION, "OptInStatus": "opt-in-not-required"},
            {"RegionName": SECOND, "OptInStatus": "opted-in"},
            {"RegionName": DISABLED, "OptInStatus": "not-opted-in"},
        ]},
        ("iam", "get-account-authorization-details"): {"RoleDetailList": [
            {"RoleName": "admin", "Arn": ADMIN, "RolePolicyList": [
                {"PolicyName": "admin", "PolicyDocument": {"Statement": {
                    "Effect": "Allow", "NotAction": "organizations:*", "Resource": "*"}}}]},
            {"RoleName": "reviewed", "Arn": APPROVED},
            {"RoleName": "reader", "Arn": ORDINARY},
        ], "Policies": []},
        ("cloudtrail", "lookup-events", REGION): region_reader,
        ("cloudtrail", "lookup-events", SECOND): second_reader or {"Events": []},
    }


def lookup_role(args):
    [attribute] = json.loads(args[args.index("--lookup-attributes") + 1])
    assert attribute["AttributeKey"] == "ResourceName"
    return attribute["AttributeValue"]


class Assumptions(unittest.TestCase):
    def collect(self, aws, approvals=()):
        config = {"name": "integration", "records": {}, "regions": [REGION],
                  "thresholds": {"privileged-session-seconds": 3600}}
        baseline = {"entries": list(approvals), "provenance": {"local": True, "file": "privileged-access.yaml"}}
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        gh = FakeGh({})
        with set_env(RSC_CHECK="privileged-role-assumptions", RSC_DATE=DAY, AWS_PROFILE="example-ro"), \
                patch.dict(collector.__globals__, Aws=lambda _: aws, Gh=lambda: gh), \
                patch.object(collector.__globals__["environment"], "load", return_value=config), \
                patch.dict(collector.__globals__, read_register=unittest.mock.Mock(return_value=baseline)):
            return collector("example")

    def test_scans_role_arns_in_enabled_regions_and_normalizes_successful_events(self):
        def read(*args):
            if lookup_role(args) != ADMIN:
                return {"Events": []}
            if "--next-token" in args:
                self.assertEqual(args[-1], "page-two")
                return {"Events": [session(ADMIN, "two", action="AssumeRoleWithSAML")]}
            self.assertEqual(args[args.index("--start-time") + 1], START)
            self.assertEqual(args[args.index("--end-time") + 1], END)
            return {"Events": [session(ADMIN, "one"), session(ADMIN, "exact-end", when=END),
                                session(ADMIN, "denied", error="AccessDenied")],
                    "NextToken": "page-two"}

        approval = {"kind": "role", "role": "reviewed", "region": SECOND, "callers": [CALLER],
                    "session-limit-seconds": 1800}
        aws = FakeAws(source(read))
        result = self.collect(aws, [approval])
        self.assertEqual(result["assumptions"][0], {
            "role": "admin", "caller": CALLER, "caller_type": "IAMUser", "source_identity": "example",
            "duration_seconds": 7200, "time": AT, "region": REGION, "event_id": "one",
        })
        self.assertEqual([(row["event_id"], row["duration_seconds"]) for row in result["assumptions"]],
                         [("one", 7200), ("two", 3600)])
        self.assertEqual(result["expected"]["approved"], [{"role": "reviewed", "region": SECOND,
                         "callers": [CALLER], "session_limit_seconds": 1800}])
        self.assertEqual(result["incomplete"], [])
        lookups = [(region, lookup_role(args)) for service, _, region, args in aws.calls if service == "cloudtrail"]
        self.assertCountEqual(lookups, [(REGION, ADMIN), (REGION, ADMIN), (REGION, APPROVED),
                                        (SECOND, ADMIN), (SECOND, APPROVED)])

    def test_keeps_known_assumption_when_lookup_is_truncated(self):
        data = {"Events": [session(ADMIN, "first")], "NextToken": "next"}
        with patch.object(sts_activity, "MAX_PAGES", 1):
            evidence = self.collect(FakeAws(source(data)))
        self.assertEqual([row["event_id"] for row in evidence["assumptions"]], ["first"])
        self.assertEqual(evidence["incomplete"], [f"role lookup truncated in {REGION} for admin"])
        self.assertEqual(evidence["expected"]["approved"], [])

    def test_unavailable_federated_duration_preserves_the_observed_caller(self):
        data = {"Events": [session(ADMIN, "federated", action="AssumeRoleWithWebIdentity")]}
        evidence = self.collect(FakeAws(source(data)))
        [event] = evidence["assumptions"]
        self.assertEqual(event["caller"], CALLER)
        self.assertIsNone(event["duration_seconds"])
        self.assertEqual(evidence["incomplete"], [f"CloudTrail omitted the issued duration of 1 session(s) in {REGION}"])

    def test_denied_lookup_fails_collection(self):
        with self.assertRaisesRegex(AwsError, "AccessDenied"):
            self.collect(FakeAws(source(AwsError("AccessDenied"))))

    def test_normalizes_saml_and_cross_account_callers_without_arns(self):
        provider = "provider.example.test"
        data = {"Events": [session(ADMIN, "saml", action="AssumeRoleWithSAML", identity={
            "type": "SAMLUser", "identityProvider": provider, "userName": "synthetic-user",
        }), session(ADMIN, "cross-account", identity={
            "type": "AWSAccount", "accountId": ACCOUNT, "principalId": "synthetic-principal",
        })]}
        evidence = self.collect(FakeAws(source(data)))
        self.assertEqual({row.get("caller") for row in evidence["assumptions"]}, {
            f"SAMLUser:{provider}:synthetic-user", f"AWSAccount:{ACCOUNT}:synthetic-principal",
        })

    def test_quiet_day_records_roles_selected_for_conditional_and_excluded_resource_grants(self):
        response = source({"Events": []})
        [_, _, reader] = response[("iam", "get-account-authorization-details")]["RoleDetailList"]
        reader["RolePolicyList"] = [{"PolicyName": "broad", "PolicyDocument": {"Statement": {
            "Effect": "Allow", "Action": "*", "NotResource": "example-resource",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }}}]
        aws = FakeAws(response)
        evidence = self.collect(aws)
        self.assertEqual(evidence["assumptions"], [])
        self.assertEqual(evidence.get("regions"), [REGION, SECOND])
        self.assertEqual(evidence["roles"]["reader"]["arn"], ORDINARY)
        [key] = evidence["roles"]["reader"]["policy_ids"]
        self.assertTrue(evidence["policies"][key][0]["not_resource"])
        self.assertIn(ORDINARY, {lookup_role(args) for service, _, _, args in aws.calls if service == "cloudtrail"})

    def test_successful_assumption_for_a_different_role_fails_collection(self):
        with self.assertRaisesRegex(CollectionError, "queried role"):
            self.collect(FakeAws(source({"Events": [session(ORDINARY, "wrong-role")]})))
