"""Offline AWS identity graph and resource matching tests."""
import json
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws import iam_policy, log_access
from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, set_env

REGION, GROUP, TARGET = "us-east-1", "/example/audit", "example"
ACCOUNT = "0" * 11 + "1"
ARN = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{GROUP}"
BOUNDARY = f"arn:aws:iam::{ACCOUNT}:policy/example-boundary"
CALLER = {"Arn": f"arn:aws:iam::{ACCOUNT}:role/reader", "Account": ACCOUNT}
LIST_STREAMS = ("logs", "describe-log-streams", REGION)
IAM = ("iam", "get-account-authorization-details")
REGISTER = {"entries": [{"kind": "log-reader", "principal": "iam:role/example-role", "region": REGION,
                         "log-groups": [GROUP]}], "provenance": {"local": True, "file": "privileged-access.yaml"}}


def inline(name, *statements):
    return {"PolicyName": name, "PolicyDocument": {"Statement": list(statements)}}


def graph():
    return {
        "RoleDetailList": [
            {"Path": "/", "RoleName": "example-role", "Arn": CALLER["Arn"], "RolePolicyList": [
                inline("reader", {"Effect": "Allow", "NotAction": "logs:startquery", "Resource": "*"}),
                inline("one-stream-deny", {"Effect": "Deny", "Action": "logs:GetLogEvents",
                                          "Resource": f"{ARN}:log-stream:excluded"}),
                inline("other-group-deny", {"Effect": "Deny", "Action": "logs:FilterLogEvents",
                                           "Resource": f"{ARN}-other:*"}),
            ], "AssumeRolePolicyDocument": {"Statement": {"Effect": "Allow", "Action": "sts:AssumeRole",
                                                          "Principal": {"AWS": CALLER["Arn"]}}},
             "PermissionsBoundary": {"PermissionsBoundaryArn": BOUNDARY}},
            {"Path": "/aws-service-role/example.amazonaws.com/", "RoleName": "service",
             "Arn": f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/example.amazonaws.com/service",
             "AssumeRolePolicyDocument": {"Statement": {"Effect": "Allow", "Action": "sts:AssumeRole",
                                                        "Principal": {"Service": "example.amazonaws.com"}}}},
        ],
        "UserDetailList": [{"Path": "/", "UserName": "example-user", "GroupList": ["readers"],
                            "Arn": f"arn:aws:iam::{ACCOUNT}:user/example-user", "UserPolicyList": []}],
        "GroupDetailList": [{"GroupName": "readers", "GroupPolicyList": [
            inline("group-read", {"Effect": "Allow", "Action": "LOGS:FilterLogEvent?",
                                  "Resource": f"{ARN}:*"})]}],
        "Policies": [],
    }


def responses(streams=("excluded", "allowed")):
    return {IAM: graph(), ("sts", "get-caller-identity"): CALLER,
            ("iam", "get-policy"): {"Policy": {"DefaultVersionId": "v1"}},
            ("iam", "get-policy-version"): {"PolicyVersion": {"Document": {"Statement": {
                "Effect": "Allow", "Action": "logs:*", "NotResource": f"{ARN}:log-stream:unrelated"}}}},
            LIST_STREAMS: {"logStreams": [{"logStreamName": name} for name in streams]}}


class LogAccessTests(unittest.TestCase):
    def collect(self, aws, groups=None):
        config = {"name": "integration", "records": {},
                  "audit-log-groups": {TARGET: {REGION: [GROUP]}} if groups is None else groups}
        collect = runpy.run_path(str(CHECK / "collect"))["collect"]
        with (
            set_env(RSC_CHECK="log-access-principals", AWS_PROFILE="example-ro"),
            patch.dict(collect.__globals__, Aws=lambda _: aws, Gh=lambda: None,
                       read_register=lambda *_args, **_kwargs: REGISTER),
            patch.object(collect.__globals__["environment"], "load", return_value=config),
        ):
            return json.loads(json.dumps(collect(TARGET)))

    def test_graph_group_inheritance_exact_resource_boundary_and_stream_projections(self):
        aws = FakeAws(responses())
        result = self.collect(aws)
        role, user = sorted(result["principals"], key=lambda row: row["principal"])
        self.assertEqual(role["boundary"], BOUNDARY)
        self.assertEqual(user["policies"], ["inline/group/readers/group-read"])
        self.assertEqual(result["excluded_service_linked_roles"], 1)
        self.assertEqual(result["expected"]["readers"][0]["groups"], [GROUP])
        group, = result["groups"]
        self.assertEqual(group["listed_streams"], 2)
        direct = [row for row in group["intersections"] if row["action"] == "logs:getlogevents"]
        query = next(row for row in group["intersections"] if row["action"] == "logs:startquery")
        filter_events = next(row for row in group["intersections"] if row["action"] == "logs:filterlogevents")
        self.assertEqual([row["deny"] for row in direct], [[], ["inline/role/example-role/one-stream-deny"]])
        self.assertEqual(query["allow"], [BOUNDARY])
        self.assertIn("inline/group/readers/group-read", filter_events["allow"])
        self.assertEqual(filter_events["deny"], [])
        self.assertEqual(aws.calls[-1], (*LIST_STREAMS, ("--region", REGION, "--log-group-name", GROUP)))

    def test_conditional_deny_and_resource_pattern_do_not_hide_grant(self):
        policy = {"Statement": [
            {"Effect": "Allow", "Action": "logs:FilterLogEvents", "NotResource": f"{ARN}/other"},
            {"Effect": "Deny", "Action": "logs:FilterLogEvents", "Resource": "*",
             "Condition": {"StringEquals": {"aws:PrincipalTag/example": "yes"}}}]}
        facts = {"policy": log_access.log_permission_facts(policy)}
        self.assertEqual(log_access.matched_policies(facts, "logs:filterlogevents", [ARN]), (("policy",), ()))

    def test_required_reads_fail_and_no_groups_are_vacuous(self):
        with self.assertRaisesRegex(AwsError, "AccessDenied"):
            self.collect(FakeAws({**responses(), LIST_STREAMS: AwsError("AccessDenied")}))
        with self.assertRaisesRegex(CollectionError, "truncated"):
            self.collect(FakeAws({**responses(), IAM: {**graph(), "IsTruncated": True}}))
        result = self.collect(FakeAws({}), {})
        self.assertEqual(result["groups"], [])
        self.assertEqual(result["principals"], [])

    def test_shared_default_keeps_existing_wildcard_projection(self):
        document = graph()
        policies, principals, skipped = iam_policy.authorization_facts(FakeAws({IAM: document}))
        group = policies["inline/group/readers/group-read"][0]
        self.assertEqual(group["actions"], [])
        self.assertEqual(group["action_count"], 1)
        self.assertEqual(skipped, 0)
        self.assertTrue(all("boundary_id" not in row and "path" not in row for row in principals))
