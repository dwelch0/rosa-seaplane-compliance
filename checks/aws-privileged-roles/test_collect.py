import json
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws.client import AwsError
from collectors.github.registers import RegisterError, validate_register
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, FakeGh, set_env

ROLE_NAME = "example-role"
ROLE_ARN = "arn:aws:iam::" + "0" * 12 + ":role/team/" + ROLE_NAME
MANAGED = "arn:aws:iam::aws:policy/ExamplePolicy"
ADMIN = {"Statement": {"Effect": "Allow", "Action": "IAM:*", "Resource": "*"}}
CONFIG = {"records": {}, "name": "integration", "thresholds": {"privileged-session-seconds": 3600}}
REGISTERS = {
    "privileged-access": {"entries": [{"kind": "role", "role": ROLE_NAME, "region": "eu-west-1",
                                       "trusted-principals": ["reviewed"]}],
                          "provenance": {"local": True, "file": "privileged-access.yaml"}},
    "exceptions": {"entries": [{"kind": "iam-trust", "subject": "reviewed-conditional", "region": None},
                               {"kind": "iam-trust", "subject": "another-region", "region": "eu-west-1"}],
                   "provenance": {"local": True, "file": "exceptions.yaml"}},
}


def responses():
    return {
        ("iam", "get-account-authorization-details"): {
            "UserDetailList": [{"UserName": "example-user", "UserPolicyList": [], "GroupList": ["operators"]}],
            "GroupDetailList": [{"GroupName": "operators", "GroupPolicyList": [
                {"PolicyName": "team-policy", "PolicyDocument": quote(json.dumps(ADMIN))}]}],
            "RoleDetailList": [{"RoleName": ROLE_NAME, "Arn": ROLE_ARN, "RolePolicyList": [],
                                "AttachedManagedPolicies": [{"PolicyArn": MANAGED}],
                                "PermissionsBoundary": {"PermissionsBoundaryArn": MANAGED},
                                "AssumeRolePolicyDocument": {"Statement": [
                                    {"Effect": "Allow", "Action": ["sts:AssumeRole"], "Principal": "*"},
                                    {"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                                     "Principal": {"Federated": "reviewed"}, "Condition": {"test": {}}},
                                    {"Effect": "Allow", "Action": "sts:TagSession", "Principal": "*"},
                                ]}}],
            "Policies": [{"Arn": MANAGED, "PolicyVersionList": [
                {"IsDefaultVersion": False, "Document": ADMIN},
                {"IsDefaultVersion": True, "Document": {"Statement": {
                    "Effect": "Allow", "NotAction": ["Organizations:*"], "Resource": "*"}}},
            ]}],
        },
        ("iam", "list-roles"): {"Roles": [{"RoleName": ROLE_NAME, "MaxSessionDuration": 7200, "Arn": ROLE_ARN}]},
    }


class PrivilegedRoles(unittest.TestCase):
    def collect(self, aws):
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        gh = FakeGh({})
        with set_env(RSC_CHECK="aws-privileged-roles", RSC_DATE=None, AWS_PROFILE="example-ro"), \
                patch.dict(collector.__globals__, Aws=lambda _: aws, Gh=lambda: gh), \
                patch.object(collector.__globals__["environment"], "load", return_value=CONFIG), \
                patch.dict(collector.__globals__, read_registers=unittest.mock.Mock(return_value=REGISTERS)):
            register = collector.__globals__["read_registers"]
            result = collector("example")
        register.assert_called_once_with(gh, CONFIG["records"], ("privileged-access", "exceptions"),
                                         environment="integration", account="example")
        return result

    def test_normalizes_group_attachment_default_version_and_role_trust(self):
        aws = FakeAws(responses())
        evidence = self.collect(aws)
        user, role = evidence["principals"]
        [inline] = user["policy_ids"]
        self.assertEqual(evidence["policies"][inline], [
            {"effect": "Allow", "actions": ["iam:*"], "action_count": 1, "not_action": False, "resources": ["*"],
             "not_resource": False, "conditional": False}])
        self.assertEqual(evidence["policies"][MANAGED], [
            {"effect": "Allow", "actions": ["organizations:*"], "action_count": 1, "not_action": True, "resources": ["*"],
             "not_resource": False, "conditional": False}])
        self.assertEqual(role["max_session_seconds"], 7200)
        self.assertEqual(role["trust"], [
            {"effect": "Allow", "conditional": False, "principals": {"aws": ["*"], "service": [], "federated": []}},
            {"effect": "Allow", "conditional": True, "principals": {"aws": [], "service": [], "federated": ["reviewed"]}},
        ])
        self.assertEqual(evidence["expected"], {"approved": [{"role": ROLE_NAME, "region": "eu-west-1",
                                                             "trusted_principals": ["reviewed"]}],
                                                "threshold_seconds": 3600, "trust_exceptions": ["reviewed-conditional"],
                                                "provenance": {key: value["provenance"] for key, value in REGISTERS.items()}})
        self.assertEqual([call[1] for call in aws.calls], ["get-account-authorization-details", "list-roles"])

    def test_missing_inline_user_documents_are_read(self):
        source = responses()
        del source[("iam", "get-account-authorization-details")]["UserDetailList"][0]["UserPolicyList"]
        source[("iam", "list-user-policies")] = {"PolicyNames": ["delegated"]}
        source[("iam", "get-user-policy")] = {"PolicyName": "delegated", "UserName": "example-user",
                                              "PolicyDocument": ADMIN}
        evidence = self.collect(FakeAws(source))
        self.assertIn("inline/user/example-user/delegated", evidence["principals"][0]["policy_ids"])

    def test_missing_managed_policy_is_not_treated_as_empty(self):
        source = responses()
        source[("iam", "get-account-authorization-details")]["Policies"].clear()
        with self.assertRaises(KeyError):
            self.collect(FakeAws(source))

    def test_role_changes_fail_collection(self):
        source = responses()
        source[("iam", "list-roles")]["Roles"].clear()
        with self.assertRaisesRegex(CollectionError, "role inventory changed"):
            self.collect(FakeAws(source))

    def test_denied_iam_read_fails_collection(self):
        with self.assertRaisesRegex(AwsError, "AccessDenied"):
            self.collect(FakeAws({("iam", "get-account-authorization-details"): AwsError("AccessDenied")}))

    def test_retains_only_wildcard_actions_and_counts_excluded_service_policies(self):
        source = responses()
        inventory = source[("iam", "get-account-authorization-details")]
        service_policy = "arn:aws:iam::aws:policy/aws-service-role/Example"
        inventory["RoleDetailList"][0]["AttachedManagedPolicies"].append({"PolicyArn": service_policy})
        inventory["Policies"].append({"Arn": service_policy, "PolicyVersionList": [
            {"IsDefaultVersion": True, "Document": ADMIN}]})
        document = inventory["Policies"][0]["PolicyVersionList"][1]["Document"]
        document["Statement"]["NotAction"].append("organizations:DescribeOrganization")
        evidence = self.collect(FakeAws(source))
        self.assertEqual(evidence.get("skipped_service_role_policies"), 1)
        self.assertNotIn(service_policy, evidence["policies"])
        self.assertNotIn(service_policy, evidence["principals"][1]["policy_ids"])
        [statement] = evidence["policies"][MANAGED]
        self.assertEqual((statement["actions"], statement["action_count"]), (["organizations:*"], 2))

    def test_schema_accepts_iam_trust_only_for_exact_role_names(self):
        entry = {"id": "reviewed", "kind": "iam-trust", "subject": ROLE_NAME, "reason": "approved trust",
                 "ticket": "example-ticket", "starts": "2026-10-01", "expires": "2026-10-15"}
        record = {"version": 1, "scopes": [{"environment": "example", "entries": [entry]}]}
        self.assertEqual(validate_register("exceptions", json.dumps(record)), record)
        entry["subject"] = "example-*"
        with self.assertRaises(RegisterError):
            validate_register("exceptions", json.dumps(record))
