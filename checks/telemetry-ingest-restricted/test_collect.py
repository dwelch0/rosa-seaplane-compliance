import json
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws.client import AwsError
from collectors.github.registers import RegisterError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, set_env
from tool.environment import EnvironmentError_

GATEWAY = {"name": "example-gateway", "account": "example", "region": "us-west-2", "stage": "test-stage",
           "telemetry-write-routes": ["/write"], "telemetry-tenant-header": "X-Scope-OrgID"}
CONFIG = {"gateways": [GATEWAY], "name": "test-env", "records": {}}
ACCOUNT = "4321" * 3
ROLE = f"arn:aws:iam::{ACCOUNT}:role/example-writer"
ARN = f"arn:aws:execute-api:us-west-2:{ACCOUNT}:abc"


def spec():
    post = {"security": [{"aws": []}], "x-amazon-apigateway-integration": {
        "type": "http_proxy", "uri": "https://${stageVariables.host}/write",
        "requestParameters": {"integration.request.header.X-Scope-OrgID": "method.request.header.X-Scope-OrgID"},
    }}
    return {"paths": {"/write": {"post": post}, "/other": {"x-amazon-apigateway-any-method": {
                "x-amazon-apigateway-integration": {"type": "http", "uri": "http://sink.example.invalid./other"}
            }}},
            "components": {"securitySchemes": {"aws": {"x-amazon-apigateway-authtype": "awsSigv4"}}},
            "x-amazon-apigateway-policy": {"Statement": {
                "Effect": "Deny", "Principal": {"AWS": "*", "Service": "example.invalid"},
                "Action": "execute-api:Invoke", "Resource": "execute-api:/*",
                "Condition": {"ArnNotEquals": {"aws:PrincipalArn": ROLE}, "StringEquals": {
                    "aws:PrincipalOrgID": "example-org", "aws:PrincipalAccount": ACCOUNT}},
            }}}


def responses(deployed):
    def export(*args):
        Path(args[-1]).write_text(json.dumps(deployed))
        return {}

    return {
        ("sts", "get-caller-identity"): {"Account": ACCOUNT, "Arn": ROLE},
        ("apigateway", "get-rest-apis"): {"items": [{"id": "abc", "name": GATEWAY["name"], "tags": {"Role": "write"}}]},
        ("apigateway", "get-stage"): {"stageName": "test-stage", "variables": {"host": "sink.example.invalid"}},
        ("apigateway", "get-export"): export,
    }


def entry(**fields):
    return {"match": {"type": "apigateway-rest", "name": "example-*"}, "region": "us-west-2",
            "telemetry-writers": {"/write": [ROLE]}, **fields}


class Telemetry(unittest.TestCase):
    def collect(self, aws, entries=(), target="example/us-west-2/example-gateway/test-stage"):
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        baseline = {"entries": entries, "provenance": {"local": True, "file": "entry-points.yaml"}}
        register = {"side_effect": entries} if isinstance(entries, Exception) else {"return_value": baseline}
        with set_env(RSC_CHECK="telemetry-ingest-restricted", RSC_DATE=None, AWS_PROFILE="example-ro"), \
                patch.dict(collector.__globals__, Aws=lambda _: aws), \
                patch.object(collector.__globals__["environment"], "load", return_value=CONFIG), \
                patch.dict(collector.__globals__, read_register=unittest.mock.Mock(**register)):
            return collector(target)

    def test_reads_deployed_route_facts_and_writer_assignments(self):
        aws = FakeAws(responses(spec()))
        result = self.collect(aws, [entry()])
        gateway, = result["gateways"]
        self.assertEqual(gateway["expected"], {"write_paths": ["/write"], "assignments": [
            {"name": "example-*", "tags": {}, "writers": {"/write": [ROLE]}},
        ]})
        self.assertEqual(gateway["tags"], {"Role": "write"})
        self.assertEqual(result["expected"], {"provenance": {"local": True, "file": "entry-points.yaml"}})
        writer, = [row for row in gateway["routes"] if row["path"] == "/write"]
        self.assertEqual(writer, {"path": "/write", "method": "POST", "resource": f"{ARN}/test-stage/POST/write",
                                  "authorization": [["identity"]], "uri": "https://sink.example.invalid/write",
                                  "integration_path": "/write", "integration_type": "proxy",
                                  "tenant_sources": ["method.request.header.X-Scope-OrgID"]})
        alternate = [row for row in gateway["routes"] if row["path"] == "/other"]
        self.assertGreater(len(alternate), 1)
        self.assertTrue(all(not row["authorization"] and row["integration_path"] == "/other" for row in alternate))
        statement, = gateway["statements"]
        self.assertEqual(statement, {"effect": "deny", "principals": ["*", "Service:example.invalid"], "not_principal": False,
                                     "actions": ["invoke"], "not_action": False, "resources": [f"{ARN}/*"],
                                     "not_resource": False, "conditions": [
                                         {"comparison": "not-equal", "attribute": "identity", "values": [ROLE]},
                                         {"comparison": "stringequals", "attribute": "organization", "values": ["example-org"]},
                                         {"comparison": "stringequals", "attribute": "account", "values": [ACCOUNT]},
                                     ]})

    def test_empty_or_other_region_assignments_leave_no_reviewed_roles(self):
        gateway, = self.collect(FakeAws(responses(spec())), [entry(region="eu-west-1")])["gateways"]
        self.assertEqual(gateway["expected"], {"write_paths": ["/write"], "assignments": []})

    def test_reads_raw_mapping_for_the_declared_tenant_header(self):
        deployed = spec()
        integration = deployed["paths"]["/write"]["post"]["x-amazon-apigateway-integration"]
        integration["requestParameters"] = {
            "integration.request.header.X-Example-Tenant": "method.request.querystring.tenant",
            "integration.request.header.X-Scope-OrgID": "'fixed'",
        }
        with patch.dict(GATEWAY, {"telemetry-tenant-header": "X-Example-Tenant"}):
            gateway, = self.collect(FakeAws(responses(deployed)), [entry()])["gateways"]
        writer, = [row for row in gateway["routes"] if row["path"] == "/write"]
        self.assertEqual(writer["tenant_sources"], ["method.request.querystring.tenant"])
        self.assertEqual(writer["integration_path"], "/write")

    def test_raw_assignments_keep_all_scoped_selectors_for_the_policy(self):
        tagged = entry(match={"type": "apigateway-rest", "tags": {"Role": "write"}})
        gateway, = self.collect(FakeAws(responses(spec())), [entry(), tagged])["gateways"]
        self.assertEqual([assignment["tags"] for assignment in gateway["expected"]["assignments"]],
                         [{}, {"Role": "write"}])

    def test_undeclared_telemetry_gateway_fails_before_reading_aws(self):
        aws = FakeAws({})
        with self.assertRaisesRegex(EnvironmentError_, "unknown gateway target"):
            self.collect(aws, target="outside")
        self.assertEqual(aws.calls, [])

    def test_declaration_with_no_deployed_write_operation_fails_collection(self):
        deployed = spec()
        del deployed["paths"]["/write"]
        with self.assertRaisesRegex(CollectionError, "POST route is absent"):
            self.collect(FakeAws(responses(deployed)))

    def test_aws_error_fails_collection(self):
        data = responses(spec())
        data[("apigateway", "get-export")] = AwsError("AccessDenied")
        with self.assertRaisesRegex(AwsError, "AccessDenied"):
            self.collect(FakeAws(data))

    def test_unreadable_register_fails_collection(self):
        with self.assertRaisesRegex(RegisterError, "not readable"):
            self.collect(FakeAws({}), RegisterError("not readable"))
