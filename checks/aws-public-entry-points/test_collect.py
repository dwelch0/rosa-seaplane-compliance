import json
import runpy
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws import dos
from collectors.aws.client import AwsError
from collectors.github.registers import RegisterError, validate_register
from tests.fakes import FakeAws, FakeGh, set_env

COLLECT = runpy.run_path(str(CHECK / "collect"))["collect"]
REGION = "ap-south-1"
ACCOUNT = "4" * 12
ALB = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:loadbalancer/app/sample/example"
LISTENER = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:listener/app/sample/example/path"
CONFIG = {"name": "example", "regions": [REGION], "records": None}
SPEC = {"components": {"securitySchemes": {"sigv4": {"x-amazon-apigateway-authtype": "awsSigv4"}}},
        "security": [{"sigv4": []}], "paths": {"/items": {"get": {}, "options": {"security": []}}}}


def export(*args):
    Path(args[-1]).write_text(json.dumps(SPEC))
    return {}


def inventory():
    return {
        ("sts", "get-caller-identity"): {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:role/readonly"},
        ("ec2", "describe-regions"): {"Regions": [{"RegionName": REGION}]},
        ("shield", "get-subscription-state"): {"SubscriptionState": "INACTIVE"},
        ("apigateway", "get-rest-apis"): {"items": []},
        ("apigateway", "get-domain-names"): {"items": []},
        ("apigatewayv2", "get-apis"): {"Items": []},
        ("apigatewayv2", "get-domain-names"): {"Items": []},
        ("elbv2", "describe-load-balancers"): {"LoadBalancers": []},
        ("elb", "describe-load-balancers"): {"LoadBalancerDescriptions": []},
        ("cloudfront", "list-distributions"): {"DistributionList": {"Quantity": 0, "IsTruncated": False}},
    }


class PublicEntries(unittest.TestCase):
    def collect(self, aws):
        with TemporaryDirectory() as directory:
            (Path(directory) / "entry-points.yaml").write_text(
                "version: 1\nscopes: [{environment: example, entries: []}]\n")
            with set_env(RSC_CHECK="aws-public-entry-points", RSC_RECORDS_LOCAL=directory, RSC_DATE=None):
                return COLLECT("example", aws, FakeGh({}), CONFIG)

    def test_discovers_public_balancers_cloudfront_and_custom_domains(self):
        waf_rule = {"Priority": 1, "Action": {"Block": {}}, "Statement": {
            "RateBasedStatement": {"Limit": 1000, "AggregateKeyType": "IP", "ScopeDownStatement": {}}}}
        data = inventory() | {
            ("elbv2", "describe-load-balancers"): {"LoadBalancers": [
                {"Scheme": "internal"},
                {"Scheme": "internet-facing", "Type": "application", "LoadBalancerArn": ALB,
                 "LoadBalancerName": "example-lb"},
            ]},
            ("elbv2", "describe-tags"): {"TagDescriptions": [
                {"ResourceArn": ALB, "Tags": [{"Key": "service", "Value": "ui"}]}]},
            ("elbv2", "describe-listeners"): {"Listeners": [
                {"Protocol": "HTTPS", "Port": 443, "ListenerArn": LISTENER, "SslPolicy": "ELBSecurityPolicy-Example"}]},
            ("elbv2", "describe-rules"): {"Rules": [
                {"IsDefault": True, "Priority": "default", "Actions": [
                    {"Order": 2, "Type": "forward"}, {"Order": 1, "Type": "authenticate-oidc"}]}]},
            ("wafv2", "get-web-acl-for-resource"): {"WebACL": {"Rules": [waf_rule]}},
            ("apigatewayv2", "get-domain-names"): {"Items": [
                {"DomainName": "service.example.invalid", "DomainNameConfigurations": [{"SecurityPolicy": "TLS_1_2"}]}]},
            ("cloudfront", "list-distributions"): [
                {"DistributionList": {"Quantity": 0, "IsTruncated": True, "NextMarker": "second"}},
                {"DistributionList": {"Quantity": 1, "IsTruncated": False, "Items": [
                    {"Enabled": True, "Id": "distribution", "ARN": "example-arn", "WebACLId": "",
                     "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.2_2021"},
                     "DefaultCacheBehavior": {"ViewerProtocolPolicy": "https-only"}, "CacheBehaviors": {
                         "Items": [{"PathPattern": "/items/*", "ViewerProtocolPolicy": "redirect-to-https"}]}}]}},
            ],
        }
        aws = FakeAws(data)
        evidence = self.collect(aws)
        points = {row["type"]: row for row in evidence["entry_points"]}
        self.assertEqual(set(points), {"alb", "apigateway-domain", "cloudfront"})
        alb = points["alb"]
        self.assertEqual(alb["tags"], {"service": "ui"})
        unit, = alb["units"]
        self.assertEqual(unit["rules"][0]["actions"], ["authenticate-oidc", "forward"])
        self.assertEqual(unit["rate_rules"], [{"action": "Block", "aggregation": "IP", "limit": 1000, "scoped": True}])
        self.assertEqual(points["apigateway-domain"]["units"][0]["tls_policy"], "TLS_1_2")
        self.assertEqual([(row["name"], row["protocol"], row["tls_policy"]) for row in points["cloudfront"]["units"]],
                         [("default cache", "https-only", "TLSv1.2_2021"), ("/items/*", "redirect-to-https", "TLSv1.2_2021")])
        self.assertEqual(aws.calls[-1][-1][-2:], ("--marker", "second"))
        self.assertEqual(evidence["shield_subscription"], "INACTIVE")

    def test_reads_live_deployment_exports_and_individual_throttle_settings(self):
        data = inventory() | {
            ("apigateway", "get-rest-apis"): {"items": [
                {"id": "rest", "name": "rest-example", "endpointConfiguration": {"types": ["REGIONAL"]}}]},
            ("apigateway", "get-stages"): {"item": [
                {"stageName": "example", "methodSettings": {"~1items/GET": {
                    "throttlingRateLimit": 12, "throttlingBurstLimit": 24}}}]},
            ("apigateway", "get-export"): export,
            ("wafv2", "get-web-acl-for-resource"): {},
            ("apigatewayv2", "get-apis"): {"Items": [
                {"ProtocolType": "HTTP", "ApiId": "http", "Name": "http-example", "DisableExecuteApiEndpoint": True}]},
            ("apigatewayv2", "get-stages"): {"Items": [
                {"StageName": "example", "DefaultRouteSettings": {"ThrottlingRateLimit": 10, "ThrottlingBurstLimit": 20},
                 "RouteSettings": {"GET /items": {"ThrottlingRateLimit": 2}}}]},
            ("apigatewayv2", "export-api"): export,
        }
        rest, http = self.collect(FakeAws(data))["entry_points"]
        self.assertEqual((rest["type"], http["type"]), ("apigateway-rest", "apigateway-http"))
        self.assertTrue(rest["default_endpoint"])
        self.assertFalse(http["default_endpoint"])
        routes = rest["units"][0]["routes"]
        self.assertEqual(routes[0], {"name": "GET /items", "method": "GET", "authorization": [["aws-iam"]],
                                     "rate": 12, "burst": 24})
        self.assertEqual(routes[1]["authorization"], [[]])
        self.assertEqual(http["units"][0]["routes"][0]["rate"], 2)
        self.assertTrue(all(unit["tls_policy"] is None for point in (rest, http) for unit in point["units"]))

    def test_schema_restricts_transport_and_writer_selectors_to_applicable_types(self):
        entry = {"id": "example", "match": {"type": "nlb", "name": "sample"}, "transport": "passthrough",
                 "authentication": "none", "rate-limit": "exempt", "waf": "optional", "tls-policy": "tls",
                 "default-endpoint": "allowed"}

        def verify(candidate):
            return validate_register("entry-points", json.dumps({"version": 1,
                "scopes": [{"environment": "example", "entries": [candidate]}]}))

        verify(entry)
        invalid = deepcopy(entry)
        invalid["match"]["type"] = "alb"
        with self.assertRaises(RegisterError):
            verify(invalid)
        del invalid["transport"]
        invalid["telemetry-writers"] = {"/write": [f"arn:aws:iam::{ACCOUNT}:role/writer"]}
        with self.assertRaises(RegisterError):
            verify(invalid)
        invalid["match"]["type"] = "apigateway-rest"
        verify(invalid)
        no_tags = dict(entry, match={"type": "cloudfront", "tags": {"service": "test"}})
        del no_tags["transport"]
        with self.assertRaises(RegisterError):
            verify(no_tags)

    def test_subscribed_shield_records_protection_arns(self):
        aws = FakeAws({("shield", "get-subscription-state"): {"SubscriptionState": "ACTIVE"},
                       ("shield", "list-protections"): {"Protections": [{"ResourceArn": ALB}]}})
        self.assertEqual(dos.shield(aws), ("ACTIVE", {ALB}))

    def test_aws_inventory_failure_raises(self):
        data = inventory() | {("apigateway", "get-rest-apis"): AwsError("inventory denied")}
        with self.assertRaisesRegex(AwsError, "inventory denied"):
            self.collect(FakeAws(data))
