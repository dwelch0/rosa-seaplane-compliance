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

COLLECT = runpy.run_path(str(CHECK / "collect"))["collect"]
REGIONS = ["ap-south-1", "eu-west-1"]
CONFIG = {"name": "example", "regions": REGIONS, "records": None}
ACCOUNT = "4" * 12
ISSUER = "id.example.invalid/test/"
OIDC = f"arn:aws:iam::{ACCOUNT}:oidc-provider/{ISSUER}"
SAML = f"arn:aws:iam::{ACCOUNT}:saml-provider/example"
METADATA = '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:example:id"/>'
PROVENANCE = {"local": True, "file": "identity-providers.yaml"}

EMPTY = {
    ("iam", "list-saml-providers"): {"SAMLProviderList": []},
    ("iam", "list-open-id-connect-providers"): {"OpenIDConnectProviderList": []},
    ("elbv2", "describe-load-balancers"): {"LoadBalancers": []},
}


def load_balancer_region(region, protocol, port, actions):
    load_balancer = f"arn:aws:elasticloadbalancing:{region}:{ACCOUNT}:loadbalancer/app/other-name/fake"
    listener = f"arn:aws:elasticloadbalancing:{region}:{ACCOUNT}:listener/app/other-name/fake/example"
    return {
        ("elbv2", "describe-load-balancers", region): {"LoadBalancers": [
            {"Scheme": "internal", "Type": "application"},
            {"Scheme": "internet-facing", "Type": "network"},
            {"Scheme": "internet-facing", "Type": "application", "LoadBalancerArn": load_balancer,
             "LoadBalancerName": "other-name"},
        ]},
        ("elbv2", "describe-listeners", region): {
            "Listeners": [{"ListenerArn": listener, "Protocol": protocol, "Port": port}]},
        ("elbv2", "describe-rules", region): {"Rules": [
            {"Actions": [{"Type": "redirect"}], "IsDefault": True, "Priority": "default"},
            {"Actions": actions, "IsDefault": False, "Priority": "2"},
        ]},
    }


class SignIn(unittest.TestCase):
    def collect(self, aws, rows=(), config=CONFIG):
        register = {"entries": rows, "provenance": PROVENANCE}
        with set_env(RSC_CHECK="sign-in-paths-restricted", RSC_DATE=None):
            with patch.dict(COLLECT.__globals__, read_register=lambda *_args, **_kwargs: register):
                return COLLECT("example", aws, FakeGh({}), config)

    def test_reads_both_provider_protocols_and_preserves_client_ids(self):
        responses = EMPTY | {
            ("iam", "list-saml-providers"): {"SAMLProviderList": [{"Arn": SAML}]},
            ("iam", "get-saml-provider"): {"SAMLMetadataDocument": quote(METADATA, safe="")},
            ("iam", "list-open-id-connect-providers"): {"OpenIDConnectProviderList": [{"Arn": OIDC}]},
            ("iam", "get-open-id-connect-provider"): {"Url": ISSUER, "ClientIDList": ["two", "one"]},
        }
        example = {"kind": "provider", "protocol": "saml", "name": "example", "region": None,
                   "issuer": "urn:example:id"}
        evidence = self.collect(FakeAws(responses), [example, {**example, "region": REGIONS[0]}])
        self.assertEqual(evidence["providers"], [
            {"protocol": "saml", "name": "example", "issuer": "urn:example:id", "client_ids": []},
            {"protocol": "oidc", "name": ISSUER, "issuer": f"https://{ISSUER}", "client_ids": ["one", "two"]},
        ])
        self.assertEqual(evidence["expected"], {
            "providers": [{"protocol": "saml", "name": "example", "issuer": "urn:example:id", "client_ids": [],
                           "region": region} for region in [None, REGIONS[0]]],
            "issuers": [], "provenance": PROVENANCE,
        })

    def test_evaluates_non_ui_balancers_in_every_configured_region(self):
        config = {"Issuer": f"https://{ISSUER}", "OnUnauthenticatedRequest": "allow"}
        data = EMPTY | load_balancer_region(REGIONS[0], "HTTPS", 443, [
            {"Type": "forward", "Order": 2},
            {"Type": "authenticate-oidc", "Order": 1, "AuthenticateOidcConfig": config},
        ]) | load_balancer_region(REGIONS[1], "HTTP", 80, [{"Type": "forward"}])
        listeners = self.collect(FakeAws(data))["listeners"]
        self.assertEqual([(row["balancer"], row["region"], row["port"]) for row in listeners],
                         [("other-name", REGIONS[0], 443), ("other-name", REGIONS[1], 80)])
        self.assertEqual(listeners[0]["rules"][1]["actions"], [
            {"type": "authenticate", "issuer": f"https://{ISSUER}", "unauthenticated": "allow"},
            {"type": "forward", "issuer": None, "unauthenticated": None},
        ])
        self.assertEqual(listeners[1]["rules"][1]["actions"], [
            {"type": "forward", "issuer": None, "unauthenticated": None},
        ])

    def test_cognito_action_normalizes_issuer_and_default_behavior(self):
        pool = f"arn:aws:cognito-idp:{REGIONS[0]}:{ACCOUNT}:userpool/example"
        data = EMPTY | load_balancer_region(REGIONS[0], "HTTPS", 443, [
            {"Type": "authenticate-cognito", "AuthenticateCognitoConfig": {"UserPoolArn": pool}},
        ])
        action = self.collect(FakeAws(data))["listeners"][0]["rules"][1]["actions"][0]
        self.assertEqual(action, {"type": "authenticate", "unauthenticated": "authenticate",
                                  "issuer": f"https://cognito-idp.{REGIONS[0]}.amazonaws.com/example"})

    def test_failed_inventory_read_raises(self):
        data = EMPTY | {("elbv2", "describe-load-balancers", REGIONS[1]): AwsError("inventory denied")}
        with self.assertRaisesRegex(AwsError, "inventory denied"):
            self.collect(FakeAws(data))

    def test_no_configured_region_fails_collection(self):
        with self.assertRaisesRegex(CollectionError, "no AWS region"):
            self.collect(FakeAws({}), config=CONFIG | {"regions": []})

    def test_scanned_regions_and_scoped_provider_approvals_are_evidence(self):
        provider = {"kind": "provider", "protocol": "saml", "name": "example", "region": REGIONS[0],
                    "issuer": "urn:example:id"}
        evidence = self.collect(FakeAws(EMPTY), [provider])
        self.assertEqual(evidence.get("regions"), REGIONS)
        [approval] = evidence["expected"]["providers"]
        self.assertEqual((approval["region"], approval["issuer"]), (REGIONS[0], "urn:example:id"))

    def test_jwt_validation_normalizes_issuer_and_rejects_unauthenticated_requests(self):
        data = EMPTY | load_balancer_region(REGIONS[0], "HTTPS", 443, [
            {"Type": "jwt-validation", "Order": 1, "JwtValidationConfig": {"Issuer": f"https://{ISSUER}"}},
            {"Type": "forward", "Order": 2},
        ])
        action = self.collect(FakeAws(data))["listeners"][0]["rules"][1]["actions"][0]
        self.assertEqual(action, {"type": "authenticate", "issuer": f"https://{ISSUER}", "unauthenticated": "deny"})

    def test_saml_register_requires_issuer_and_accepts_entity_urn(self):
        entry = {"id": "example", "kind": "provider", "protocol": "saml", "name": "example"}
        record = {"version": 1, "scopes": [{"environment": "example", "entries": [entry]}]}
        with self.assertRaises(RegisterError):
            validate_register("identity-providers", json.dumps(record))
        entry["issuer"] = "urn:example:id"
        self.assertEqual(validate_register("identity-providers", json.dumps(record)), record)
