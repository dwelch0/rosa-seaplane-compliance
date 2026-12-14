import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, FakeGh, set_env

COLLECT = runpy.run_path(str(CHECK / "collect"))["collect"]
REGIONS = ["ap-south-1", "eu-west-1"]
CONFIG = {"name": "example", "regions": REGIONS, "records": None}
PROVENANCE = {"local": True, "file": "exceptions.yaml"}
REGION_INVENTORY = {"Regions": [{"RegionName": region} for region in REGIONS]}


class SecurityGroups(unittest.TestCase):
    def collect(self, aws, entries=(), config=CONFIG):
        register = {"entries": entries, "provenance": PROVENANCE}
        gh = FakeGh({})
        with set_env(RSC_CHECK="aws-security-group-egress", RSC_DATE=None):
            with patch.dict(COLLECT.__globals__, read_register=lambda *_args, **_kwargs: register):
                return COLLECT("example", aws, gh, config)

    def test_reads_enabled_regions_and_resolves_prefix_lists(self):
        permissions = [{"IpProtocol": "17", "FromPort": 0, "ToPort": 65535,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                        "PrefixListIds": [{"PrefixListId": "pl-example"}],
                        "UserIdGroupPairs": [{"GroupId": "sg-peer"}]}]
        aws = FakeAws({
            ("ec2", "describe-regions"): REGION_INVENTORY,
            ("ec2", "describe-security-groups", REGIONS[0]): {"SecurityGroups": [
                {"GroupId": "sg-example", "GroupName": "worker", "VpcId": "vpc-example",
                 "IpPermissionsEgress": permissions * 2},
                {"GroupId": "sg-empty", "GroupName": "default", "VpcId": "vpc-example", "IpPermissionsEgress": []},
            ]},
            ("ec2", "get-managed-prefix-list-entries", REGIONS[0]): {"Entries": [{"Cidr": "128.0.0.0/1"}]},
            ("ec2", "describe-security-groups", REGIONS[1]): {"SecurityGroups": []},
        })
        evidence = self.collect(aws, config=CONFIG | {"regions": REGIONS[:1]})
        first, second = evidence["regions"]
        self.assertEqual(second, {"region": REGIONS[1], "security_groups": []})
        self.assertEqual(first["security_groups"], [
            {"id": "sg-example", "name": "worker", "vpc": "vpc-example", "default": False,
             "egress": [{"protocol": "udp", "from_port": 0, "to_port": 65535,
                         "cidrs": ["0.0.0.0/0", "128.0.0.0/1", "::/0"], "prefix_lists": ["pl-example"],
                         "referenced_groups": ["sg-peer"]}] * 2},
            {"id": "sg-empty", "name": "default", "vpc": "vpc-example", "default": True, "egress": []},
        ])
        self.assertEqual(sum(call[1] == "get-managed-prefix-list-entries" for call in aws.calls), 1)

    def test_unavailable_prefix_list_retains_known_rules_with_incomplete_coverage(self):
        aws = FakeAws({
            ("ec2", "describe-regions"): REGION_INVENTORY,
            ("ec2", "describe-security-groups", REGIONS[0]): {"SecurityGroups": [
                {"GroupId": "sg-example", "GroupName": "worker", "VpcId": "vpc-example",
                 "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                         "PrefixListIds": [{"PrefixListId": "pl-missing"}]}]},
            ]},
            ("ec2", "describe-security-groups", REGIONS[1]): {"SecurityGroups": []},
            ("ec2", "get-managed-prefix-list-entries"): AwsError("prefix list unavailable"),
        })
        evidence = self.collect(aws)
        self.assertEqual(evidence["regions"][0]["security_groups"][0]["egress"][0]["cidrs"], ["0.0.0.0/0"])
        self.assertEqual(evidence["incomplete"], [f"could not resolve prefix list pl-missing in {REGIONS[0]}"])

    def test_expects_only_egress_exceptions_and_preserves_provenance(self):
        aws = FakeAws({("ec2", "describe-regions"): REGION_INVENTORY,
                       ("ec2", "describe-security-groups"): {"SecurityGroups": []}})
        record = {"id": "approved", "subject": "sg-example", "region": None, "expires": "2026-10-02"}
        evidence = self.collect(aws, [{**record, "kind": "egress"}, {**record, "kind": "security-control"}])
        self.assertEqual(evidence["expected"], {"exceptions": [record], "provenance": PROVENANCE})

    def test_failed_inventory_read_raises(self):
        aws = FakeAws({("ec2", "describe-regions"): REGION_INVENTORY,
                       ("ec2", "describe-security-groups"): AwsError("inventory denied")})
        with self.assertRaisesRegex(AwsError, "inventory denied"):
            self.collect(aws)

    def test_no_configured_region_fails_collection(self):
        with self.assertRaisesRegex(CollectionError, "no AWS region"):
            self.collect(FakeAws({}), config=CONFIG | {"regions": []})
