import json
import runpy
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws import leftovers
from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, set_env

FOLDER = Path(__file__).parent
REGION = "us-east-1"
AT = datetime(2026, 1, 3, 0, 0, tzinfo=timezone.utc)
UID = "1234abcd-1234-1234-1234-123456abcdef"
CONFIG = {"name": "integration", "regions": [REGION], "records": {},
          "accounts": [{"name": "example"}], "metrics": {"clusters": ["platform"]},
          "thresholds": {"leftover-grace-hours": 24}, "clusters": [{"name": "platform"}]}
PROGRAM = runpy.run_path(str(FOLDER / "collect"))


def event(name, response, at="2026-01-02T00:00:00Z", **extra):
    return {"EventTime": at, "CloudTrailEvent": json.dumps({"eventName": name, "eventSource": "ec2.amazonaws.com",
                                                           "responseElements": response, **extra})}


class LeftoversTests(unittest.TestCase):
    def setUp(self):
        leftovers.dns_status.cache_clear()
        self.enterContext(set_env(RSC_CHECK="leftover-cloud-resources"))

    def test_inventory_normalizes_resources_and_cross_references(self):
        allocation = "eipalloc-example"
        balancer = "arn:aws:elasticloadbalancing:us-east-1::loadbalancer/app/example"
        fake = FakeAws({
            ("ec2", "describe-volumes", REGION): {"Volumes": [{"VolumeId": "vol-example", "State": "available",
                                                              "Attachments": [], "CreateTime": "2026-01-01T00:00:00Z"}]},
            ("ec2", "describe-addresses", REGION): {"Addresses": [{"AllocationId": allocation},
                                                                 {"AllocationId": "eipalloc-active", "NetworkInterfaceId": "eni-example"}]},
            ("cloudtrail", "lookup-events", REGION): {"Events": [
                event("AllocateAddress", {"allocationId": allocation}, "2026-01-01T00:00:00Z"),
                event("AcceptAddressTransfer", {"addressTransfer": {"allocationId": allocation}}),
                event("AllocateAddress", {"allocationId": "other-address"}),
                event("AllocateAddress", {"allocationId": allocation}, errorCode="Denied"),
            ]},
            ("ec2", "describe-security-groups", REGION): {"SecurityGroups": [{"GroupId": "sg-example", "GroupName": "app"}]},
            ("ec2", "describe-network-interfaces", REGION): {"NetworkInterfaces": [{"Groups": [{"GroupId": "sg-example"}]}]},
            ("elb", "describe-load-balancers", REGION): {"LoadBalancerDescriptions": []},
            ("elbv2", "describe-load-balancers", REGION): {"LoadBalancers": [{"LoadBalancerArn": balancer, "DNSName": "mock.test"}]},
            ("elbv2", "describe-target-groups", REGION): {"TargetGroups": [{"LoadBalancerArns": [balancer], "TargetGroupArn": "tg-example"}]},
            ("elbv2", "describe-target-health", REGION): {"TargetHealthDescriptions": [{"Target": {"Id": "target-example"}}]},
            ("resourcegroupstaggingapi", "get-resources", REGION): {"ResourceTagMappingList": [
                {"ResourceARN": "resource-example", "Tags": [{"Key": "kubernetes.io/cluster/" + UID},
                                                             {"Key": "sigs.k8s.io/cluster-api-provider-aws/cluster/" + UID}]},
                {"ResourceARN": "resource-platform", "Tags": [{"Key": "kubernetes.io/cluster/platform"}]},
                {"ResourceARN": "resource-unresolved", "Tags": [{"Key": "kubernetes.io/cluster/legacy"}]},
            ]},
        })
        incomplete = []
        region = leftovers.region_inventory(fake, REGION, AT, {"platform"}, incomplete)
        self.assertEqual(region["volumes"], [{"id": "vol-example", "state": "available", "attachments": 0,
                                              "created": "2026-01-01T00:00:00Z"}])
        self.assertEqual(region["addresses"][0], {"id": allocation, "associated": False, "created": "2026-01-02T00:00:00Z"})
        self.assertTrue(region["addresses"][1]["associated"])
        self.assertEqual(region["groups"], [{"id": "sg-example", "default": False, "interfaces": 1}])
        self.assertEqual(region["balancers"][0]["targets"], 1)
        self.assertEqual(region["cluster_tags"], [{"id": "resource-example", "cluster": UID}])
        self.assertEqual(region["unmapped_tags"], [{"id": "resource-unresolved", "cluster": "legacy"}])
        self.assertEqual(region["platform_tag_count"], 1)
        self.assertEqual(len(incomplete), 1)

    def test_address_without_matching_allocation_has_no_invented_age(self):
        aws = FakeAws({("ec2", "describe-addresses", REGION): {"Addresses": [{"AllocationId": "eipalloc-example"}]},
                       ("cloudtrail", "lookup-events", REGION): {"Events": []}})
        incomplete = []
        self.assertIsNone(leftovers.addresses(aws, REGION, AT, incomplete)[0]["created"])
        self.assertIn("eipalloc-example", incomplete[0])

    def test_alias_accepts_cross_account_inventory_and_tracks_unverified_aliases(self):
        aws = FakeAws({("route53", "list-hosted-zones", REGION): {"HostedZones": [{"Id": "/hostedzone/zone-example"}]},
                       ("route53", "list-resource-record-sets", REGION): {"ResourceRecordSets": [
                           {"Name": "one.example.test.", "Type": "A", "AliasTarget": {"DNSName": "dualstack.match.us-east-1.elb.amazonaws.com."}},
                           {"Name": "two.example.test.", "Type": "A", "AliasTarget": {"DNSName": "missing.cloudfront.net."}},
                           {"Name": "other.example.test.", "Type": "A", "AliasTarget": {"DNSName": "bucket.example.test."}},
                       ]},
                       ("cloudfront", "list-distributions", REGION): {}})
        peers = [FakeAws({("elb", "describe-load-balancers", REGION): {"LoadBalancerDescriptions": []},
                          ("elbv2", "describe-load-balancers", REGION): {"LoadBalancers": [{"DNSName": "match.us-east-1.elb.amazonaws.com"}]},
                          ("cloudfront", "list-distributions", REGION): AwsError("inventory denied")})]
        rows, excluded = PROGRAM["aliases"](aws, REGION)
        incomplete = []
        with patch.object(leftovers, "dns_status") as dns:
            PROGRAM["alias_evidence"](rows, [{"name": REGION, "balancers": []}], aws, peers, REGION, incomplete)
        self.assertEqual((excluded, [row["observation"] for row in rows]), (1, ["INVENTORY", "UNRESOLVED"]))
        self.assertEqual(len(incomplete), 1)
        dns.assert_not_called()

    def test_dns_requires_provider_negative_authority(self):
        name = "target.us-east-1.elb.amazonaws.com"
        soa = "us-east-1.elb.amazonaws.com. 30 IN SOA ns.example.test. hostmaster.example.test."
        for status, authority, expected in (("NXDOMAIN", soa, "NXDOMAIN"), ("SERVFAIL", soa, "UNRESOLVED"),
                                            ("NXDOMAIN", "example.test. 30 IN SOA host. contact.", "UNRESOLVED"),
                                            ("NOERROR", soa, "UNRESOLVED")):
            with self.subTest(status=status, authority=authority):
                leftovers.dns_status.cache_clear()
                output = f";; flags: qr rd ra; status: {status}, id: 1\n" + authority
                with patch.object(leftovers.subprocess, "run", return_value=CompletedProcess([], 0, stdout=output)):
                    self.assertEqual(leftovers.dns_status(name), expected)

    def test_hosted_inventory_requires_each_declared_cluster_and_baseline(self):
        def factory(config, cluster):
            class Metrics:
                def instant(self, query, at):
                    return [{"metric": {"cluster": cluster, "namespace": n}} for n in
                            ("kube-system", "cluster-" + UID, "cluster-" + UID + "-hosted")]
            return Metrics()

        cfg = {**CONFIG, "metrics": {"clusters": ["platform", "peer"]},
               "clusters": [{"name": "platform"}, {"name": "peer"}]}
        incomplete = []
        active, absent = PROGRAM["live_inventory"](cfg, AT, factory, incomplete)
        self.assertEqual((active["hosted"], active["complete"]), ([UID], True))
        self.assertFalse(absent["complete"])
        self.assertIn("peer", incomplete[0])
        with self.assertRaises(CollectionError):
            PROGRAM["live_inventory"]({**cfg, "metrics": CONFIG["metrics"]}, AT, factory, [])

    def test_failed_inventory_read_raises(self):
        aws = FakeAws({("ec2", "describe-regions", REGION): AwsError("read failed")})
        with self.assertRaisesRegex(AwsError, "read failed"):
            PROGRAM["collect"]("example", aws=aws, config=CONFIG)
