import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, set_env

COLLECT = runpy.run_path(str(Path(__file__).with_name("collect")))["collect"]
REGIONS = ["eu-central-1", "eu-west-1"]
OUTSIDE = "eu-south-1"
DISABLED = "ap-south-2"
INVENTORY, WORKLOAD = "inventory", "workload"
CONFIG = {
    "regions": REGIONS,
    "accounts": [{"name": INVENTORY, "snapshot_path": "control_account_id"},
                 {"name": WORKLOAD, "snapshot_path": "{region}.workload_account_id"}],
    "boundary": {"inventory-account": INVENTORY},
    "clusters": [{"name": "example-cluster", "region": REGIONS[0], "account": WORKLOAD}],
    "deployment": {"pipelines": [{"name": "example-pipeline", "region": REGIONS[1], "account": INVENTORY}]},
}


def aws_fixture(omit_clusters=False):
    data = {
        ("ec2", "describe-regions", REGIONS[0]): {"Regions": [
            {"RegionName": REGIONS[0], "OptInStatus": "opt-in-not-required"},
            {"RegionName": REGIONS[1], "OptInStatus": "opt-in-not-required"},
            {"RegionName": OUTSIDE, "OptInStatus": "opted-in"},
            {"RegionName": DISABLED, "OptInStatus": "not-opted-in"},
        ]},
        ("eks", "list-clusters", REGIONS[0]): {"clusters": []},
        ("eks", "list-clusters", REGIONS[1]): {"clusters": []},
        ("eks", "list-clusters", OUTSIDE): {"clusters": ["unlisted"]},
        ("codepipeline", "list-pipelines", REGIONS[0]): {"pipelines": []},
        ("codepipeline", "list-pipelines", REGIONS[1]): {"pipelines": [{"name": "example-pipeline"}]},
        ("codepipeline", "list-pipelines", OUTSIDE): {"pipelines": []},
    }
    if omit_clusters:
        data[("eks", "list-clusters", OUTSIDE)] = AwsError("inventory denied")
    return FakeAws(data)


class BoundaryInventory(unittest.TestCase):
    def collect(self, aws, target, snapshot=None, config=CONFIG):
        with set_env(RSC_CHECK="boundary-scope-complete", RSC_DATE=None, RSC_ACCOUNTS_FILE=snapshot):
            return COLLECT(target, aws, config)

    def test_inventory_target_reports_snapshot_names_and_drops_account_ids(self):
        aws = aws_fixture()
        observed_id, other_region_id, outside_id, control_id = [digit * 12 for digit in "2345"]
        snapshot = {
            "control_account_id": control_id,
            REGIONS[0]: {"all_account_ids": {"source-name": observed_id}, "workload_account_id": observed_id},
            REGIONS[1]: {"all_account_ids": {"other-source-name": other_region_id, "undeclared-name": outside_id},
                         "workload_account_id": other_region_id},
        }
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "snapshot.json"
            path.write_text(json.dumps(snapshot))
            evidence = self.collect(aws, INVENTORY, path)
        self.assertEqual(evidence["accounts"], ["undeclared-name", WORKLOAD])
        self.assertEqual(evidence["expected"], {
            "regions": REGIONS,
            "clusters": [],
            "pipelines": [{"name": "example-pipeline", "region": REGIONS[1]}],
            "accounts": [INVENTORY, WORKLOAD],
        })
        self.assertEqual(evidence["opted_in_regions"], [OUTSIDE])
        self.assertIn({"name": OUTSIDE, "clusters": ["unlisted"], "pipelines": []}, evidence["regions"])
        self.assertTrue(all(call[2] != DISABLED for call in aws.calls))
        self.assertEqual({call[2] for call in aws.calls if call[0] == "codepipeline"}, {*REGIONS, OUTSIDE})
        self.assertNotRegex(json.dumps(evidence), r"[0-9]{12}")

    def test_other_accounts_do_not_read_snapshot_and_keep_regional_declarations(self):
        evidence = self.collect(aws_fixture(), WORKLOAD, "missing-snapshot.json")
        self.assertEqual(evidence["accounts"], [])
        self.assertEqual(evidence["expected"]["clusters"], [{"name": "example-cluster", "region": REGIONS[0]}])
        self.assertEqual(evidence["expected"]["pipelines"], [])

    def test_region_listing_without_enabled_regions_fails_collection(self):
        aws = FakeAws({("ec2", "describe-regions", REGIONS[0]): {"Regions": []}})
        with self.assertRaisesRegex(CollectionError, "no enabled"):
            self.collect(aws, WORKLOAD)

    def test_missing_region_availability_is_reported_as_a_missing_api_field(self):
        aws = FakeAws({("ec2", "describe-regions", REGIONS[0]): {"Regions": [{"RegionName": REGIONS[0]}]}})
        with self.assertRaisesRegex(KeyError, "OptInStatus"):
            self.collect(aws, WORKLOAD)

    def test_failed_inventory_read_raises(self):
        with self.assertRaisesRegex(AwsError, "inventory denied"):
            self.collect(aws_fixture(omit_clusters=True), WORKLOAD)
