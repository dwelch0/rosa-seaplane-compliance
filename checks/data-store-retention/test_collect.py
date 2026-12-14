import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws import retention
from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, FakeGh, set_env

REGION = "eu-west-1"
NOW = "2026-10-01T04:28:00Z"
SOURCE = f"arn:aws:ec2:{REGION}:{'0' * 12}:volume/vol-example"
OBJECTIVE = {"id": "proposal", "region": REGION, "store": "example-table", "kind": "dynamodb",
             "status": "proposed", "min-retention-days": 14, "rpo-minutes": 4,
             "source-reference": "https://example.test/retention"}


def backup_point(**changes):
    return {"ResourceArn": SOURCE, "Status": "COMPLETED", "ResourceType": "EBS",
            "CreationDate": "2026-10-01T04:29:00Z", "InitiationDate": NOW,
            "Lifecycle": {"DeleteAfterDays": 14}, **changes}


class RetentionCollectionTests(unittest.TestCase):
    def collect(self, aws):
        collect = runpy.run_path(str(CHECK / "collect"))["collect"]
        config = {"name": "integration", "records": {}, "regions": [REGION]}
        register = {"entries": [OBJECTIVE], "provenance": {"local": True, "file": "recovery-objectives.yaml"}}
        gh = FakeGh({})
        with set_env(RSC_CHECK="data-store-retention", RSC_DATE=None):
            with patch.dict(collect.__globals__, read_register=lambda *_args, **_kwargs: register):
                return collect("regional", aws=aws, gh=gh, config=config)

    def test_inventory_and_proposed_objective_are_collected_separately(self):
        aws = FakeAws({
            ("s3api", "list-buckets"): {"Buckets": [{"Name": "example-bucket", "BucketRegion": REGION},
                                                  {"Name": "out-of-scope", "BucketRegion": "eu-west-2"}]},
            ("rds", "describe-db-clusters"): {"DBClusters": [
                {"DBClusterIdentifier": "example-cluster", "BackupRetentionPeriod": 14, "Status": "available",
                 "LatestRestorableTime": NOW},
            ]},
            ("rds", "describe-db-instances"): {"DBInstances": [
                {"DBInstanceIdentifier": "example-member", "DBClusterIdentifier": "example-cluster"},
                {"DBInstanceIdentifier": "example-instance", "BackupRetentionPeriod": 0, "DBInstanceStatus": "available"},
            ]},
            ("dynamodb", "list-tables"): {"TableNames": ["example-table"]},
            ("dynamodb", "describe-continuous-backups"): {
                "ContinuousBackupsDescription": {"ContinuousBackupsStatus": "ENABLED",
                    "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "ENABLED", "RecoveryPeriodInDays": 14,
                        "LatestRestorableDateTime": NOW, "EarliestRestorableDateTime": "2026-09-17T04:28:00Z"}},
            },
            ("backup", "list-backup-vaults"): {"BackupVaultList": [{"BackupVaultName": "example-vault"}]},
            ("backup", "list-recovery-points-by-backup-vault"): {"RecoveryPoints": [backup_point()]},
            ("s3api", "get-bucket-versioning"): {"Status": "Enabled"},
            ("s3api", "get-bucket-lifecycle-configuration"): {"Rules": [
                {"Status": "Enabled", "NoncurrentVersionExpiration": {"NoncurrentDays": 30}},
                {"Status": "Disabled", "NoncurrentVersionExpiration": {"NoncurrentDays": 2}},
                {"Status": "Enabled", "Expiration": {"Days": 12}},
            ]},
        })
        evidence = self.collect(aws)
        region, = evidence["regions"]
        self.assertEqual((evidence["buckets_outside_regions"], region["cluster_members"], region["backup_vaults"]), (1, 1, 1))
        stores = {row["store"]: row for row in region["stores"]}
        self.assertEqual(set(stores), {"example-table", "example-cluster", "example-instance", "example-bucket", SOURCE})
        self.assertEqual(stores["example-table"]["retention_days"], [14])
        self.assertEqual(stores["example-table"]["earliest_recoverable_at"], "2026-09-17T04:28:00Z")
        self.assertEqual(stores["example-cluster"]["latest_recoverable_at"], NOW)
        self.assertEqual(stores["example-instance"]["mode"], "disabled")
        self.assertEqual(stores["example-bucket"]["retention_days"], [30])
        self.assertIsNone(stores["example-bucket"]["latest_recoverable_at"])
        self.assertEqual(stores[SOURCE]["latest_recoverable_at"], NOW)
        entry, = evidence["expected"]["objectives"]
        self.assertEqual((entry["status"], entry["min_retention_days"], entry["rpo_minutes"]), ("proposed", 14, 4))
        self.assertEqual(evidence["expected"]["provenance"], {"local": True, "file": "recovery-objectives.yaml"})

    def test_bucket_location_alias_and_absent_lifecycle_are_explicit(self):
        aws = FakeAws({
            ("s3api", "list-buckets"): {"Buckets": [{"Name": "example-bucket"}]},
            ("s3api", "get-bucket-location"): {"LocationConstraint": "EU"},
            ("s3api", "get-bucket-versioning"): {"Status": "Suspended"},
            ("s3api", "get-bucket-lifecycle-configuration"): AwsError("AWS: (NoSuchLifecycleConfiguration)"),
        })
        self.assertEqual(list(retention.bucket_regions(aws, REGION)), [("example-bucket", REGION)])
        result = retention.s3(aws, REGION, "example-bucket")
        self.assertEqual((result["mode"], result["retention_days"], result["no_expiry_count"]), ("disabled", [], 1))

    def test_copied_and_failed_points_do_not_prove_freshness(self):
        points = [
            backup_point(Status="PARTIAL", Lifecycle={"DeleteAfterDays": 7}),
            backup_point(SourceBackupVaultArn="example-origin", Lifecycle={"DeleteAfterDays": -1}),
            backup_point(ResourceType="S3", Lifecycle={"DeleteAfterEvent": "DELETE_AFTER_NEXT_BACKUP"}),
        ]
        result = retention.backup_store(SOURCE, points)
        self.assertIsNone(result["latest_recoverable_at"])
        self.assertEqual((result["retention_days"], result["no_expiry_count"], result["unknown_retention_count"]), ([], 1, 1))
        self.assertEqual(result["source_states"], {"PARTIAL": 1, "COMPLETED": 2})

    def test_calculated_deletion_may_precede_the_configured_lifetime(self):
        point = backup_point(CalculatedLifecycle={"DeleteAt": "2026-10-03T04:29:00Z"})
        self.assertEqual(retention.backup_store(SOURCE, [point])["retention_days"], [2])

    def test_missing_cluster_read_fails_instead_of_skipping_the_member(self):
        aws = FakeAws({
            ("rds", "describe-db-clusters"): {"DBClusters": []},
            ("rds", "describe-db-instances"): {"DBInstances": [{"DBClusterIdentifier": "missing"}]},
        })
        with self.assertRaisesRegex(CollectionError, "cluster missing"):
            retention.rds(aws, REGION)

    def test_service_errors_are_not_absence(self):
        aws = FakeAws({
            ("s3api", "get-bucket-versioning"): {"Status": "Enabled"},
            ("s3api", "get-bucket-lifecycle-configuration"): AwsError("AWS: (AccessDenied)"),
        })
        with self.assertRaisesRegex(AwsError, "AccessDenied"):
            retention.s3(aws, REGION, "example-bucket")
