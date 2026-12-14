import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws.client import AwsError
from collectors.github.registers import RegisterError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, FakeGh, set_env

collect = runpy.run_path(str(Path(__file__).with_name("collect")))["collect"]
FIRST, SECOND, DISABLED = "eu-west-1", "eu-west-2", "eu-south-1"
VERSION = "b" * 36
CONFIG = {"name": "integration", "regions": [FIRST], "records": None}


def secret(name, **fields):
    return {"Name": name, "ARN": f"arn:example:secretsmanager:example:secret:{name}", **fields}


class SecretEvidence(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.draft = root / "secret-rotation.yaml"
        self.enterContext(set_env(RSC_CHECK="secret-rotation-records", RSC_RECORDS_LOCAL=root))
        self.write_register()
        self.responses = {
            ("ec2", "describe-regions", FIRST): {"Regions": [
                {"RegionName": FIRST, "OptInStatus": "opt-in-not-required"},
                {"RegionName": SECOND, "OptInStatus": "opted-in"},
                {"RegionName": DISABLED, "OptInStatus": "not-opted-in"}]},
            ("secretsmanager", "list-secrets", FIRST): {"SecretList": [secret("scheduled", RotationEnabled=True)]},
            ("secretsmanager", "list-secrets", SECOND): {"SecretList": [secret("example", LastRotatedDate="2026-01-01T01:00:00+01:00")]},
        }

    def write_register(self, scopes=None):
        if scopes is None:
            scopes = [{"environment": "integration", "entries": []}]
        self.draft.write_text(yaml.safe_dump({"version": 1, "scopes": scopes}))

    def write_external_record(self, **scope):
        self.write_register([{"environment": "integration", **scope, "entries": [
            {"id": "external-example", "method": "external", "name": "example", "rotated-at": "2026-01-01T00:00:00Z",
             "next-due": "2027-01-01T00:00:00Z", "version-id": VERSION, "reference": "example-ticket"}]}])

    def test_inventories_enabled_regions_and_defaults_absent_schedule_to_disabled(self):
        aws = FakeAws(self.responses)
        evidence = collect("example", aws, FakeGh({}), CONFIG)
        self.assertEqual(evidence["regions"], [FIRST, SECOND])
        scheduled, external = evidence["secrets"]
        self.assertTrue(scheduled["rotation_enabled"])
        self.assertEqual(external, {"region": SECOND, "name": "example", "rotation_enabled": False,
                                    "current_version_id": None, "current_version_created_at": None})
        self.assertEqual(aws.calls[-1][:3], ("secretsmanager", "list-secrets", SECOND))
        self.assertEqual(evidence["expected"]["provenance"], {"local": True, "file": "secret-rotation.yaml"})
        self.assertNotIn(str(self.draft.parent), json.dumps(evidence))

    def test_external_version_metadata_is_read_only_for_a_matching_record(self):
        self.write_external_record(account="example", region=SECOND)
        self.responses[("secretsmanager", "list-secret-version-ids", SECOND)] = {"Versions": [
            {"VersionId": "a" * 36, "VersionStages": ["AWSPREVIOUS"], "CreatedDate": "2025-12-01T00:00:00+00:00"},
            {"VersionId": VERSION, "VersionStages": ["AWSCURRENT"], "CreatedDate": "2026-01-01T01:30:00+01:00"}]}
        aws = FakeAws(self.responses)
        evidence = collect("example", aws, FakeGh({}), CONFIG)
        self.assertEqual(evidence["secrets"][1]["current_version_id"], VERSION)
        self.assertEqual(evidence["secrets"][1]["current_version_created_at"], "2026-01-01T00:30:00Z")
        self.assertEqual([call[:3] for call in aws.calls if call[1] == "list-secret-version-ids"],
                         [("secretsmanager", "list-secret-version-ids", SECOND)])
        self.assertEqual(evidence["expected"]["records"], [{"id": "external-example", "name": "example", "region": SECOND,
                          "method": "external", "rotated_at": "2026-01-01T00:00:00Z", "next_due": "2027-01-01T00:00:00Z",
                          "version_id": VERSION, "reference": "example-ticket"}])

    def test_current_version_must_be_unique(self):
        self.write_external_record(account="example", region=SECOND)
        self.responses[("secretsmanager", "list-secret-version-ids", SECOND)] = {"Versions": [
            {"VersionId": VERSION, "VersionStages": ["AWSPREVIOUS"], "CreatedDate": "2026-01-01T00:00:00Z"}]}
        with self.assertRaisesRegex(CollectionError, "unique current version"):
            collect("example", FakeAws(self.responses), FakeGh({}), CONFIG)

    def test_replicas_are_counted_and_require_reachable_primaries(self):
        self.responses[("secretsmanager", "list-secrets", SECOND)]["SecretList"].append(secret("scheduled", PrimaryRegion=FIRST))
        evidence = collect("example", FakeAws(self.responses), FakeGh({}), CONFIG)
        self.assertEqual((len(evidence["secrets"]), evidence["replicas_skipped"]), (2, 1))
        self.responses[("secretsmanager", "list-secrets", FIRST)]["SecretList"].clear()
        with self.assertRaisesRegex(CollectionError, "primary-region inventory"):
            collect("example", FakeAws(self.responses), FakeGh({}), CONFIG)

    def test_only_reader_active_exceptions_enter_evidence_in_canonical_scope(self):
        self.write_register([{"environment": "integration", "region": "global", "entries": [
            {"id": "expired", "method": "exception", "name": "example", "expires": "2026-01-02", "reason": "example"},
            {"id": "active", "method": "exception", "name": "example", "expires": "2026-01-03", "reason": "example"},
        ]}])
        with set_env(RSC_DATE="2026-01-02"):
            evidence = collect("example", FakeAws(self.responses), FakeGh({}), CONFIG)
        self.assertEqual(evidence["expected"]["records"], [
            {"id": "active", "method": "exception", "name": "example", "region": None},
        ])

    def test_inaccessible_inventory_version_or_register_fails_collection(self):
        self.responses[("secretsmanager", "list-secrets", SECOND)] = AwsError("denied inventory")
        with self.assertRaisesRegex(AwsError, "denied inventory"):
            collect("example", FakeAws(self.responses), FakeGh({}), CONFIG)
        self.responses[("secretsmanager", "list-secrets", SECOND)] = {"SecretList": [secret("example")]}
        self.write_external_record()
        self.responses[("secretsmanager", "list-secret-version-ids", SECOND)] = AwsError("denied metadata")
        with self.assertRaisesRegex(AwsError, "denied metadata"):
            collect("example", FakeAws(self.responses), FakeGh({}), CONFIG)
        self.draft.unlink()
        with self.assertRaises(RegisterError):
            collect("example", FakeAws(self.responses), FakeGh({}), CONFIG)
