import base64
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws.client import AwsError
from collectors.aws.iam import ReportError
from tests.fakes import FakeAws, set_env

HEADER = "user,arn,password_enabled,access_key_1_active,access_key_2_active"
ROOT = "<root_account>,arn:x,not_supported,true,false"
USER = "example-user,arn:y,false,false,true"


def responses(*rows, summary=None):
    text = "\n".join((HEADER, *rows)) + "\n"
    return {
        ("iam", "generate-credential-report"): {"State": "COMPLETE"},
        ("iam", "get-credential-report"): {
            "Content": base64.b64encode(text.encode()).decode(),
            "GeneratedTime": "2026-10-01T02:03:04+00:00",
        },
        ("iam", "get-account-summary"): summary or {
            "SummaryMap": {"AccountPasswordPresent": 1, "AccountAccessKeysPresent": 1},
        },
    }


class Credentials(unittest.TestCase):
    def collect(self, aws, entries=()):
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        register = {"entries": list(entries), "provenance": {"local": True, "file": "exceptions.yaml"}}
        with set_env(RSC_CHECK="no-long-term-keys", RSC_DATE=None, AWS_PROFILE="example-ro"), \
                patch.dict(collector.__globals__, Aws=lambda _: aws, Gh=lambda: None,
                           read_register=lambda *_args, **_kwargs: register), \
                patch.object(collector.__globals__["environment"], "load",
                             return_value={"name": "example", "records": None}):
            return collector("example")

    def test_normalizes_report_and_root_summary(self):
        aws = FakeAws(responses(ROOT, USER))
        result = self.collect(aws)
        self.assertEqual(result["target"], "example")
        self.assertEqual(result["generated_at"], "2026-10-01T02:03:04Z")
        self.assertEqual(result["root"], {"access_key_present": True, "active_access_keys": 1,
                                          "console_password": True})
        self.assertEqual(result["users"], [{"name": "example-user", "active_access_keys": 1,
                                            "console_password": False}])
        self.assertEqual([call[1] for call in aws.calls], ["generate-credential-report",
                                                          "get-credential-report", "get-account-summary"])

    def test_copies_only_access_key_exceptions(self):
        key = {"id": "ci-key", "kind": "access-key", "subject": "example-user", "expires": "2026-11-01",
               "reason": "CI", "ticket": "EXAMPLE-1"}
        other = {**key, "id": "trust", "kind": "iam-trust", "subject": "example-role"}
        result = self.collect(FakeAws(responses(ROOT, USER)), [key, other])
        self.assertEqual(result["expected"]["key_exceptions"],
                         [{"id": "ci-key", "subject": "example-user", "expires": "2026-11-01"}])

    def test_duplicate_root_rows_fail_collection(self):
        with self.assertRaises(ReportError):
            self.collect(FakeAws(responses(ROOT, ROOT)))

    def test_unknown_user_password_status_fails_collection(self):
        with self.assertRaisesRegex(KeyError, "console_password_enabled"):
            self.collect(FakeAws(responses(ROOT, "example-user,arn:y,N/A,false,true")))

    def test_missing_root_key_fact_fails_collection(self):
        with self.assertRaisesRegex(KeyError, "AccountAccessKeysPresent"):
            self.collect(FakeAws(responses(ROOT, summary={"SummaryMap": {"AccountPasswordPresent": 0}})))

    def test_summary_access_error_fails_collection(self):
        with self.assertRaisesRegex(AwsError, "AccessDenied"):
            self.collect(FakeAws(responses(ROOT, summary=AwsError("AccessDenied"))))
