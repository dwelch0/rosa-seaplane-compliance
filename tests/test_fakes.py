import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tests.fakes import FakeAws, FakeGh, set_env


class FakeSources(unittest.TestCase):
    def test_aws_uses_the_most_specific_response_and_records_calls(self):
        aws = FakeAws({("ec2", "describe"): {"Items": []},
                       ("ec2", "describe", "us-east-1"): lambda *args: {"Items": list(args)}})
        self.assertEqual(aws.list("ec2", "describe", "Items", region="us-east-1"), ["--region", "us-east-1"])
        self.assertEqual(aws.list("ec2", "describe", "Items", region="us-west-2"), [])
        self.assertEqual(aws.calls, [("ec2", "describe", "us-east-1", ("--region", "us-east-1")),
                                     ("ec2", "describe", "us-west-2", ("--region", "us-west-2"))])

    def test_queued_replies_can_raise_or_derive_a_response(self):
        source = [{"status": "waiting"}, lambda *flags: flags, ValueError("bad response")]
        gh = FakeGh({"example": source})
        self.assertEqual(gh.api("example"), {"status": "waiting"})
        self.assertEqual(gh.api("example", "-f", "page=2"), ("-f", "page=2"))
        with self.assertRaisesRegex(ValueError, "bad response"):
            gh.api("example")
        with self.assertRaisesRegex(AssertionError, "no responses left"):
            gh.api("example")
        self.assertEqual(len(source), 3)
        self.assertEqual(gh.calls[1], ("example", "-f", "page=2"))

    def test_unexpected_api_call_fails(self):
        with self.assertRaisesRegex(AssertionError, "unexpected call"):
            FakeAws({}).call("example", "list")
        with self.assertRaisesRegex(AssertionError, "unexpected call"):
            FakeGh({}).api("example")

    def test_temporary_environment_can_set_and_clear_with_restoration_on_error(self):
        with set_env(RSC_TEST_ONE="before", RSC_TEST_TWO=None):
            with self.assertRaises(ValueError), set_env(RSC_TEST_ONE=None, RSC_TEST_TWO=3):
                self.assertNotIn("RSC_TEST_ONE", os.environ)
                self.assertEqual(os.environ["RSC_TEST_TWO"], "3")
                raise ValueError("stop")
            self.assertEqual(os.environ["RSC_TEST_ONE"], "before")
            self.assertNotIn("RSC_TEST_TWO", os.environ)
