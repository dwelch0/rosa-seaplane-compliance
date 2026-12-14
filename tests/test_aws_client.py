import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collectors.aws.client import Aws


class AwsList(unittest.TestCase):
    def test_selects_the_field_and_passes_region_and_arguments(self):
        aws = Aws("example-ro")
        rows = [{"Name": "one"}, {"Name": "two"}]
        with patch.object(aws, "call", return_value={"Items": rows, "Ignored": []}) as call:
            self.assertEqual(aws.list("service", "operation", "Items", "--filter", "value",
                                      region="us-east-1"), rows)
        call.assert_called_once_with("service", "operation", "--region", "us-east-1", "--filter", "value",
                                     region="us-east-1")

    def test_empty_list_without_region(self):
        aws = Aws("example-ro")
        with patch.object(aws, "call", return_value={"Items": []}) as call:
            self.assertEqual(aws.list("service", "operation", "Items"), [])
        call.assert_called_once_with("service", "operation", region=None)

    def test_missing_field_raises(self):
        aws = Aws("example-ro")
        with patch.object(aws, "call", return_value={}), self.assertRaisesRegex(KeyError, "Items"):
            aws.list("service", "operation", "Items")
