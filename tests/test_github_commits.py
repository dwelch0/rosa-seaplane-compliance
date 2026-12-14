import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collectors.github import commits
from tests.fakes import FakeGh


class MergedPullRequests(unittest.TestCase):
    def test_merge_records_expose_pr_numbers_without_changing_legacy_rows(self):
        sha = "a" * 40
        merged = "2026-03-01T10:00:00Z"
        gh = FakeGh({"graphql": {"data": {"repository": {"pullRequests": {
            "nodes": [{"number": 7, "mergedAt": merged, "updatedAt": merged, "mergeCommit": {"oid": sha}}],
            "pageInfo": {"hasNextPage": False, "endCursor": None},
        }}}}})
        args = (gh, "example/project", "main", datetime(2026, 3, 1, tzinfo=timezone.utc),
                datetime(2026, 3, 2, tzinfo=timezone.utc))
        self.assertEqual(commits.read_merged_changes(*args), ([{"sha": sha, "merged_at": merged}], []))
        self.assertEqual(commits.read_merged_pull_requests(*args), ([{"sha": sha, "merged_at": merged, "number": 7}], []))
        self.assertIn("nodes { number", gh.calls[-1][2])
