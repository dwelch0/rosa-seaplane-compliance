import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.github import deployment_reviews, github
from collectors.github.commits import GhError
from collectors.runtime import CollectionError
from tests.fakes import FakeGh, set_env

TARGET = "example/deploy"
DAY, WHEN = "2026-10-01", "2026-10-01T10:00:00Z"
EARLY, LATE = "2026-10-01T09:00:00Z", "2026-10-01T11:00:00Z"
GUIDE, SOURCE = "docs/cleanup.md", "lifecycle/cleanup/slot.yaml"
COMMENTS = f"repos/{TARGET}/issues/7/comments?per_page=100&page=1"
INLINE = f"repos/{TARGET}/pulls/7/comments?per_page=100&page=1"
FILES = f"repos/{TARGET}/pulls/7/files?per_page=100&page=1"
REVIEW_ID = 2 ** 32 + 7

PULL = {"number": 7, "mergedAt": WHEN, "updatedAt": WHEN, "changedFiles": 2,
        "commits": {"totalCount": 1}, "mergeCommit": {"oid": "a" * 40}, "author": {"login": "Example-Author"}}
REVIEW = {"id": "test-review-node", "fullDatabaseId": str(REVIEW_ID), "body": "procedure-review: verified",
          "state": "COMMENTED", "submittedAt": EARLY, "author": {"login": "Example-Reviewer"},
          "url": "https://example.test/review", "lastEditedAt": None}
COMMENT = {"body": "Context\r\nprocedure-review: checked\r\n", "html_url": "https://example.test/comment",
           "created_at": EARLY, "updated_at": EARLY, "user": {"login": "Example-Commenter"}}
CONFIG = {"procedures": [{"path": "lifecycle/**", "runbooks": [GUIDE]}]}


def graph(path, rows, has_next=False):
    data = {"nodes": rows, "pageInfo": {"hasNextPage": has_next, "endCursor": "example-cursor" if has_next else None}}
    repo = {path: data} if path == "pullRequests" else {"pullRequest": {path: data}}
    return {"data": {"repository": repo}}


def responses():
    return {
        "graphql": [graph("pullRequests", [PULL]), graph("reviews", [REVIEW])],
        FILES: lambda: [{"filename": SOURCE, "status": "modified"}, {"filename": GUIDE, "status": "modified"}],
        COMMENTS: lambda: [COMMENT],
        INLINE: lambda: [dict(COMMENT, pull_request_review_id=REVIEW_ID, html_url="https://example.test/inline")],
    }


class ProcedureReviewCollectionTests(unittest.TestCase):
    def collect(self, values):
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        gh = FakeGh(values)
        with set_env(RSC_CHECK="post-change-procedure-review", RSC_DATE=DAY, RSC_BASE_REF="example-branch"):
            return collector(TARGET, gh=gh, config=CONFIG), gh

    def test_records_both_runbook_paths_and_all_attributable_marker_sources(self):
        evidence, _ = self.collect(responses())
        pull, = evidence["pull_requests"]
        self.assertEqual(pull["author"], "example-author")
        self.assertEqual(pull["changed_paths"], [GUIDE, SOURCE])
        self.assertEqual(pull["updated_paths"], [GUIDE, SOURCE])
        self.assertEqual(pull["markers"], [
            {"source": "review", "reference": "https://example.test/review", "author": "example-reviewer",
             "recorded_at": EARLY, "edited_at": None},
            {"source": "comment", "reference": "https://example.test/comment", "author": "example-commenter",
             "recorded_at": EARLY, "edited_at": EARLY},
            {"source": "inline comment", "reference": "https://example.test/inline", "author": "example-commenter",
             "recorded_at": EARLY, "edited_at": EARLY},
        ])
        self.assertEqual(evidence["expected"]["procedures"], CONFIG["procedures"])

    def test_marker_must_start_an_unindented_line(self):
        data = responses()
        data["graphql"] = [graph("pullRequests", [PULL]), graph("reviews", [])]
        data[COMMENTS] = lambda: [dict(COMMENT, body="Prefix procedure-review: unrelated\n procedure-review: quoted")]
        data[INLINE] = lambda: []
        evidence, _ = self.collect(data)
        self.assertEqual(evidence["pull_requests"][0]["markers"], [])

    def test_rename_away_or_deletion_is_not_a_runbook_update(self):
        data = responses()
        data[FILES] = lambda: [{"filename": SOURCE, "status": "removed"},
                               {"filename": "docs/archived.md", "previous_filename": GUIDE, "status": "renamed"}]
        evidence, _ = self.collect(data)
        pull = evidence["pull_requests"][0]
        self.assertIn(GUIDE, pull["changed_paths"])
        self.assertEqual(pull["updated_paths"], ["docs/archived.md"])

    def test_inline_review_comment_uses_later_publication_time(self):
        data = responses()
        review = dict(REVIEW, submittedAt=LATE, lastEditedAt=LATE)
        data["graphql"] = [graph("pullRequests", [PULL]), graph("reviews", [review])]
        pull = self.collect(data)[0]["pull_requests"][0]
        self.assertEqual(pull["markers"][0]["edited_at"], LATE)
        self.assertEqual(pull["markers"][2]["recorded_at"], LATE)

    def test_dismissed_reviews_and_unpublished_inline_comments_are_excluded(self):
        data = responses()
        data["graphql"] = [graph("pullRequests", [PULL]), graph("reviews", [dict(REVIEW, state="DISMISSED")])]
        pull = self.collect(data)[0]["pull_requests"][0]
        self.assertEqual([row["source"] for row in pull["markers"]], ["comment"])

    def test_quiet_listing_covers_the_day_without_additional_calls(self):
        evidence, gh = self.collect({"graphql": graph("pullRequests", [])})
        self.assertEqual(evidence["pull_requests"], [])
        self.assertEqual(len(gh.calls), 1)

    def test_failed_or_partial_reads_raise(self):
        data = responses()
        data[COMMENTS] = GhError("Forbidden (HTTP 403)")
        with self.assertRaisesRegex(GhError, "Forbidden"):
            self.collect(data)
        data = responses()
        data[FILES] = lambda: [{"filename": SOURCE, "status": "modified"}]
        with self.assertRaisesRegex(CollectionError, "reported 2 changed files but returned 1"):
            self.collect(data)
        data = responses()
        data["graphql"] = [graph("pullRequests", [PULL]), graph("reviews", [REVIEW], has_next=True)]
        with patch.object(github, "MAX_PAGES", 1), self.assertRaisesRegex(github.HistoryLimit, "review listing"):
            self.collect(data)
        data = {"graphql": graph("pullRequests", [PULL], has_next=True)}
        with patch.object(deployment_reviews, "MAX_PR_PAGES", 1), self.assertRaisesRegex(CollectionError, "page limit"):
            self.collect(data)
