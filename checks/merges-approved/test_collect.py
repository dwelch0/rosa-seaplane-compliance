import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.github import github
from collectors.github.commits import GhError
from collectors.runtime import CollectionError
from tests.fakes import FakeGh, set_env

collect = runpy.run_path(str(Path(__file__).with_name("collect")))["collect"]
REPO, BRANCH = "example/project", "records"
BASE, PAGE = f"repos/{REPO}", "?per_page=100&page=1"
MERGE, DIRECT, OLD, HEAD = (letter * 40 for letter in "abcd")
MERGED, BEFORE, AFTER = "2026-02-01T10:00:00Z", "2026-02-01T09:00:00Z", "2026-02-01T11:00:00Z"
CONFIG = {"automation-authors": [], "prow-labeler-login": "example-labeler[bot]"}


def user(login, kind="User"):
    return {"login": login, "type": kind}


def commit(sha, when, *parents):
    return {"sha": sha, "commit": {"committer": {"date": when}}, "parents": [{"sha": p} for p in parents]}


def label(name, event="labeled", actor="example-labeler[bot]", when=BEFORE):
    return {"event": event, "created_at": when, "actor": user(actor), "label": {"name": name}}


class MergeEvidence(unittest.TestCase):
    def setUp(self):
        ctx = set_env(RSC_CHECK="merges-approved", RSC_DATE="2026-02-01", RSC_BASE_REF=BRANCH)
        self.enterContext(ctx)
        pull = {"number": 7, "merge_commit_sha": MERGE, "head": {"sha": HEAD}, "base": {"ref": BRANCH},
                "merged_at": MERGED, "user": user("author"), "merged_by": user("integrator")}
        self.responses = {
            f"{BASE}/git/ref/heads/{BRANCH}": {"ref": f"refs/heads/{BRANCH}", "object": {"type": "commit", "sha": MERGE}},
            f"{BASE}/commits/{MERGE}": commit(MERGE, MERGED, DIRECT, HEAD),
            f"{BASE}/commits/{DIRECT}": commit(DIRECT, BEFORE, OLD),
            f"{BASE}/commits/{OLD}": commit(OLD, "2026-01-31T23:59:59Z"),
            f"{BASE}/commits/{OLD}/pulls{PAGE}": [[]],
            f"{BASE}/branches/{BRANCH}/protection": GhError("Branch not protected (HTTP 404)"),
            f"{BASE}/rules/branches/{BRANCH}{PAGE}": [[{"type": "required_status_checks", "parameters": {
                "required_status_checks": [{"context": "verify"}]}}]],
            f"{BASE}/commits/{MERGE}/pulls{PAGE}": [[pull]],
            f"{BASE}/commits/{DIRECT}/pulls{PAGE}": [[pull]],
            f"{BASE}/pulls/7": pull,
            f"{BASE}/pulls/7/reviews{PAGE}": [[{"user": user("reviewer"), "state": "APPROVED", "submitted_at": BEFORE,
                                              "commit_id": HEAD, "body": "/approve"}]],
            f"{BASE}/collaborators/reviewer/permission": {"permission": "write"},
            f"{BASE}/issues/7/comments{PAGE}": [[{"user": user("reviewer"), "created_at": BEFORE, "body": "/lgtm"}]],
            f"{BASE}/issues/7/timeline{PAGE}": [[label("lgtm"), label("approved")]],
            f"{BASE}/commits/{HEAD}/statuses{PAGE}": [[{"context": "verify", "created_at": AFTER, "state": "success"},
                                                     {"context": "verify", "created_at": BEFORE, "state": "failure"}]],
            f"{BASE}/commits/{HEAD}/check-runs?filter=all&per_page=100&page=1": {"check_runs": []},
        }

    def test_first_parent_direct_push_survives_later_reviewed_merge_and_status_rerun(self):
        gh = FakeGh(self.responses)
        record = collect(REPO, gh, CONFIG)
        self.assertEqual(record["branch"], BRANCH)
        self.assertEqual(record["direct_pushes"], [DIRECT])
        self.assertEqual(record["required_contexts"], ["verify"])
        result, = record["pull_requests"]
        self.assertEqual(result["number"], 7)
        self.assertEqual(result["statuses"], [{"context": "verify", "state": "failure"}])
        self.assertEqual(result["reviews"], [{"reviewer": "reviewer", "state": "approved", "commit": HEAD,
                                              "human": True, "could_push": True}])
        self.assertEqual(result["label_approval"], {"reviewers": ["reviewer"],
                                                 "approval_labeler": "example-labeler[bot]",
                                                 "review_labeler": "example-labeler[bot]"})
        self.assertEqual(record["incomplete"], [])
        self.assertFalse(record["expected"]["automation"]["exemption_approved"])

    def test_statuses_unreadable_keep_other_facts(self):
        self.responses[f"{BASE}/commits/{HEAD}/statuses{PAGE}"] = GhError("HTTP 403")
        record = collect(REPO, FakeGh(self.responses), CONFIG)
        self.assertEqual(record["direct_pushes"], [DIRECT])
        self.assertFalse(record["pull_requests"][0]["statuses_readable"])
        self.assertEqual(len(record["incomplete"]), 1)

    def test_reads_prow_labeler_and_current_review_revision(self):
        self.responses[f"{BASE}/pulls/7/reviews{PAGE}"][0][0]["commit_id"] = HEAD
        record = collect(REPO, FakeGh(self.responses), CONFIG)
        self.assertEqual(record["expected"]["labeler"], "example-labeler[bot]")
        pull, = record["pull_requests"]
        self.assertEqual(pull["head"], HEAD)
        self.assertEqual(pull["reviews"][0]["commit"], HEAD)

    def test_missing_check_run_timestamp_is_a_collection_error(self):
        self.responses[f"{BASE}/commits/{HEAD}/check-runs?filter=all&per_page=100&page=1"] = {"check_runs": [
            {"name": "verify", "started_at": None, "completed_at": None, "conclusion": None},
        ]}
        with self.assertRaisesRegex(CollectionError, "no observable creation or start time"):
            collect(REPO, FakeGh(self.responses), CONFIG)

    def test_requires_an_automation_record_without_unreviewed_properties(self):
        invalid = "change-authors: [{login: fixture, rationale: a reason, approved-by: [], extra: true}]"
        with patch.object(Path, "read_text", return_value=invalid), self.assertRaisesRegex(CollectionError, "schema"):
            collect(REPO, FakeGh(self.responses), CONFIG)

    def test_approved_automation_must_also_be_an_environment_automation_author(self):
        reviewed = "change-authors: [{login: fixture, rationale: a reason, approved-by: [reviewer]}]"
        with patch.object(Path, "read_text", return_value=reviewed):
            doc = collect(REPO, FakeGh(self.responses), CONFIG)
            allowed = collect(REPO, FakeGh(self.responses), {**CONFIG, "automation-authors": ["fixture"]})
        self.assertEqual(doc["expected"]["automation"]["bots"], [])
        self.assertEqual(allowed["expected"]["automation"]["bots"], ["fixture"])

    def test_check_run_that_finishes_after_merge_was_pending(self):
        self.responses[f"{BASE}/commits/{HEAD}/check-runs?filter=all&per_page=100&page=1"] = {"check_runs": [
            {"name": "verify", "started_at": "2026-02-01T09:30:00Z", "completed_at": AFTER, "conclusion": "success"},
        ]}
        result, = collect(REPO, FakeGh(self.responses), CONFIG)["pull_requests"]
        self.assertEqual(result["statuses"], [{"context": "verify", "state": "pending"}])

    def test_check_runs_with_same_context_use_latest_before_merge(self):
        self.responses[f"{BASE}/commits/{HEAD}/statuses{PAGE}"] = [[]]
        entries = [
            ("2026-02-01T08:30:00Z", BEFORE, "success"),
            ("2026-02-01T09:30:00Z", "2026-02-01T09:45:00Z", "failure"),
            (AFTER, AFTER, "success"),
        ]
        runs = [{"name": "verify", "started_at": start, "completed_at": end, "conclusion": state}
                for start, end, state in entries]
        self.responses[f"{BASE}/commits/{HEAD}/check-runs?filter=all&per_page=100&page=1"] = {"check_runs": runs}
        result, = collect(REPO, FakeGh(self.responses), CONFIG)["pull_requests"]
        self.assertEqual(result["statuses"], [{"context": "verify", "state": "failure"}])

    def test_cancelled_and_late_commands_and_removed_labels_are_absent(self):
        self.responses[f"{BASE}/issues/7/comments{PAGE}"] = [[
            {"user": user("reviewer"), "created_at": BEFORE, "body": "/lgtm\n/lgtm cancel"},
            {"user": user("reviewer"), "created_at": AFTER, "body": "/lgtm"},
        ]]
        self.responses[f"{BASE}/issues/7/timeline{PAGE}"] = [[
            label("lgtm"), label("approved"), label("approved", event="unlabeled", when="2026-02-01T09:30:00Z"),
        ]]
        result, = collect(REPO, FakeGh(self.responses), CONFIG)["pull_requests"]
        self.assertEqual(result["label_approval"]["reviewers"], [])
        self.assertEqual(result["label_approval"]["approval_labeler"], "")

    def test_capped_history_is_incomplete(self):
        with patch.object(github, "MAX_FIRST_PARENT_COMMITS", 1):
            record = collect(REPO, FakeGh(self.responses), CONFIG)
        self.assertEqual(record["incomplete"], ["first-parent history reached the commit limit"])
        self.assertEqual(record["direct_pushes"], [])

    def test_backdated_head_cannot_hide_the_window_or_bypass_the_trusted_boundary(self):
        backdated, unreachable = "e" * 40, "f" * 40
        self.responses[f"{BASE}/git/ref/heads/{BRANCH}"]["object"]["sha"] = backdated
        self.responses[f"{BASE}/commits/{backdated}"] = commit(backdated, "2026-01-31T23:59:00Z", MERGE)
        self.responses[f"{BASE}/commits/{backdated}/pulls{PAGE}"] = [[]]
        self.responses[f"{BASE}/commits/{OLD}"]["parents"] = [{"sha": unreachable}]
        prior = {**self.responses[f"{BASE}/pulls/7"], "number": 6, "merge_commit_sha": OLD,
                 "merged_at": "2026-01-31T23:59:59Z"}
        self.responses[f"{BASE}/commits/{OLD}/pulls{PAGE}"] = [[prior]]
        self.responses[f"{BASE}/pulls/6"] = prior
        gh = FakeGh(self.responses)
        record = collect(REPO, gh, CONFIG)
        self.assertEqual([pr["number"] for pr in record["pull_requests"]], [7])
        self.assertEqual(record["direct_pushes"], [DIRECT])
        self.assertTrue(any("older than its first parent" in reason for reason in record["incomplete"]))
        self.assertNotIn((f"{BASE}/commits/{unreachable}",), gh.calls)

    def test_committer_date_after_window_is_retained_as_incomplete(self):
        self.responses[f"{BASE}/commits/{MERGE}"]["commit"]["committer"]["date"] = "2026-02-02T00:01:00Z"
        record = collect(REPO, FakeGh(self.responses), CONFIG)
        self.assertEqual([pr["number"] for pr in record["pull_requests"]], [7])
        self.assertTrue(any("newer than the window end" in reason for reason in record["incomplete"]))

    def test_changes_merged_after_the_window_are_skipped_without_incomplete_coverage(self):
        later = "d" * 40
        self.responses[f"{BASE}/git/ref/heads/{BRANCH}"]["object"]["sha"] = later
        self.responses[f"{BASE}/commits/{later}"] = commit(later, "2026-02-02T09:00:00Z", MERGE)
        after = {**self.responses[f"{BASE}/pulls/7"], "number": 8, "merge_commit_sha": later,
                 "merged_at": "2026-02-02T09:00:00Z"}
        self.responses[f"{BASE}/commits/{later}/pulls{PAGE}"] = [[after]]
        self.responses[f"{BASE}/pulls/8"] = after
        record = collect(REPO, FakeGh(self.responses), CONFIG)
        self.assertEqual([pr["number"] for pr in record["pull_requests"]], [7])
        self.assertEqual(record["incomplete"], [])

    def test_failed_first_parent_read_raises(self):
        self.responses[f"{BASE}/commits/{DIRECT}"] = GhError("HTTP 403")
        with self.assertRaises(GhError):
            collect(REPO, FakeGh(self.responses), CONFIG)
