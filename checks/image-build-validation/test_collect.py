import base64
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

TARGET, SOURCE = "example/deploy", "example/service"
PIN, KEY = "config/values.yaml", "service.image"
MERGE, PARENT, PRIOR, REVISION = (digit * 40 for digit in "abcd")
DAY, WHEN = "2026-10-01", "2026-10-01T10:00:00Z"
BUILD, CONTRACT = "Build / service", "Artifact policy / service"
APP = "example-builder"
CONFIG = {"image-pins": [
    {"path": PIN, "key": KEY, "source-repository": SOURCE, "build-context": f"^{BUILD}$",
     "contract-context": f"^{CONTRACT}$", "build-app": APP},
]}
PULL = {"number": 7, "mergedAt": WHEN, "updatedAt": WHEN, "changedFiles": 1,
        "commits": {"totalCount": 3}, "mergeCommit": {"oid": MERGE}, "author": {"login": "example-author"}}
FILES = f"repos/{TARGET}/pulls/7/files?per_page=100&page=1"
COMMIT = f"repos/{TARGET}/git/commits/{MERGE}"
CHECKS = f"repos/{SOURCE}/commits/{REVISION}/check-runs?filter=all&per_page=100&page=1"


def graph(rows, has_next=False):
    return {"data": {"repository": {"pullRequests": {"nodes": rows,
            "pageInfo": {"hasNextPage": has_next, "endCursor": "example-cursor" if has_next else None}}}}}


def content(text):
    return {"type": "file", "encoding": "base64", "content": base64.b64encode(text.encode()).decode()}


def responses(after=REVISION + "@sha256:" + "e" * 64):
    return {"graphql": graph([PULL]),
            FILES: lambda: [{"filename": PIN, "status": "modified"}],
            COMMIT: {"sha": MERGE, "parents": [{"sha": PARENT}, {"sha": PRIOR}]},
            f"repos/{TARGET}/contents/{PIN}?ref={PARENT}": content(f'service: {{image: "{PRIOR}"}}'),
            f"repos/{TARGET}/contents/{PIN}?ref={MERGE}": content(f'service: {{image: "{after}"}}'),
            CHECKS: {"check_runs": [{"id": 3, "head_sha": REVISION, "name": BUILD, "app": {"slug": APP},
                                    "started_at": "2026-10-01T09:00:00Z", "completed_at": "2026-10-01T09:10:00Z",
                                    "conclusion": "success"}]}}


class ImageBuildCollectionTests(unittest.TestCase):
    def collect(self, values):
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        gh = FakeGh(values)
        with set_env(RSC_CHECK="image-build-validation", RSC_DATE=DAY, RSC_BASE_REF="example-branch"):
            evidence = collector(TARGET, gh=gh, config=CONFIG)
        return evidence, gh

    def test_reads_real_merge_parent_and_source_check_runs(self):
        evidence, gh = self.collect(responses())
        pull, = evidence["pull_requests"]
        self.assertEqual((pull["revision"], pull["parent"], pull["merged_at"]), (MERGE, PARENT, WHEN))
        pin, = pull["pins"]
        self.assertEqual((pin["before"], pin["after"], pin["revision"]), (PRIOR, REVISION + "@sha256:" + "e" * 64, REVISION))
        history, = evidence["build_history"]
        self.assertEqual((history["repository"], history["revision"], history["complete"]), (SOURCE, REVISION, True))
        self.assertEqual(history["runs"][0]["producer"], APP)
        self.assertEqual(evidence["expected"]["pins"][0]["contract_context"], f"^{CONTRACT}$")
        self.assertIn((CHECKS,), gh.calls)

    def test_first_parent_diff_covers_changes_outside_the_pr_file_projection(self):
        data = responses()
        data[FILES] = lambda: [{"filename": "other.yaml", "status": "modified"}]
        evidence, _ = self.collect(data)
        self.assertEqual(evidence["pull_requests"][0]["pins"][0]["revision"], REVISION)

    def test_unchanged_pin_does_not_read_build_runs(self):
        evidence, gh = self.collect(responses(PRIOR))
        self.assertEqual(evidence["pull_requests"][0]["pins"][0]["revision"], None)
        self.assertEqual(evidence["build_history"], [])
        self.assertNotIn((CHECKS,), gh.calls)

    def test_opaque_pin_keeps_the_observation_unresolved(self):
        evidence, gh = self.collect(responses("sha256:" + "f" * 64))
        pin = evidence["pull_requests"][0]["pins"][0]
        self.assertEqual((pin["after"], pin["revision"]), ("sha256:" + "f" * 64, None))
        self.assertNotIn((CHECKS,), gh.calls)

    def test_ambiguous_merge_and_partial_files_remain_unresolved(self):
        data = responses()
        data[COMMIT]["parents"] = [{"sha": PARENT}]
        data["graphql"] = graph([dict(PULL, changedFiles=2)])
        evidence, gh = self.collect(data)
        self.assertEqual(len(evidence["incomplete"]), 2)
        self.assertIn("premerge revision", evidence["incomplete"][1])
        self.assertNotIn((CHECKS,), gh.calls)

    def test_unavailable_source_revision_does_not_pass_as_missing_checks(self):
        data = responses()
        data[CHECKS] = GhError("Not Found (HTTP 404)")
        evidence, _ = self.collect(data)
        self.assertFalse(evidence["build_history"][0]["complete"])
        self.assertIn("source revision", evidence["incomplete"][0].lower())

    def test_read_failure_and_cross_revision_status_abort(self):
        data = responses()
        data[CHECKS] = GhError("Forbidden (HTTP 403)")
        with self.assertRaisesRegex(GhError, "Forbidden"):
            self.collect(data)
        data = responses()
        data[CHECKS]["check_runs"][0]["head_sha"] = PRIOR
        with self.assertRaisesRegex(CollectionError, "check-run identifiers"):
            self.collect(data)

    def test_listing_cap_retains_observed_merge_revisions(self):
        data = responses()
        data["graphql"] = graph([PULL], has_next=True)
        with patch.object(deployment_reviews, "MAX_PR_PAGES", 1):
            evidence, _ = self.collect(data)
        self.assertEqual(len(evidence["pull_requests"]), 1)
        self.assertIn("page limit", evidence["incomplete"][0])

    def test_changed_files_cap_retains_existing_pin_evidence(self):
        data = responses()
        with patch.object(github, "PAGE_SIZE", 1), patch.object(github, "MAX_PAGES", 1):
            data[FILES.replace("100", "1")] = data.pop(FILES)
            data[CHECKS.replace("100", "1")] = data.pop(CHECKS)
            evidence, _ = self.collect(data)
        self.assertEqual(len(evidence["incomplete"]), 2)
        self.assertEqual(len(evidence["pull_requests"][0]["pins"]), 1)
        self.assertEqual(len(evidence["build_history"][0]["runs"]), 1)
