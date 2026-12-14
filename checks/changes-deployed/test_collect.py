import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws.client import AwsError
from collectors.github import commits
from collectors.github.commits import GhError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, FakeGh, set_env

COLLECT = runpy.run_path(str(Path(__file__).with_name("collect")))["collect"]
REPOSITORY = "example/service"
REGION = "us-west-2"
APPLIED = "a" * 40
MERGE = "b" * 40
DAY = "2026-10-01"
CONFIG = {
    "regions": ["eu-central-1", REGION],
    "deployment": {"repository": REPOSITORY, "branch": "main",
                   "pipelines": [{"name": "example", "region": REGION}]},
    "thresholds": {"deployment-lag-minutes": 120},
}


def execution(status, started, name):
    return {"status": status, "startTime": started, "pipelineExecutionId": name,
            "sourceRevisions": [{"revisionId": APPLIED}]}


def aws_fixture(executions, variables=None, *, pushes=()):
    actions = [{"status": "Succeeded", "output": {"outputVariables": variables or {}}}]
    return FakeAws({
        ("codepipeline", "get-pipeline", REGION): {"pipeline": {"triggers": [{
            "providerType": "CodeStarSourceConnection",
            "gitConfiguration": {"sourceActionName": "Source", "push": list(pushes)},
        }] if pushes else []}},
        ("codepipeline", "list-pipeline-executions", REGION): {"pipelineExecutionSummaries": executions},
        ("codepipeline", "list-action-executions", REGION): {"actionExecutionDetails": actions},
    })


def gh_fixture(merges=(), compare=None, paths=None):
    paths = paths or {1: [{"filename": "deploy/main.tf", "status": "modified"}]}
    return FakeGh({
        "graphql": {"data": {"repository": {"pullRequests": {
            "nodes": [{"mergedAt": f"{DAY}T01:00:00Z", "updatedAt": f"{DAY}T02:00:00Z",
                       "mergeCommit": {"oid": sha}, "number": number} for number, sha in enumerate(merges, 1)],
            "pageInfo": {"hasNextPage": False, "endCursor": None},
        }}}},
        **{f"repos/{REPOSITORY}/pulls/{number}/files?per_page=100&page=1": [rows]
           for number, rows in paths.items()},
        **(compare or {}),
    })


class ChangesDeployed(unittest.TestCase):
    def collect(self, aws, gh):
        with set_env(RSC_CHECK="changes-deployed", RSC_DATE=DAY):
            return COLLECT("example", aws, gh, CONFIG)

    def test_reads_recent_executions_in_pipeline_region_and_compares_ancestry(self):
        older = execution("Succeeded", "2026-09-29T05:00:00Z", "older")
        latest = execution("Failed", "2026-10-01T04:00:00Z", "latest")
        aws = aws_fixture([latest, older], {"APPLIED": "true", "APPLIED_SHA": APPLIED})
        gh = gh_fixture([MERGE], compare={
            f"repos/{REPOSITORY}/compare/{MERGE}...{APPLIED}": {"status": "ahead"},
        })
        evidence = self.collect(aws, gh)
        self.assertEqual(evidence["region"], REGION)
        self.assertEqual(evidence["latest"], {"status": "failed", "started": "2026-10-01T04:00:00Z"})
        self.assertEqual(evidence["successful"], {"status": "succeeded", "sha": APPLIED,
                                                 "started": "2026-09-29T05:00:00Z"})
        self.assertEqual(evidence["merges"], [{"sha": MERGE, "merged_at": f"{DAY}T01:00:00Z", "number": 1,
                                              "files": ["deploy/main.tf"], "matches_trigger": True, "contained": True}])
        self.assertEqual(aws.calls, [
            ("codepipeline", "list-pipeline-executions", REGION,
             ("--region", REGION, "--pipeline-name", "example", "--max-items", "50")),
            ("codepipeline", "list-action-executions", REGION,
             ("--region", REGION, "--pipeline-name", "example", "--filter", "pipelineExecutionId=older")),
            ("codepipeline", "get-pipeline", REGION, ("--name", "example", "--region", REGION)),
        ])

    def test_push_filters_use_branch_posix_paths_exclusions_and_both_rename_paths(self):
        aws = aws_fixture([], pushes=[
            {"branches": {"includes": ["other"]}},
            {"branches": {"includes": ["main"], "excludes": ["main"]}},
            {"tags": {"includes": ["*"]}},
            {"branches": {"includes": ["main"]},
             "filePaths": {"includes": ["deploy/{main.tf,cluster/**/*.tf}", "one/*.yaml"],
                           "excludes": ["deploy/cluster/skip/**"]}},
        ])
        paths = {
            1: [{"filename": "docs/main.tf", "status": "modified"}],
            2: [{"filename": "deploy/cluster/skip/nested/main.tf", "status": "added"},
                {"filename": "one/nested/values.yaml", "status": "added"}],
            3: [{"filename": "docs/moved.tf", "status": "renamed", "previous_filename": "deploy/cluster/main.tf"}],
            4: [{"filename": "deploy/main.tf", "status": "modified"}],
        }
        evidence = self.collect(aws, gh_fixture([letter * 40 for letter in "defa"], paths=paths))
        self.assertEqual((evidence["latest"], evidence["successful"]), (None, None))
        self.assertEqual([row["matches_trigger"] for row in evidence["merges"]], [False, False, True, True])
        self.assertEqual(evidence["merges"][2]["files"], ["deploy/cluster/main.tf", "docs/moved.tf"])

    def test_reads_a_changed_path_beyond_the_first_pr_file_page(self):
        aws = aws_fixture([], pushes=[{"filePaths": {"includes": ["deploy/**"]}}])
        first_page = [{"filename": f"docs/file-{index}.md", "status": "modified"} for index in range(100)]
        second_page = [{"filename": "deploy/main.tf", "status": "modified"}]
        gh = gh_fixture([MERGE], paths={1: first_page}, compare={
            f"repos/{REPOSITORY}/pulls/1/files?per_page=100&page=2": [second_page],
        })
        merge, = self.collect(aws, gh)["merges"]
        self.assertTrue(merge["matches_trigger"])
        self.assertEqual(len(merge["files"]), 101)

    def test_quiet_day_does_not_read_current_branch_head(self):
        aws = aws_fixture([execution("Succeeded", "2026-09-29T05:00:00Z", "older")],
                          {"APPLIED": "true", "APPLIED_SHA": APPLIED})
        evidence = self.collect(aws, gh_fixture())
        self.assertEqual(evidence["merges"], [])
        self.assertEqual(evidence["successful"]["sha"], APPLIED)

    def test_recent_success_without_receipt_does_not_use_source_or_older_success(self):
        recent = execution("Succeeded", "2026-10-01T05:00:00Z", "recent")
        older = execution("Succeeded", "2026-09-29T05:00:00Z", "older")
        aws = aws_fixture([recent, older])
        evidence = self.collect(aws, gh_fixture([MERGE]))
        self.assertIsNone(evidence["successful"]["sha"])
        self.assertIsNone(evidence["merges"][0]["contained"])
        self.assertEqual(aws.calls[1][-1][-1], "pipelineExecutionId=recent")

    def test_failed_execution_read_raises(self):
        aws = FakeAws({("codepipeline", "list-pipeline-executions", REGION): AwsError("unavailable")})
        with self.assertRaisesRegex(AwsError, "unavailable"):
            self.collect(aws, gh_fixture())

    def test_failed_ancestry_read_raises(self):
        aws = aws_fixture([execution("Succeeded", "2026-09-29T05:00:00Z", "older")],
                          {"APPLIED": "true", "APPLIED_SHA": APPLIED})
        gh = gh_fixture([MERGE], compare={f"repos/{REPOSITORY}/compare/{MERGE}...{APPLIED}": GhError("missing commit")})
        with self.assertRaisesRegex(GhError, "missing commit"):
            self.collect(aws, gh)

    def test_merge_page_cap_fails_collection(self):
        aws = aws_fixture([])
        gh = FakeGh({"graphql": {"data": {"repository": {"pullRequests": {
            "nodes": [],
            "pageInfo": {"hasNextPage": True, "endCursor": "more"},
        }}}}})
        with patch.object(commits, "MAX_PR_PAGES", 1), self.assertRaisesRegex(CollectionError, "not fully read"):
            self.collect(aws, gh)
