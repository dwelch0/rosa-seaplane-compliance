import base64
import runpy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.github.commits import GhError
from collectors.runtime import CollectionError
from tests.fakes import FakeGh, set_env

collect = runpy.run_path(str(Path(__file__).with_name("collect")))["collect"]
REPO, BRANCH = "example/project", "main"
BASE = f"repos/{REPO}"
RULES = f"{BASE}/rules/branches/{BRANCH}?per_page=100&page=1"
CLASSIC = f"{BASE}/branches/{BRANCH}/protection"
TIDE_REPO = "repos/fixtures/prow/contents/config/example/project/_prowconfig.yaml"
TIDE_ORG = "repos/fixtures/prow/contents/config/example/_prowconfig.yaml"
CONFIG = {"merge-gate-context": "gate", "required-contexts": {REPO: ["verify"]},
          "prow-config-repository": "fixtures/prow", "prow-config-directory": "config"}


def yaml_file(text):
    return {"type": "file", "encoding": "base64", "content": base64.b64encode(text.encode()).decode()}


class BranchEvidence(unittest.TestCase):
    def setUp(self):
        self.enterContext(set_env(RSC_CHECK="github-branch-protection", RSC_BASE_REF=None))
        self.responses = {
            BASE: {"b": BRANCH},
            CLASSIC: {"required_status_checks": {"contexts": ["verify"], "checks": [{"context": "gate"}]},
                      "required_pull_request_reviews": {"required_approving_review_count": 1},
                      "allow_force_pushes": {"enabled": False}, "enforce_admins": {"enabled": True}},
            RULES: [[{"ruleset_id": 42, "type": "required_status_checks", "parameters": {
                "required_status_checks": [{"context": "ci"}, {"context": "verify"}]}}]],
            f"{BASE}/rulesets/42?includes_parents=true": {"bypass_actors": []},
            TIDE_REPO: yaml_file("tide:\n  queries:\n    - repos: [example/project]\n      labels: [lgtm, approved]\n"),
            TIDE_ORG: GhError("HTTP 404"),
        }

    def test_classic_and_active_ruleset_contexts_are_combined(self):
        doc = collect(REPO, FakeGh(self.responses), CONFIG)
        self.assertEqual(doc["required_contexts"], ["ci", "gate", "verify"])
        self.assertEqual(doc["expected"], {"required_contexts": ["verify"], "merge_gate_context": "gate"})
        self.assertTrue(doc["protected"])
        self.assertFalse(doc["force_push_allowed"])
        self.assertTrue(doc["applies_to_admins"])
        self.assertEqual(doc["review_gate"], {"github_required_reviews": 1, "merge_bot_requires_labels": True})

    def test_ruleset_only_protection_and_explicit_bypass(self):
        self.responses[CLASSIC] = GhError("Branch not protected (HTTP 404)")
        self.responses[RULES][0].extend([
            {"ruleset_id": 42, "type": "pull_request", "parameters": {"required_approving_review_count": 2}},
            {"ruleset_id": 42, "type": "non_fast_forward"},
        ])
        self.responses[f"{BASE}/rulesets/42?includes_parents=true"] = {"bypass_actors": [
            {"actor_type": "OrganizationAdmin", "actor_id": None, "bypass_mode": "always"},
        ]}
        doc = collect(REPO, FakeGh(self.responses), CONFIG)
        self.assertTrue(doc["protected"])
        self.assertFalse(doc["force_push_allowed"])
        self.assertEqual(doc["review_gate"]["github_required_reviews"], 2)
        self.assertEqual(doc["bypass_actors"], [{"ruleset": 42, "type": "OrganizationAdmin", "id": None, "mode": "always"}])

    def test_tide_query_without_approval_labels_invalidates_gate(self):
        self.responses[TIDE_ORG] = yaml_file("tide:\n  queries:\n    - orgs: [example]\n      labels: [lgtm]\n")
        self.assertFalse(collect(REPO, FakeGh(self.responses), CONFIG)["review_gate"]["merge_bot_requires_labels"])

    def test_unprotected_branch_does_not_apply_to_administrators(self):
        self.responses[CLASSIC] = GhError("Branch not protected (HTTP 404)")
        self.responses[RULES] = [[]]
        doc = collect(REPO, FakeGh(self.responses), CONFIG)
        self.assertFalse(doc["protected"])
        self.assertFalse(doc["applies_to_admins"])

    def test_prow_source_comes_from_the_declared_repository_and_directory(self):
        with set_env(RSC_PROW_CONFIG_REPO="unrelated/project", RSC_PROW_CONFIG_DIR="unrelated"):
            doc = collect(REPO, FakeGh(self.responses), CONFIG)
        self.assertTrue(doc["review_gate"]["merge_bot_requires_labels"])

    def test_missing_bypass_visibility_fails_the_collection(self):
        self.responses[f"{BASE}/rulesets/42?includes_parents=true"] = {}
        with self.assertRaisesRegex(CollectionError, "cannot read bypass actors"):
            collect(REPO, FakeGh(self.responses), CONFIG)

    def test_protection_permission_failure_raises(self):
        self.responses[CLASSIC] = GhError("HTTP 403")
        with self.assertRaises(GhError):
            collect(REPO, FakeGh(self.responses), CONFIG)
