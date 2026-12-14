import base64
import runpy
import sys
import unittest
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.github.commits import GhError
from collectors.runtime import CollectionError
from lib.day_window import parse_time
from tests.fakes import FakeGh, set_env

collect = runpy.run_path(str(Path(__file__).with_name("collect")))["collect"]
REPO, BASE, BRANCH = "example/project", "repos/example/project", "records"
REV, TREE, BLOB = (letter * 40 for letter in "abc")
NOW, CREATED = "2026-02-03T12:00:00Z", "2026-01-29T12:00:00Z"
CONFIG = {"github": {"dependency-bots": ["example-bot"], "automation-authors": ["example-bot", "automation-only"]},
          "thresholds": {"dependency-pr-max-weekdays": 2}}
TREE_PATH = f"{BASE}/git/trees/{TREE}?recursive=1"
DEP_CONFIG = f"{BASE}/contents/.github/dependabot.yml?ref={REV}"
RENOVATE_CONFIG = f"{BASE}/contents/renovate.json?ref={REV}"
SEARCH = "search/issues?" + urlencode({"q": f"repo:{REPO} is:pr is:open base:{BRANCH}", "sort": "created",
                                     "order": "asc", "per_page": 100, "page": 1})


def file(content):
    return {"type": "file", "encoding": "base64", "content": base64.b64encode(content.encode()).decode()}


class DependencyEvidence(unittest.TestCase):
    def setUp(self):
        self.enterContext(set_env(RSC_CHECK="dependency-updates", RSC_BASE_REF=BRANCH))
        self.responses = {
            f"{BASE}/git/ref/heads/{BRANCH}": {"ref": f"refs/heads/{BRANCH}", "object": {"type": "commit", "sha": REV}},
            f"{BASE}/git/commits/{REV}": {"sha": REV, "tree": {"sha": TREE}},
            TREE_PATH: {"truncated": False, "tree": [
                {"type": "blob", "path": path} for path in ("src/go.mod", ".github/dependabot.yml")
            ]},
            DEP_CONFIG: file("version: 2\nupdates: [{package-ecosystem: gomod, directory: /src}]\n"),
            RENOVATE_CONFIG: GhError("HTTP 404"),
            SEARCH: {"total_count": 2, "incomplete_results": False, "items": [
                {"number": 3, "user": {"login": "example-bot[bot]"}, "created_at": CREATED},
                {"number": 4, "user": {"login": "automation-only[bot]"}, "created_at": CREATED},
            ]},
        }

    def collect(self):
        return collect(REPO, FakeGh(self.responses), parse_time(NOW), CONFIG)

    def test_pinned_inventory_and_open_updater_queue(self):
        doc = self.collect()
        self.assertEqual((doc["branch"], doc["revision"]), (BRANCH, REV))
        self.assertEqual(doc["manifests"], [{"ecosystem": "gomod", "path": "src/go.mod"}])
        self.assertEqual(doc["configured_updaters"], [{"name": "dependabot", "ecosystems": ["gomod"]}])
        self.assertEqual(doc["open_updates"], [{"number": 3, "author": "example-bot", "created_at": CREATED,
                                                "open_weekdays": 3}])
        self.assertEqual(doc["expected"], {"updater_bots": ["example-bot"], "max_weekdays": 2})

    def test_terraform_provider_manifest_uses_parsed_blob(self):
        self.responses[TREE_PATH]["tree"] = [{"type": "blob", "path": "infra/main.tf", "sha": BLOB}]
        key = f"{BASE}/git/blobs/{BLOB}"
        self.responses[key] = file('# provider "example" {}\nvariable "name" { default = "test" }')
        self.assertEqual(self.collect()["manifests"], [])
        self.responses[key] = file('terraform {\n  required_providers {\n    fake = { source = "example/fake" }\n  }\n}\n')
        self.assertEqual(self.collect()["manifests"], [{"ecosystem": "terraform", "path": "infra/main.tf"}])

    def test_discovers_all_ecosystems_and_alternate_updater_configurations(self):
        names = ["src/go.mod", "requirements-min.txt", "web/package.json", "build/Dockerfile.dist",
                 "chart/Chart.yaml", "infra/providers.tf", ".github/dependabot.yaml", ".github/renovate.json5"]
        self.responses[TREE_PATH]["tree"] = [{"type": "blob", "path": path, "sha": BLOB} for path in names]
        self.responses[f"{BASE}/git/blobs/{BLOB}"] = file('provider "sample" {}')
        self.responses[DEP_CONFIG] = GhError("HTTP 404")
        self.responses[f"{BASE}/contents/.github/dependabot.yaml?ref={REV}"] = file(
            "version: 2\nupdates: [{package-ecosystem: gomod, directory: /src}]\n")
        self.responses[f"{BASE}/contents/.github/renovate.json5?ref={REV}"] = file(
            "{ // Monitor only the build and web dependencies.\n enabledManagers: ['dockerfile', 'npm',], }")
        doc = self.collect()
        self.assertEqual({row["ecosystem"] for row in doc["manifests"]}, {"docker", "gomod", "helm", "npm", "pip", "terraform"})
        self.assertEqual(doc["configured_updaters"], [
            {"name": "dependabot", "ecosystems": ["gomod"]},
            {"name": "renovate", "ecosystems": ["docker", "npm"]},
        ])

    def test_disabled_or_empty_configuration_is_not_present(self):
        self.responses[TREE_PATH]["tree"].append({"type": "blob", "path": "renovate.json"})
        self.responses[DEP_CONFIG] = file("version: 2\nupdates: []\n")
        self.responses[RENOVATE_CONFIG] = file('{"enabled": false}')
        self.assertEqual(self.collect()["configured_updaters"], [])

    def test_renovate_without_a_manager_list_covers_all_supported_ecosystems(self):
        self.responses[TREE_PATH]["tree"] = [{"type": "blob", "path": "renovate.json"}]
        self.responses[RENOVATE_CONFIG] = file('{"enabled": true}')
        self.assertEqual(self.collect()["configured_updaters"], [{"name": "renovate", "ecosystems": [
            "docker", "gomod", "helm", "npm", "pip", "terraform",
        ]}])

    def test_malformed_updater_configuration_cannot_establish_coverage(self):
        self.responses[DEP_CONFIG] = file("version: 2\nupdates: yes\n")
        with self.assertRaisesRegex(CollectionError, r"violates its schema at \$\.updates"):
            self.collect()

    def test_truncated_repository_tree_raises(self):
        self.responses[TREE_PATH]["truncated"] = True
        with self.assertRaisesRegex(CollectionError, "tree was truncated"):
            self.collect()

    def test_partial_or_capped_search_raises(self):
        for total, partial in ((2, True), (1001, False)):
            with self.subTest(total=total, partial=partial):
                self.responses[SEARCH].update(total_count=total, incomplete_results=partial)
                with self.assertRaisesRegex(CollectionError, "search was incomplete"):
                    self.collect()

    def test_failed_manifest_inventory_read_raises(self):
        self.responses[TREE_PATH] = GhError("HTTP 403")
        with self.assertRaises(GhError):
            self.collect()
