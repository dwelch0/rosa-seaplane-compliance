import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tool"))

import environment  # noqa: E402


class Environments(unittest.TestCase):
    def test_shipped_environments(self):
        self.assertEqual(environment.available(), ["integration", "stage"])

    def test_integration_shape(self):
        env = environment.load("integration", {})
        self.assertEqual((env["snapshot"], env["regions"]), ("int", ["us-east-1"]))
        self.assertEqual([a["name"] for a in env["accounts"]],
                         ["central", "regional", "management-mc01", "hcp", "dr", "log", "dns00", "compliance"])
        self.assertEqual(env["saml_role"], "rosa-hyperfleet-int-admin")
        self.assertEqual(env["runner_saml_role"], "rosa-seaplane-compliance-jump")

    def test_registry_branch_defaults_to_main(self):
        source = {"repository": "example/fork", "registers": "compliance/registers"}
        for records in (source, {**source, "branch": None}, {**source, "branch": ""}):
            with self.subTest(records=records):
                self.assertEqual(environment._records(records, "integration.yaml")["branch"], "main")

    def test_register_source_is_an_audited_target_at_the_configured_branch(self):
        source = {"repository": "example/fork", "registers": "compliance/registers", "branch": "review/registers"}
        target = {"name": "example/fork", "account": None, "branch": "review/registers"}
        for repos in (["example/upstream"], ["example/upstream", "example/fork"]):
            self.assertEqual(environment.targets({"repos": repos, "records": source}, "repos"),
                             [{"name": "example/upstream", "account": None}, target])

    def test_stage_has_two_management_accounts(self):
        names = [a["name"] for a in environment.load("stage", {})["accounts"]]
        self.assertEqual(names, ["central", "regional", "management-mc01", "management-mc02"])

    def test_account_names_are_logical_names_only(self):
        self.assertEqual(environment.account_names("integration", {}),
                         ["central", "regional", "management-mc01", "hcp", "dr", "log", "dns00", "compliance"])

    def test_account_target_scope_uses_only_the_named_account(self):
        env = environment.load("integration", {})
        self.assertEqual(environment.targets(env, "accounts", "regional"),
                         [{"name": "regional", "account": "regional"}])
        self.assertEqual(environment.targets(env, "accounts", "outside"), [])

    def test_manifest_targets_use_each_declared_repository_once(self):
        env = {"repos": ["example/platform", "example/client"],
               "records": {"repository": "example/baselines", "branch": "review"},
               "manifest-roots": {"example/platform": ["charts/*"], "example/roots-only": ["chart-directory/*"]},
               "manifests": [{"repository": "example/platform"}, {"repository": "example/platform"}]}
        self.assertEqual(environment.targets(env, "repos", repositories="manifests"),
                         [{"name": "example/platform", "account": None}, {"name": "example/roots-only", "account": None}])
        self.assertEqual([target["name"] for target in environment.targets(env, "repos")],
                         ["example/platform", "example/client", "example/baselines"])

    def test_audit_and_query_groups_derive_from_sources(self):
        for name in ("integration", "stage"):
            env = environment.load(name, {})
            groups = {a["name"]: a["log_query_groups"] for a in env["accounts"]}
            self.assertEqual(groups["central"], {})
            self.assertEqual(groups["regional"], {"us-east-1": [
                "/aws/eks/regional/cluster", "/aws/api-gateway/regional/prod/access",
                "/aws/api-gateway/regional-rhobs/prod/access", "/aws/cloudtrail/regional"]})
            self.assertEqual(groups["management-mc01"], {"us-east-1": ["/aws/eks/mc01/cluster"]})
            if name == "stage":
                self.assertEqual(groups["management-mc02"], {})
            self.assertEqual(env["audit-log-groups"], {account: scopes for account, scopes in groups.items() if scopes})

    def test_round_three_target_scopes(self):
        env = environment.load("integration", {})
        self.assertEqual(environment.targets(env, "accounts", account_from="boundary"),
                         [{"name": "central", "account": "central"}])
        target, = environment.targets(env, "gateways", gateway_scope="cluster-api")
        self.assertEqual(environment.gateway(env, target["name"])["cluster-deletion-route"], "/api/v0/clusters/{id}")
        self.assertEqual(environment.targets(env, "repos", repositories="deployment"), [{
            "name": env["deployment"]["repository"], "account": None, "branch": env["deployment"]["branch"],
        }])
        self.assertEqual(environment.targets({**env, "boundary": None}, "accounts", account_from="boundary"), [])
        self.assertEqual(environment.targets({**env, "gateways": []}, "gateways", gateway_scope="cluster-api"), [])

    def test_cluster_targets_use_topology_and_allow_metrics_account_override(self):
        for name in ("integration", "stage"):
            with self.subTest(environment=name):
                env = environment.load(name, {})
                targets = [{"name": "regional", "account": "regional", "region": "us-east-1"},
                           {"name": "mc01", "account": "management-mc01", "region": "us-east-1"}]
                self.assertEqual(environment.targets(env, "clusters"), targets)
                self.assertEqual(environment.targets(env, "clusters", "regional"),
                                 [{**target, "account": "regional"} for target in targets])
                with self.assertRaises(environment.EnvironmentError_):
                    environment.targets(env, "clusters", "unknown")

    def test_new_blocks_retain_the_declared_names(self):
        for name in ("integration", "stage"):
            config = environment.load(name, {})
            self.assertEqual(config["metrics"], {"account": "regional", "clusters": ["regional", "mc01"]})
            self.assertEqual(config["gateways"][1]["telemetry-write-routes"], ["/api/v1/receive", "/loki/api/v1/push"])
            self.assertEqual(config["gateways"][1]["telemetry-tenant-header"], "X-Scope-OrgID")
            self.assertEqual(config["github"]["merge-gate-context"], "tide")
            self.assertEqual(config["github"]["prow-labeler-login"], "openshift-ci[bot]")
            self.assertNotIn("redhat-chai-bot", config["github"]["dependency-bots"])
            self.assertIn("redhat-chai-bot", config["github"]["automation-authors"])
            self.assertEqual(config["boundary"], {"inventory-account": "central"})
            self.assertEqual({entry["repository"] for entry in config["manifests"]}, {"openshift-online/rosa-seaplane"})
            self.assertEqual(config["rate-limit"]["account"], "regional")
            self.assertEqual(config["rate-limit"]["running-pods-selector"]["pod-name-prefix"], "platform-api-")

    def test_accounts_flag_prints_names_one_per_line(self):
        import subprocess
        out = subprocess.run([sys.executable, str(ROOT / "tool/environment.py"), "--accounts", "stage"],
                             capture_output=True, text=True, check=True).stdout.split()
        self.assertEqual(out, ["central", "regional", "management-mc01", "management-mc02"])

    def test_default_is_integration(self):
        self.assertEqual(environment.load(environ={})["name"], "integration")

    def test_rsc_env_selects_environment(self):
        self.assertEqual(environment.load(environ={"RSC_ENV": "stage"})["name"], "stage")

    def test_stage_differs_from_integration_only_in_data(self):
        a, b = environment.load("integration", {}), environment.load("stage", {})
        self.assertEqual(a["regions"], b["regions"])
        self.assertEqual([x["snapshot_path"] for x in a["accounts"][:2]], [x["snapshot_path"] for x in b["accounts"][:2]])

    def test_unknown_or_hostile_name_rejected(self):
        for bad in ("prod", "../x", "Integration"):
            with self.assertRaises(environment.EnvironmentError_):
                environment.load(bad, {})

    def test_vulnerability_deadlines_form_the_complete_impact_and_situation_matrix(self):
        thresholds = dict(environment.load("integration", {})["thresholds"])
        deadlines = thresholds.pop("vulnerability-days")
        self.assertEqual(deadlines, {
            "critical": {"internet-exploitable": 2, "exploitable": 4, "not-exploitable": 16},
            "high": {"internet-exploitable": 4, "exploitable": 8, "not-exploitable": 64},
            "medium": {"internet-exploitable": 16, "exploitable": 32, "not-exploitable": 128},
            "low": {"internet-exploitable": 48, "exploitable": 128, "not-exploitable": 192},
        })
        self.assertEqual(environment._thresholds(thresholds, "integration.yaml"), thresholds)
        configured = {**thresholds, "vulnerability-days": deadlines}
        self.assertEqual(environment._thresholds(configured, "integration.yaml"), configured)
        invalid_days = ({**deadlines, "high": {**deadlines["high"], "exploitable": value}}
                        for value in (0, True, 0.5, "1"))
        for invalid in (None, [], {"high": deadlines["high"]}, *invalid_days):
            with self.subTest(invalid=invalid), self.assertRaises(environment.EnvironmentError_):
                environment._thresholds({**thresholds, "vulnerability-days": invalid}, "integration.yaml")

    def test_round_three_source_blocks_reject_ambiguous_values(self):
        env = environment.load("integration", {})
        registry = env["approved-registries"]
        nodes = env["node-images"]
        pin = env["image-pins"][0]
        runbook = env["procedures"][0]
        trail = env["trail-log-groups"][0]
        for method, block in (
            (environment._registries, {**registry, "hosts": ["*.example.test"]}),
            (environment._registries, {**registry, "ecr-account-parameter": "not-a-path"}),
            (environment._registries, {**registry, "ecr-account-file": "../outside.json"}),
            (environment._node_images, {**nodes, "owners": {"unverified": ["*"]}}),
            (environment._image_pins, [pin, pin]),
            (environment._image_pins, [{**pin, "build-app": "konflux-*"}]),
            (environment._image_pins, [{**pin, "build-context": "["}]),
            (environment._procedures, [{**runbook, "runbooks": ["../outside.md"]}]),
        ):
            with self.subTest(block=block), self.assertRaises(environment.EnvironmentError_):
                method(block, "integration.yaml")
        with self.assertRaises(environment.EnvironmentError_):
            environment._trail_log_groups([{**trail, "log-group": "*"}], ["regional"], ["us-east-1"], "integration.yaml")
        with self.assertRaisesRegex(environment.EnvironmentError_, "lists a log group twice"):
            environment._log_query_groups(env["clusters"], env["gateways"], [trail, trail], "integration.yaml")

    def test_round_three_thresholds_reject_partial_or_invalid_values(self):
        thresholds = environment.load("integration", {})["thresholds"]
        for key, value in (("leftover-grace-hours", False), ("node-max-age-days", -1),
                           ("missed-run-days", 0), ("finding-deadline-days", {"violation": 3}),
                           ("exploitability-epss-threshold", 1.1)):
            with self.subTest(key=key), self.assertRaises(environment.EnvironmentError_):
                environment._thresholds({**thresholds, key: value}, "integration.yaml")

    def test_configs_hold_no_identifiers_or_profile_names(self):
        import re
        for p in (ROOT / "environments").glob("*.yaml"):
            if p.name == "aws-readonly-role.yaml":
                continue
            text = p.read_text()
            self.assertIsNone(re.search(r"[0-9]{12}|arn:aws", text), p.name)
            self.assertNotIn("profile:", text)


BASE = """name: demo
regions: [us-east-1]
snapshot: demo
saml-role: demo-admin
accounts:
  central:
    snapshot-path: control_account_id
  regional:
    snapshot-path: "{region}.rc_account_id"
"""

DEPLOYMENT = """deployment:
  repository: example-org/platform
  branch: null
  pipelines:
    - name: regional-pipeline
      account: central
    - name: mc01-pipeline
      account: central
"""


class DeploymentBlock(unittest.TestCase):
    def load(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "demo.yaml").write_text(text)
            return environment.load("demo", {}, Path(t))

    def test_deployment_does_not_require_the_retired_health_or_lag_config(self):
        env = self.load(BASE + DEPLOYMENT)
        self.assertEqual(set(env["deployment"]), {"repository", "branch", "pipelines"})

    def test_manifest_config_validates_render_fields_and_safe_roots(self):
        manifests = """manifest-roots: {example/platform: [charts/*]}
manifests:
  - {repository: example/platform, chart: charts/agent, name: agent, namespace: example, values: [values.yaml], ui: argocd}
"""
        config = self.load(BASE + manifests)
        self.assertEqual(config["manifest-roots"], {"example/platform": ["charts/*"]})
        for invalid in (manifests.replace("charts/*", "../charts/*"),
                        manifests.replace("charts/agent", "/charts/agent"),
                        manifests.replace("values.yaml", "../values.yaml"),
                        manifests.replace("namespace: example", "namespace: INVALID"),
                        manifests.replace("ui: argocd", "ui: unknown"),
                        manifests.replace("values: [values.yaml]", "values: [values.yaml], values-inline: []")):
            with self.subTest(config=invalid), self.assertRaises(environment.EnvironmentError_):
                self.load(BASE + invalid)

    def test_invalid_log_query_groups_are_rejected(self):
        for scope in ("{us-east-1: ['*']}", "{us-east-1: ['arn:aws:logs:example']}",
                      "{us-west-2: [/aws/eks/regional/cluster]}", "{us-east-1: [/group, /group]}"):
            with self.subTest(scope=scope), self.assertRaises(environment.EnvironmentError_):
                self.load(BASE + f"    log-query-groups: {scope}\n")

    def test_invalid_source_blocks_are_rejected(self):
        valid = "name: example, account: regional, region: us-east-1, audit-log-group: /aws/eks/example/cluster"
        wildcard_group = valid.replace("/aws/eks/example/cluster", "'*'")
        invalid = (
            f"clusters: [{{{valid.replace('account: regional', 'account: unknown')}}}]",
            f"clusters: [{{{valid.replace('us-east-1', 'us-west-2')}}}]",
            f"clusters: [{{{wildcard_group}}}]",
            f"clusters: [{{{valid}}}, {{{valid}}}]",
            "gateways: [{name: api, account: regional, region: us-east-1, access-log-group: /api}]",
            "metrics: {account: regional, clusters: [unknown]}",
            "github: {dependency-bots: just-one, merge-gate-context: tide, required-contexts: {}}",
            "thresholds: {app-unhealthy-minutes: 0}",
            "boundary: {inventory-account: unknown}",
            "manifests: {}",
            "rate-limit: []",
        )
        for block in invalid:
            with self.subTest(block=block), self.assertRaises(environment.EnvironmentError_):
                self.load(BASE + block + "\n")

    def test_declared_cluster_is_independent_of_deployment_pipelines(self):
        env = self.load(BASE + DEPLOYMENT + """
clusters:
  - {name: other, account: regional, region: us-east-1, audit-log-group: /aws/eks/other/cluster}
""")
        self.assertEqual(environment.targets(env, "clusters"),
                         [{"name": "other", "account": "regional", "region": "us-east-1"}])

    def test_shipped_environments_name_their_pipelines(self):
        for name in ("integration", "stage"):
            dep = environment.deployment(name, {})
            self.assertEqual(dep["repository"], "openshift-online/rosa-seaplane")
            self.assertEqual([p["name"] for p in dep["pipelines"]], ["regional-pipeline", "mc01-pipeline"])
            self.assertEqual({p["account"] for p in dep["pipelines"]}, {"central"})
            self.assertEqual({p["region"] for p in dep["pipelines"]}, {"us-east-1"})
            self.assertIsNone(dep["branch"])
            self.assertEqual(environment.cluster_names(name, {}), ["regional", "mc01"])

    def test_pipeline_region_survives_target_selection_in_a_multi_region_environment(self):
        scope = BASE.replace("[us-east-1]", "[us-east-1, us-west-2]")
        config = DEPLOYMENT.replace("account: central", "account: central\n      region: us-west-2", 1)
        env = self.load(scope + config)
        self.assertEqual(environment.targets(env, "pipelines")[0],
                         {"name": "regional-pipeline", "account": "central", "region": "us-west-2"})

    def test_pipeline_region_must_be_declared_in_its_environment(self):
        config = DEPLOYMENT.replace("account: central", "account: central\n      region: us-west-2", 1)
        with self.assertRaisesRegex(environment.EnvironmentError_, "needs a declared region"):
            self.load(BASE + config)

    def test_pipeline_names(self):
        self.assertEqual(environment.pipeline_names("integration", {}), ["regional-pipeline", "mc01-pipeline"])

    def test_a_valid_block_is_parsed(self):
        dep = self.load(BASE + DEPLOYMENT)["deployment"]
        self.assertEqual((dep["repository"], dep["branch"]), ("example-org/platform", None))
        self.assertEqual([p["name"] for p in dep["pipelines"]], ["regional-pipeline", "mc01-pipeline"])

    def test_an_environment_without_a_block_loads_but_never_guesses(self):
        env = self.load(BASE)
        self.assertIsNone(env["deployment"])
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "demo.yaml").write_text(BASE)
            self.assertEqual(environment.pipeline_names("demo", {}, Path(t)), [])
            with self.assertRaises(environment.EnvironmentError_):
                environment.deployment("demo", {}, Path(t))

    def test_invalid_blocks_are_rejected(self):
        bad = {
            "repository": DEPLOYMENT.replace("example-org/platform", "no-slash"),
            "branch": DEPLOYMENT.replace("branch: null", "branch: 'a b;c'"),
            "unknown account": DEPLOYMENT.replace("account: central", "account: nowhere", 1),
            "no pipelines": "deployment:\n  repository: example-org/platform\n  branch: null\n  pipelines: []\n",
            "duplicate": DEPLOYMENT.replace("mc01-pipeline", "regional-pipeline"),
            "bad name": DEPLOYMENT.replace("mc01-pipeline", "bad name!"),
            "not a mapping": "deployment: [1, 2]\n",
        }
        for label, block in bad.items():
            with self.assertRaises(environment.EnvironmentError_, msg=label):
                self.load(BASE + block)

    def test_the_command_line_prints_pipelines_and_the_block(self):
        import json
        import subprocess
        run = lambda *a: subprocess.run([sys.executable, str(ROOT / "tool/environment.py"), *a], capture_output=True, text=True)
        self.assertEqual(run("--pipelines", "integration").stdout.split(), ["regional-pipeline", "mc01-pipeline"])
        dep = json.loads(run("--deployment", "integration").stdout)
        self.assertEqual(set(dep), {"repository", "branch", "pipelines"})
        self.assertNotEqual(run("--deployment", "nonexistent").returncode, 0)
        self.assertIn("unknown environment option", run("--health", "integration").stderr)


if __name__ == "__main__":
    unittest.main()
