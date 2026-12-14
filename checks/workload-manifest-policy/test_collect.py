import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.github.commits import GhError
from collectors.iac_configuration import document_rows
from collectors.runtime import CollectionError
from tests.fakes import FakeGh, set_env

collect = runpy.run_path(str(Path(__file__).with_name("collect")))["collect"]
REPO = "example/workloads"
ENTRY = {"name": "example", "repository": REPO, "chart": "charts/example", "values": ["values.yaml"], "namespace": "demo"}
REVISION = "a" * 40


def pod(kind, name, spec):
    template = {"template": {"spec": spec}}
    spec = {"jobTemplate": {"spec": template}} if kind == "CronJob" else (spec if kind == "Pod" else template)
    return {"kind": kind, "metadata": {"name": name}, "spec": spec}


def config_map(name, data):
    return {"kind": "ConfigMap", "metadata": {"name": name}, "data": data}


class WorkloadEvidence(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        chart = self.root / ENTRY["chart"]
        chart.mkdir(parents=True)
        (chart / "Chart.yaml").touch()
        (self.root / "values.yaml").touch()
        self.env = {"name": "integration", "deployment": None, "records": None, "manifests": [ENTRY],
                    "manifest-roots": {REPO: ["charts/*"]}}
        local = self.root / "exceptions.yaml"
        local.write_text("version: 1\nscopes: [{environment: integration, entries: []}]\n")
        self.enterContext(set_env(RSC_CHECK="workload-manifest-policy", RSC_RECORDS_LOCAL=self.root))
        self.gh = FakeGh({f"repos/{REPO}": {"b": "main"}, f"repos/{REPO}/git/ref/heads/main": {
            "ref": "refs/heads/main", "object": {"type": "commit", "sha": REVISION}}})
        self.checkout = self.enterContext(patch("collectors.github.source_tree.checkout", return_value=nullcontext(self.root)))

    def test_pins_source_and_renders_declared_values_without_secret_contents(self):
        workload = pod("DaemonSet", "agent", {"hostNetwork": True, "containers": [{"name": "agent"}]})
        secret = {"kind": "Secret", "metadata": {"name": "secret"}, "data": {"token": "omit-this-value"}}
        output = yaml.safe_dump_all([workload, secret])
        with patch("collectors.iac_configuration.subprocess.run", return_value=subprocess.CompletedProcess([], 0, output)) as helm:
            evidence = collect(REPO, self.gh, self.env)
        self.checkout.assert_called_once_with(REPO, REVISION)
        self.assertEqual(helm.call_args.args[0], ["helm", "template", "example", str(self.root / ENTRY["chart"]),
                                                "--namespace", "demo", "--values", str(self.root / "values.yaml")])
        row, = evidence["workloads"]
        self.assertEqual(row["subject"], "DaemonSet/demo/agent")
        self.assertEqual(row["host_namespaces"], {"network": True, "pid": False, "ipc": False})
        self.assertEqual(row["containers"], [{"name": "agent", "privileged": False, "allow_privilege_escalation": None,
                                             "run_as_non_root": None, "capabilities_added": []}])
        self.assertEqual(evidence["expected"], {"exceptions": [], "provenance": {"local": True, "file": "exceptions.yaml"}})
        self.assertNotIn("omit-this-value", json.dumps(evidence))

    def test_normalizes_cronjobs_and_skips_helm_tests(self):
        spec = {"containers": [{"name": "worker"}], "initContainers": [{"name": "setup"}],
                "volumes": [{"name": "local", "hostPath": {"path": "/sample"}}]}
        hook = pod("Job", "test", spec)
        hook["metadata"]["annotations"] = {"helm.sh/hook": "pre-upgrade, test-success"}
        result, skipped = document_rows([hook, pod("CronJob", "sweep", spec)], ENTRY)
        self.assertEqual(skipped, 1)
        row, = result["workloads"]
        self.assertEqual([container["name"] for container in row["containers"]], ["worker", "setup"])
        self.assertEqual(row["host_paths"], ["local"])
        self.assertEqual(row["subject"], "CronJob/demo/sweep")

    def test_discovers_undeclared_chart_and_keeps_list_members_and_ui_coverage(self):
        undeclared = self.root / "charts/undeclared"
        undeclared.mkdir()
        (undeclared / "Chart.yaml").touch()
        self.env["manifests"] = [{**ENTRY, "ui": "argocd"}]
        document = {"kind": "List", "items": [pod("Pod", "agent", {"containers": [{"name": "agent"}]})]}
        output = yaml.safe_dump(document)
        with patch("collectors.iac_configuration.subprocess.run", return_value=subprocess.CompletedProcess([], 0, output)):
            evidence = collect(REPO, self.gh, self.env)
        self.assertEqual(evidence["discovery"], [{"root": "charts/*", "charts": ["charts/example", "charts/undeclared"]}])
        self.assertEqual(evidence["renders"], [{"chart": "charts/example", "reference": "charts/example [values.yaml]",
                                                "ui": "argocd", "ui_count": 0}])
        self.assertEqual(evidence["workloads"][0]["subject"], "Pod/demo/agent")

    def test_renders_inline_values_and_accepts_empty_role_rules(self):
        inline_values = {"global": {"cluster_name": "example"}}
        self.env["manifests"] = [{**ENTRY, "values-inline": inline_values}]
        role = {"kind": "Role", "metadata": {"name": "empty"}, "rules": None}
        output = yaml.safe_dump(role)
        with patch("collectors.iac_configuration.subprocess.run", return_value=subprocess.CompletedProcess([], 0, output)) as helm:
            evidence = collect(REPO, self.gh, self.env)
        self.assertEqual(helm.call_args.args[0][-2:], ["--values", "-"])
        self.assertEqual(yaml.safe_load(helm.call_args.kwargs["input"]), inline_values)
        row, = evidence["roles"]
        self.assertEqual(row["rules"], [])

    def test_repeated_chart_keeps_distinct_render_references_and_stable_subjects(self):
        documents = [config_map("argocd-cm", {"admin.enabled": "true"})]
        entries = [{**ENTRY, "values": [path]} for path in ("values-first.yaml", "values-second.yaml")]
        first, second = [document_rows(documents, entry)[0]["delivery_ui"][0] for entry in entries]
        self.assertEqual(first["subject"], second["subject"])
        self.assertNotEqual(first["chart"], second["chart"])
        self.assertIn("values-first.yaml", first["chart"])
        self.assertIn("values-second.yaml", second["chart"])

    def test_grafana_reads_disable_login_form_in_auth_section(self):
        ini = "[auth.basic]\nenabled=false\n[auth]\ndisable_login_form=false\n[auth.anonymous]\nenabled=true\norg_role=Admin\n"
        objects = [config_map("grafana", {"grafana.ini": ini}), config_map("argocd-cm", {"admin.enabled": "false"}),
                   config_map("argocd-rbac-cm", {"policy.default": "role:readonly"})]
        rows, _ = document_rows(objects, ENTRY)
        decision, = rows["dashboard_ui"]
        self.assertFalse(decision["login_form_disabled"])
        self.assertEqual(decision["anonymous_role"], "Admin")
        argo, = rows["delivery_ui"]
        self.assertEqual((argo["admin_enabled"], argo["default_role"]), (False, "role:readonly"))
        objects[0]["data"]["grafana.ini"] = ini.replace("disable_login_form=false", "disable_login_form=true")
        self.assertTrue(document_rows(objects, ENTRY)[0]["dashboard_ui"][0]["login_form_disabled"])

    def test_helm_failure_and_nonlocal_inputs_fail_collection(self):
        with patch("collectors.iac_configuration.subprocess.run", side_effect=subprocess.CalledProcessError(1, "helm")):
            with self.assertRaisesRegex(CollectionError, "could not render chart"):
                collect(REPO, self.gh, self.env)
        self.env["manifests"] = [{**ENTRY, "values": ["/example/outside.yaml"]}]
        with self.assertRaisesRegex(CollectionError, "out-of-tree Helm input"):
            collect(REPO, self.gh, self.env)

    def test_unreadable_source_and_unconfigured_target_fail(self):
        self.gh.responses[f"repos/{REPO}"] = GhError("unreadable repository")
        with self.assertRaisesRegex(GhError, "unreadable repository"):
            collect(REPO, self.gh, self.env)
        with self.assertRaisesRegex(CollectionError, "no charts are declared"):
            collect("example/elsewhere", self.gh, self.env)
