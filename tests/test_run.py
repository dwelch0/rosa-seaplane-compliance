import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from threading import Event
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.fakes import set_env
from tool import run


class RunnerTests(unittest.TestCase):
    @staticmethod
    def finding_data(messages):
        rule = "example.failed"
        target = {"result": "fail", "denials": [dict(rule=rule, kind="violation", message=message)
                                               for message in messages]}
        check = dict(result="fail", verdict="fail", evidence_coverage="complete", targets={"example-target": target})
        record = {"run_id": "example-run", "checks": {"example": check}}
        catalog = {"example": {"rules": {rule: {"title": "Example finding", "fix": "Review the resource."}}}}
        return record, catalog

    def test_findings_groups_repeated_rule_metadata_without_losing_details(self):
        messages = ["first resource failed [rule: example.failed]", "second resource failed [rule: example.failed]"]
        report = run.findings(*self.finding_data(messages))
        self.assertEqual(report.count("Example finding"), 1)
        self.assertEqual(report.count("Review the resource."), 1)
        for message in messages:
            self.assertIn(message, report)

    def test_large_findings_report_keeps_counts_and_points_to_complete_results(self):
        messages = ["large diagnostic " * 6500, "another diagnostic"]
        record, catalog = self.finding_data(messages)
        unchanged = json.dumps(record)
        report = run.findings(record, catalog)
        self.assertLess(len(report.encode()), 100_000)
        self.assertIn("2 findings", report)
        self.assertIn("[results.json](results.json)", report)
        self.assertEqual(json.dumps(record), unchanged)

    def test_gateway_checks_collect_only_declared_stages_with_their_aws_profile(self):
        catalog = run.checks.load()
        keys = ("api-gateway-access-logs", "telemetry-ingest-restricted", "rate-limit-enforcement", "apps-healthy")
        selected = {key: catalog[key] for key in keys}
        given = {
            "name": "fixture", "accounts": [{"name": name} for name in ("other", "gateway-owner", "metrics-owner")],
            "gateways": [
                {"name": "api", "account": "gateway-owner", "region": "us-west-2", "stage": "public"},
                {"name": "api", "account": "gateway-owner", "region": "us-west-2", "stage": "metrics",
                 "telemetry-write-routes": ["/write"]},
                {"name": "monitor", "account": "metrics-owner", "region": "us-east-1", "stage": "stable"},
            ],
            "clusters": [{"name": "apps", "account": "other", "region": "us-east-1"},
                         {"name": "outside", "account": "other", "region": "us-east-1"}],
            "metrics": {"account": "metrics-owner", "clusters": ["apps"]},
            "rate-limit": {"account": "metrics-owner", "gateway": "monitor"},
        }
        calls = []

        def collect(_folder, name, environ, _timeout, _stderr):
            calls.append((environ["RSC_CHECK"], name, environ.get("RSC_ACCOUNT"),
                          environ.get("RSC_REGION"), environ.get("AWS_PROFILE")))
            Path(environ["RSC_OUT"]).write_text("{}")

        with tempfile.TemporaryDirectory() as temp, set_env(RSC_JOBS=1, RSC_RECORDS_LOCAL=None), \
                patch.object(run, "collect", side_effect=collect), patch.object(run, "validate_evidence"), \
                patch.object(run, "evaluate", return_value=[]), \
                patch.object(run, "conftest_version", return_value="example"), contextlib.redirect_stdout(io.StringIO()):
            dest = run.run(Path(temp), given, selected, "2026-01-01")
            self.assertTrue((dest / "evidence/gateways/gateway-owner%2Fus-west-2%2Fapi%2Fmetrics"
                             / "api-gateway-access-logs.json").is_file())
        self.assertEqual(calls, [
            (*item, f"rsc-{item[2]}-ro") for item in (
                (keys[0], "gateway-owner/us-west-2/api/public", "gateway-owner", "us-west-2"),
                (keys[0], "gateway-owner/us-west-2/api/metrics", "gateway-owner", "us-west-2"),
                (keys[0], "metrics-owner/us-east-1/monitor/stable", "metrics-owner", "us-east-1"),
                (keys[1], "gateway-owner/us-west-2/api/metrics", "gateway-owner", "us-west-2"),
                (keys[2], "metrics-owner/us-east-1/monitor/stable", "metrics-owner", "us-east-1"),
                (keys[3], "apps", "metrics-owner", "us-east-1"),
            )
        ])

    def test_account_source_must_name_a_declared_account(self):
        env = {"name": "fixture", "accounts": [{"name": "owner"}], "metrics": {"account": "unknown"}}
        with self.assertRaisesRegex(run.environment.EnvironmentError_, "metrics must name a declared account"):
            run.environment.targets(env, "clusters", account_from="metrics")

    def test_target_contract_policy_errors_and_continuation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / "checks/example"
            folder.mkdir(parents=True)
            collector = folder / "collect"
            collector.write_text("""#!/usr/bin/env python3
import json, os, sys, time
name = sys.argv[1]
assert "RSC_DATE" not in os.environ
if name == "unreadable":
    for i in range(30): print("error line", i, file=sys.stderr)
    sys.exit(1)
if name == "slow": time.sleep(5)
if name == "missing": sys.exit(0)
with open(os.environ["RSC_OUT"], "w") as f:
    if name == "invalid": f.write("["); sys.exit(0)
    target = "wrong" if name == "mismatch" else name
    collected_at = "2026-01-02T02:00:00Z"
    value = "invalid" if name == "bad-schema" else 1
    json.dump(dict(check=os.environ["RSC_CHECK"], target=target, collected_at=collected_at, value=value), f)
""")
            collector.chmod(0o755)
            (folder / "schema.cue").write_text("check: string\ntarget: string\ncollected_at: string\nvalue: int\n")
            (folder / "policy.rego").write_text("""package checks.example
import rego.v1
deny contains "bad [rule: problem]" if input.target == "bad"
deny contains "bad [rule: problem]" if input.target == "mixed"
deny contains "unknown [rule: missing]" if input.target == "unknown"
deny contains "unknown [rule: missing]" if input.target == "mixed"
deny contains "bad [rule: new]" if input.target == "undeclared"
""")
            check = dict(id="example", kind="state", targets="repos", rules={
                "problem": {"kind": "violation"}, "missing": {"kind": "incomplete"}},
                **{"timeout-minutes": 0.025})
            selected = {"example": check, "empty": {**check, "id": "empty", "targets": "clusters"}}
            names = ["unreadable", "invalid", "slow", "missing", "mismatch", "bad-schema",
                     "bad", "unknown", "mixed", "undeclared", "org/example"]
            output = io.StringIO()
            with set_env(RSC_DATE="inherited", RSC_RECORDS_LOCAL=None), contextlib.redirect_stdout(output):
                dest = run.run(root, {"name": "fixture", "repos": names}, selected, "2026-01-01")
            record = json.loads((dest / "results.json").read_text())
            self.assertNotIn("registers", record)
            example = record["checks"]["example"]
            self.assertGreaterEqual(example["duration_seconds"], 0)
            fields = ("result", "verdict", "evidence_coverage")
            statuses = {
                "error": ("error", "undetermined", "incomplete"),
                "fail": ("fail", "fail", "complete"),
                "incomplete": ("incomplete", "undetermined", "incomplete"),
                "mixed": ("fail", "fail", "incomplete"),
                "pass": ("pass", "pass", "complete"),
            }
            self.assertEqual(tuple(example[f] for f in fields), statuses["mixed"])
            self.assertEqual(tuple(record["checks"]["empty"][f] for f in fields), statuses["error"])
            self.assertEqual(
                [tuple(example["targets"][name][f] for f in fields) for name in names],
                [statuses["error"]] * 6 + [statuses[s] for s in ("fail", "incomplete", "mixed", "fail", "pass")],
            )
            self.assertRegex(output.getvalue(), r"example\s+state\s+verdict=fail\s+evidence=incomplete")
            self.assertEqual(len((dest / "logs/example/unreadable.log").read_text().splitlines()), 20)
            self.assertIn("timed out", example["targets"]["slow"]["error"])
            self.assertEqual(
                {str(path.relative_to(dest / "evidence")) for path in (dest / "evidence").rglob("*.json")},
                {f"repos/{slug}/example.json" for slug in ("org%2Fexample", "bad", "unknown", "mixed", "undeclared")},
            )
            self.assertTrue((dest / "logs/example/bad-schema.json").is_file())
            self.assertFalse(list((root / "runs").glob(".tmp-*")))
            findings = (dest / "findings.md").read_text()
            self.assertIn("Verdict: **fail** · Evidence coverage: **incomplete**", findings)
            self.assertIn("bad [rule: problem]", findings)

    def test_manifest_check_only_runs_declared_repositories(self):
        check = dict(id="workload", kind="state", targets="repos", repositories="manifests", rules={})
        env = {"name": "fixture", "repos": ["example/platform", "example/client"],
               "records": {"repository": "example/baselines", "branch": "review"},
               "manifests": [{"repository": "example/platform"}]}
        passed = {**run.result_fields("pass", coverage_complete=True), "denials": []}
        with tempfile.TemporaryDirectory() as temp, set_env(RSC_RECORDS_LOCAL=None), \
                patch.object(run, "target_result", return_value=passed) as collect, \
                patch.object(run, "conftest_version", return_value="example"), contextlib.redirect_stdout(io.StringIO()):
            dest = run.run(Path(temp), env, {check["id"]: check}, "2026-01-01")
            results = json.loads((dest / "results.json").read_text())
        self.assertEqual(list(results["checks"]["workload"]["targets"]), ["example/platform"])
        collect.assert_called_once()

    def test_checks_can_run_in_parallel_and_keep_catalog_output_order(self):
        catalog = {key: dict(id=key, kind="state", targets="repos", rules={})
                   for key in ("first", "second")}
        env = {"name": "fixture", "repos": ["example/repo"]}
        second_started = Event()
        output = io.StringIO()

        def collect(_root, _tmp, check, _target, _environment, _date):
            if check["id"] == "first":
                self.assertTrue(second_started.wait(3), "second check did not start in parallel")
            else:
                second_started.set()
            return {**run.result_fields("pass", coverage_complete=True), "denials": []}

        with tempfile.TemporaryDirectory() as temp, set_env(RSC_JOBS="2", RSC_RECORDS_LOCAL=None), \
                patch.object(run, "target_result", side_effect=collect), \
                patch.object(run, "conftest_version", return_value="example"), contextlib.redirect_stdout(output):
            dest = run.run(Path(temp), env, catalog, "2026-01-01")
            record = json.loads((dest / "results.json").read_text())
        self.assertEqual(list(record["checks"]), ["first", "second"])
        self.assertEqual([line.split()[0] for line in output.getvalue().splitlines()[:2]], ["first", "second"])

    def test_local_register_downgrade_requires_provenance_in_the_passing_targets_evidence(self):
        check = dict(id="example", kind="state", targets="clusters", rules={}, account="metrics")
        names = ("local", "nested", "remote", "no-register", "fail", "incomplete", "error")
        env = {"name": "fixture", "accounts": [{"name": "metrics"}],
               "clusters": [{"name": name, "account": "owner", "region": "us-west-2"} for name in names]}
        failure = {"kind": "violation", "rule": "example.failed", "message": "a violation"}
        incomplete = {"kind": "incomplete", "rule": "example.incomplete", "message": "an evidence gap"}
        calls = []
        local = {"local": True, "file": "exceptions.yaml"}
        remote = {"repository": "sample/baselines", "path": "exceptions.yaml"}
        provenance = dict(local=local, nested={"exceptions": local, "other": remote}, remote=remote, fail=local,
                          incomplete=local)

        def collect(_folder, name, environ, _timeout, _stderr):
            calls.append((environ["RSC_ACCOUNT"], environ["RSC_REGION"], environ["AWS_PROFILE"]))
            if name == "error":
                raise ValueError("could not collect")
            evidence = dict(check=check["id"], target=name, collected_at="2026-01-02T00:00:00Z")
            if name in provenance:
                evidence["expected"] = {"provenance": provenance[name]}
            Path(environ["RSC_OUT"]).write_text(json.dumps(evidence))

        with tempfile.TemporaryDirectory() as temp, set_env(RSC_RECORDS_LOCAL=temp), \
                patch.object(run, "collect", side_effect=collect), \
                patch.object(run, "evaluate", side_effect=[[], [], [], [], [failure], [incomplete]]), \
                patch.object(run, "conftest_version", return_value="example"), contextlib.redirect_stdout(io.StringIO()):
            root = Path(temp)
            folder = root / "checks/example"
            folder.mkdir(parents=True)
            (folder / "schema.cue").write_text("check: string\ntarget: string\ncollected_at: string\nexpected?: _\n")
            dest = run.run(root, env, {check["id"]: check}, "2026-01-01")
            record = json.loads((dest / "results.json").read_text())
            self.assertNotIn(temp, json.dumps(record))
            findings = (dest / "findings.md").read_text()
        self.assertEqual(calls, [("metrics", "us-west-2", "rsc-metrics-ro")] * len(names))
        self.assertEqual(record["registers"], "local")
        result = record["checks"]["example"]
        self.assertEqual(result["result"], "fail")
        self.assertEqual(result["evidence_coverage"], "incomplete")
        targets = result["targets"]
        self.assertEqual([targets[name]["result"] for name in names],
                         ["incomplete", "incomplete", "pass", "pass", "fail", "incomplete", "error"])
        denial = {"rule": "runner.registers-local", "kind": "incomplete",
                  "message": "registers were read from a local directory; development only"}
        self.assertEqual(targets["local"]["denials"], [denial])
        self.assertEqual(targets["nested"]["denials"], [denial])
        self.assertEqual(targets["fail"]["denials"], [failure])
        self.assertEqual(targets["incomplete"]["denials"], [incomplete])
        self.assertIn(denial["message"], findings)
        self.assertIn("Local development register evidence", findings)
        self.assertNotIn("runner.registers-local.", findings)
