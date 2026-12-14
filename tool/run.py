"""Collect and evaluate checks and publish one complete run folder."""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from . import checks, day, environment
from .evaluate import evaluate
from .fedramp import ROOT

PRECEDENCE = ["pass", "incomplete", "error", "fail"]
LOCAL_REGISTER_DENIAL = {"rule": "runner.registers-local", "kind": "incomplete",
                         "message": "registers were read from a local directory; development only"}
RUNNER_RULES = {"runner.registers-local": {"title": "Local development register evidence"}}
FINDINGS_DETAIL_LIMIT = 100_000


def result_fields(result, *, coverage_complete):
    return {
        "result": result,
        "verdict": result if result in ("pass", "fail") else "undetermined",
        "evidence_coverage": "complete" if coverage_complete else "incomplete",
    }


def timestamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def collect(folder, target, env, timeout, stderr):
    with subprocess.Popen([folder / "collect", target], cwd=env["RSC_ROOT"], env=env,
                          stdout=subprocess.DEVNULL, stderr=stderr, start_new_session=True) as proc:
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            raise ValueError(f"collector timed out after {timeout:g} seconds") from None
        if rc:
            raise ValueError(f"collector exited {rc}")


def validate_evidence(schema, path, check, target, date):
    doc = json.loads(path.read_text())
    if (not isinstance(doc, dict) or doc.get("check") != check["id"] or doc.get("target") != target
            or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", str(doc.get("collected_at")))
            or check["kind"] == "event" and doc.get("covers_date") != date):
        raise ValueError("evidence does not match the collector contract")
    datetime.strptime(doc["collected_at"], "%Y-%m-%dT%H:%M:%SZ")
    vet = subprocess.run(["cue", "vet", "-c", schema, path], capture_output=True, text=True, timeout=60)
    if vet.returncode:
        raise ValueError("evidence schema: " + vet.stderr.strip())
    return doc


def _local_provenance(provenance):
    return isinstance(provenance, dict) and (provenance.get("local") is True
                                            or any(_local_provenance(value) for value in provenance.values()))


def target_result(root, tmp, check, target, env_name, date):
    key, name = check["id"], target["name"]
    filename = quote(name, safe="")
    evidence = tmp / "evidence" / check["targets"] / filename / (key + ".json")
    folder = root / "checks" / key
    env = dict(os.environ, RSC_ROOT=str(root), RSC_CHECK=key, RSC_TARGET=name,
               RSC_ENV=env_name)
    env.pop("RSC_DATE", None)
    if check["kind"] == "event":
        env["RSC_DATE"] = date
    if target["account"]:
        env.update(AWS_PROFILE=f"rsc-{target['account']}-ro", RSC_ACCOUNT=target["account"])
    if target.get("region"):
        env["RSC_REGION"] = target["region"]
    if target.get("branch"):
        env["RSC_BASE_REF"] = target["branch"]
    with (tempfile.TemporaryDirectory(dir=tmp) as scratch,
          tempfile.TemporaryFile(mode="w+", errors="replace") as stderr):
        collected = Path(scratch) / (key + ".json")
        env["RSC_OUT"] = str(collected)
        try:
            collect(folder, name, env, check.get("timeout-minutes", 30) * 60, stderr)
            if collected.is_symlink() or not collected.is_file():
                raise ValueError("collector did not produce a regular evidence file")
            document = validate_evidence(folder / "schema.cue", collected, check, name, date)
            denials = evaluate(folder, collected, check)
            evidence.parent.mkdir(parents=True, exist_ok=True)
            if evidence.exists():
                raise ValueError("evidence path already exists for a different target")
            collected.rename(evidence)
            expected = document.get("expected")
            if not denials and isinstance(expected, dict) and _local_provenance(expected.get("provenance")):
                denials.append(LOCAL_REGISTER_DENIAL.copy())
            kinds = {item["kind"] for item in denials}
            result = "fail" if "violation" in kinds else "incomplete" if denials else "pass"
            return {**result_fields(result, coverage_complete="incomplete" not in kinds), "denials": denials}
        except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
            stderr.seek(0)
            lines = stderr.read().splitlines()[-20:]
            reason = str(error)
            if lines:
                reason += ": " + lines[-1]
            log = tmp / "logs" / key / (filename + ".log")
            log.parent.mkdir(parents=True, exist_ok=True)
            log.write_text("\n".join(lines or str(error).splitlines()[-20:]) + "\n")
            if "Kerberos authentication failed" in "\n".join(lines):
                reason = "Kerberos authentication failed. Run kinit and retry."
            # Keep parseable collector output with the diagnostics for errored targets.
            if collected.is_file() and not collected.is_symlink() and _valid_json(collected):
                collected.rename(log.with_suffix(".json"))
            return {**result_fields("error", coverage_complete=False), "error": " ".join(reason.splitlines())[:500]}


def _valid_json(path):
    try:
        json.loads(path.read_text())
        return True
    except ValueError:
        return False


def _finding_rows(name, denials, rules, counts_only):
    groups = {}
    for denial in denials:
        groups.setdefault((denial["rule"], denial["kind"]), []).append(denial["message"])
    for (rule_id, kind), messages in groups.items():
        rule = rules.get(rule_id, RUNNER_RULES.get(rule_id, {}))
        title, fix = rule.get("title", rule_id), rule.get("fix", "")
        if not counts_only and len(messages) == 1:
            yield f"- {name} ({kind}): {title}. {messages[0]} {fix}".rstrip()
            continue
        count = len(messages)
        unit = "finding" if count == 1 else "findings"
        yield f"- {name} ({kind}): {title} (`{rule_id}`). {count} {unit}. {fix}".rstrip()
        if not counts_only:
            yield from (f"  - {message}" for message in messages)


def _render_findings(record, catalog, *, counts_only=False):
    lines = [f"# Findings for {record['run_id']}", ""]
    if counts_only:
        lines += ["This report summarizes findings by target and rule. Full messages are in [results.json](results.json).", ""]
    for key, check in record["checks"].items():
        if check["result"] == "pass":
            continue
        lines += [f"## {key}", ""]
        lines += [f"Verdict: **{check['verdict']}** · Evidence coverage: **{check['evidence_coverage']}**", ""]
        if not check["targets"]:
            lines.append("Error: no configured targets.")
        for name, target in check["targets"].items():
            if target["result"] == "error":
                lines.append(f"- {name} (error): {target['error']}")
            lines.extend(_finding_rows(name, target.get("denials", []), catalog[key]["rules"], counts_only))
        lines.append("")
    return "\n".join(lines) + "\n"


def findings(record, catalog):
    detailed = _render_findings(record, catalog)
    if len(detailed.encode("utf-8")) < FINDINGS_DETAIL_LIMIT:
        return detailed
    return _render_findings(record, catalog, counts_only=True)


def conftest_version():
    path = shutil.which("conftest")
    if not path:
        return "unavailable"
    proc = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=10)
    match = re.search(r"(?im)^conftest:\s*(\S+)", proc.stdout)
    version = match[1] if match else "unknown"
    # go install does not set the release build's version flag.
    if version == "dev" and shutil.which("go"):
        info = subprocess.run(["go", "version", "-m", path], capture_output=True, text=True, timeout=10)
        module = re.search(r"mod\s+github.com/open-policy-agent/conftest\s+v(\S+)", info.stdout)
        if module:
            return module[1]
    return version


def _targets(env, check):
    return environment.targets(env, check["targets"], check.get("account"), repositories=check.get("repositories"),
                               account_from=check.get("account-from"), gateway_scope=check.get("gateway-scope"))


def run(root, env, catalog, date):
    jobs = int(os.environ.get("RSC_JOBS") or "4")
    if jobs < 1:
        raise ValueError("RSC_JOBS must be positive")
    started = timestamp()
    run_id = started.replace("-", "").replace(":", "")
    runs = root / "runs"
    runs.mkdir(exist_ok=True)
    tmp = runs / (".tmp-" + run_id)
    tmp.mkdir(mode=0o700)
    dest = runs / date / run_id
    try:
        if any(runs.glob(f"*/{run_id}")):
            raise ValueError("a run with this start time already exists")
        versions = {"conftest": conftest_version()}
        record = dict(run_id=run_id, environment=env["name"], covers_date=date, started_at=started,
                      tools=versions, checks={})
        if "RSC_RECORDS_LOCAL" in os.environ:
            record["registers"] = "local"

        def assess(check):
            started_at = time.monotonic()
            results = {target["name"]: target_result(root, tmp, check, target, env["name"], date)
                       for target in _targets(env, check)}
            return results, round(time.monotonic() - started_at, 3)

        with ThreadPoolExecutor(max_workers=jobs) as pool:
            results_by_check = pool.map(assess, catalog.values())
            for (key, check), (results, duration) in zip(catalog.items(), results_by_check):
                counts = Counter(t["result"] for t in results.values())
                result = max(counts, key=PRECEDENCE.index, default="error")
                targets_complete = sum(t["evidence_coverage"] == "complete" for t in results.values())
                summary = result_fields(result, coverage_complete=bool(results) and targets_complete == len(results))
                record["checks"][key] = dict(kind=check["kind"], **summary, duration_seconds=duration, targets=results)
                print(f"{key:<24} {check['kind']:<6} verdict={summary['verdict']:<12} "
                      f"evidence={summary['evidence_coverage']:<10} "
                      f"({targets_complete}/{len(results)} targets complete, {counts['error']} errors)", flush=True)
        record["finished_at"] = timestamp()
        (tmp / "results.json").write_text(json.dumps(record, indent=2) + "\n")
        (tmp / "findings.md").write_text(findings(record, catalog))
        dest.parent.mkdir(exist_ok=True)
        tmp.rename(dest)
        print(dest)
        return dest
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--env", default=os.environ.get("ENV") or "integration")
    parser.add_argument("--date", default=os.environ.get("DATE"))
    parser.add_argument("--check", default=os.environ.get("CHECK"))
    args = parser.parse_args()
    date = day.covers_date(args.date)
    env = environment.load(args.env)
    catalog = checks.load()
    if args.check:
        if args.check not in catalog:
            raise ValueError(f"unknown check {args.check}")
        catalog = {args.check: catalog[args.check]}
    if not os.getenv("RSC_AWS_READY") and any(
            c["targets"] != "repos" and _targets(env, c) for c in catalog.values()):
        command = [sys.executable, "-m", "tool", "run", "--env", args.env, "--date", date]
        if args.check:
            command.extend(["--check", args.check])
        return subprocess.run([sys.executable, "-m", "tool.aws_access", "exec", "--env", args.env,
                               "--", *command], env={**os.environ, "RSC_AWS_READY": "1"}).returncode
    run(ROOT, env, catalog, date)
