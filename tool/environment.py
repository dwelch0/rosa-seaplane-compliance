#!/usr/bin/env python3
"""Load an environment definition (environments/<name>.yaml).

The definition holds regions, logical account names and where each account's ID
sits in the platform's account snapshot, and nothing sensitive. AWS access for it
is set up by tool/aws_access.py.

    environment.py [name]               print the environment (default: $RSC_ENV or
                                        integration) and whether its accounts can be resolved
    environment.py --accounts [name]    print only the logical account names, one per line
    environment.py --regions [name]     print the regions, comma separated
    environment.py --pipelines [name]   print the deployment pipeline names, one per line
    environment.py --deployment [name]  print the deployment block as JSON
    environment.py --clusters [name]    print the declared cluster names, one per line
"""
import json
import os
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
ENV_DIR = ROOT / "environments"
DEFAULT_ENV = "integration"
REPOSITORY = r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+"


class EnvironmentError_(ValueError):
    pass


def available(env_dir: Path = ENV_DIR) -> list:
    return sorted(p.stem for p in env_dir.glob("*.yaml") if p.stem != "aws-readonly-role")


def load(name: str = None, environ: dict = None, env_dir: Path = ENV_DIR) -> dict:
    """Load account snapshot paths, scoped evidence sources and deployment settings."""
    environ = os.environ if environ is None else environ
    name = name or environ.get("RSC_ENV") or DEFAULT_ENV
    path = env_dir / f"{name}.yaml"
    if not re.fullmatch(r"[a-z0-9-]+", name) or not path.is_file():
        raise EnvironmentError_(f"unknown environment {name!r}; available: {', '.join(available(env_dir))}")
    doc = yaml.safe_load(path.read_text()) or {}
    if doc.get("name") != name:
        raise EnvironmentError_(f"{path.name}: name must be {name!r}")
    for key in ("snapshot", "saml-role", "accounts"):
        if not doc.get(key):
            raise EnvironmentError_(f"{path.name}: missing {key}")
    if not re.fullmatch(r"[a-z0-9-]+", str(doc["snapshot"])):
        raise EnvironmentError_(f"{path.name}: bad snapshot name")
    regions = list(doc.get("regions") or [])
    account_names = list(doc["accounts"])
    clusters = _sources(doc.get("clusters", []), "clusters", "audit-log-group", account_names, regions, path.name)
    gateways = _sources(doc.get("gateways", []), "gateways", "access-log-group", account_names, regions, path.name)
    trails = _trail_log_groups(doc.get("trail-log-groups", []), account_names, regions, path.name)
    query_groups = _log_query_groups(clusters, gateways, trails, path.name)
    accounts = []
    for account, spec in doc["accounts"].items():
        if not re.fullmatch(r"[a-z0-9-]+", account) or not (spec or {}).get("snapshot-path"):
            raise EnvironmentError_(f"{path.name}: account {account!r} needs a name and a snapshot-path")
        if "log-query-groups" in spec:
            raise EnvironmentError_(f"{path.name}: declare log groups in clusters, gateways or trail-log-groups")
        accounts.append({"name": account, "snapshot_path": spec["snapshot-path"],
                         "log_query_groups": query_groups.get(account, {})})
    repos = list(doc.get("repos") or [])
    metrics = _metrics(doc.get("metrics"), account_names, clusters, path.name)
    manifests, manifest_roots = _manifest_config(doc, path.name)
    if doc.get("runner-saml-role") and "compliance" not in account_names:
        raise EnvironmentError_(f"{path.name}: runner-saml-role needs a compliance account")
    rate_limit = doc.get("rate-limit", {})
    if not isinstance(rate_limit, dict):
        raise EnvironmentError_(f"{path.name}: rate-limit must be a mapping")
    if rate_limit:
        running = rate_limit.get("running-pods-selector")
        if not isinstance(running, dict) or not _matches(running.get("pod-name-prefix"), r"[a-z0-9][a-z0-9-]*-"):
            raise EnvironmentError_(f"{path.name}: rate-limit.running-pods-selector needs a pod-name-prefix")
    return {"name": name, "repos": repos, "regions": regions, "snapshot": doc["snapshot"],
            "saml_role": doc["saml-role"], "runner_saml_role": doc.get("runner-saml-role"), "accounts": accounts,
            "records": _records(doc.get("records"), path.name),
            "deployment": _deployment(doc.get("deployment"), account_names, regions, path.name),
            "clusters": clusters, "gateways": gateways,
            "metrics": metrics,
            "api-audit": _api_audit(doc.get("api-audit"), metrics, path.name),
            "github": _github(doc.get("github"), path.name),
            "thresholds": _thresholds(doc.get("thresholds"), path.name),
            "boundary": _boundary(doc.get("boundary"), account_names, path.name),
            "manifests": manifests, "manifest-roots": manifest_roots, "rate-limit": rate_limit,
            "approved-registries": _registries(doc.get("approved-registries"), path.name),
            "network-probe-paths": _probe_paths(doc.get("network-probe-paths", {}), clusters, path.name),
            "node-images": _node_images(doc.get("node-images"), path.name),
            "image-pins": _image_pins(doc.get("image-pins", []), path.name),
            "procedures": _procedures(doc.get("procedures", []), path.name),
            "trail-log-groups": trails, "audit-log-groups": query_groups}


def _api_audit(block, metrics, filename):
    if block is None:
        return None
    fields = {"cluster", "namespace", "container", "correlation-seconds"}
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (not isinstance(block, dict) or block.keys() != fields or not metrics
            or block["cluster"] not in metrics["clusters"]
            or not all(_matches(block[key], label) for key in ("namespace", "container"))
            or type(block["correlation-seconds"]) is not int or not 1 <= block["correlation-seconds"] <= 3600):
        raise EnvironmentError_(f"{filename}: api-audit needs a metrics cluster, exact application labels and a correlation window")
    return block


def _records(block, filename):
    if block is None:
        return None
    required = {"repository", "registers"}
    if (not isinstance(block, dict) or not required <= block.keys() or block.keys() - (required | {"branch"})
            or not isinstance(block["repository"], str)
            or not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", block["repository"])
            or not isinstance(block["registers"], str)
            or not re.fullmatch(r"[a-z0-9_-]+(?:/[a-z0-9_-]+)*", block["registers"])):
        raise EnvironmentError_(f"{filename}: records needs a GitHub repository and a relative registers directory")
    branch = block.get("branch")
    if branch is not None and not isinstance(branch, str):
        raise EnvironmentError_(f"{filename}: records.branch must be a branch name or empty")
    return {**block, "branch": (branch or "").strip() or "main"}


def _matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _strings(values):
    return (isinstance(values, list) and all(isinstance(value, str) and value.strip() for value in values)
            and len(values) == len(set(values)))


def _relative_manifest_path(value):
    return (_matches(value, r"[^\x00\\*?\[\]]+") and
            all(part not in ("", ".", "..") for part in value.split("/")))


def _registries(block, filename):
    if block is None:
        return None
    fields = {"hosts", "ecr-account-parameter"}
    if (not isinstance(block, dict) or not fields <= block.keys() <= fields | {"ecr-account-file"}
            or not _strings(block["hosts"]) or not block["hosts"]
            or any(not _matches(host, r"[a-z0-9-]+(?:\.[a-z0-9-]+)+") for host in block["hosts"])
            or not _matches(block["ecr-account-parameter"], r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+")):
        raise EnvironmentError_(f"{filename}: approved-registries needs exact hosts and an ECR account parameter")
    if "ecr-account-file" in block and not _relative_manifest_path(block["ecr-account-file"]):
        raise EnvironmentError_(f"{filename}: approved-registries.ecr-account-file must be a relative file path")
    return block


def _probe_paths(block, clusters, filename):
    cluster_names = {cluster["name"] for cluster in clusters}
    if not isinstance(block, dict) or not block.keys() <= cluster_names:
        raise EnvironmentError_(f"{filename}: network-probe-paths must name declared clusters")
    name_pattern = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
    required = {"path", "source_namespace", "expected", "destination_sha256"}
    for rows in block.values():
        if not isinstance(rows, list):
            raise EnvironmentError_(f"{filename}: network probe paths must be a list per cluster")
        by_id = {}
        for row in rows:
            if (not isinstance(row, dict) or not required <= row.keys() <= required | {"control_path"}
                    or not _matches(row["path"], name_pattern)
                    or not _matches(row["source_namespace"], name_pattern)
                    or not _matches(row["destination_sha256"], r"[a-f0-9]{64}")
                    or row["expected"] not in ("allow", "deny")
                    or row["path"] in by_id):
                raise EnvironmentError_(f"{filename}: invalid or duplicate network probe path")
            by_id[row["path"]] = row
        for row in rows:
            control = row.get("control_path")
            if row["expected"] == "allow" and "control_path" not in row:
                continue
            peer = by_id.get(control) if isinstance(control, str) else None
            if (row["expected"] != "deny" or not peer or peer["expected"] != "allow"
                    or peer["source_namespace"] == row["source_namespace"]
                    or peer["destination_sha256"] != row["destination_sha256"]):
                raise EnvironmentError_(f"{filename}: a denied probe needs an allowed control to the same destination")
    return block


def _dotted_key(value):
    return _matches(value, r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")


def _regex(value):
    try:
        re.compile(value)
    except re.error:
        return False
    return True


def _node_images(block, filename):
    if block is None:
        return None
    fields = {"repository", "configuration", "pin-key", "owners"}
    if (not isinstance(block, dict) or block.keys() != fields
            or not _matches(block["repository"], REPOSITORY)
            or not _relative_manifest_path(block["configuration"]) or not _dotted_key(block["pin-key"])):
        raise EnvironmentError_(f"{filename}: node-images needs a repository, configuration path and pin key")
    owners = block["owners"]
    if (not isinstance(owners, dict) or not owners or owners.keys() - {"amazon", "aws-marketplace", "aws-backup"}
            or any(not _strings(names) or not names or any(
                not _matches(name, r"[A-Za-z0-9_.-]+\*?") for name in names) for names in owners.values())):
        raise EnvironmentError_(f"{filename}: node-images.owners needs public owner aliases and AMI name patterns")
    return block


def _image_pins(block, filename):
    fields = {"path", "key", "source-repository", "build-app", "build-context", "contract-context"}
    if not isinstance(block, list):
        raise EnvironmentError_(f"{filename}: image-pins must be a list")
    for row in block:
        if (not isinstance(row, dict) or row.keys() != fields or not _relative_manifest_path(row["path"])
                or not _dotted_key(row["key"]) or not _matches(row["source-repository"], REPOSITORY)
                or not _matches(row["build-app"], r"[a-z0-9]+(?:-[a-z0-9]+)*")
                or not _strings([row["build-context"], row["contract-context"]])
                or not all(_regex(row[key]) for key in ("build-context", "contract-context"))):
            raise EnvironmentError_(f"{filename}: image-pins needs a relative file, key, repository, exact app slug and context patterns")
    if len({(row["path"], row["key"]) for row in block}) != len(block):
        raise EnvironmentError_(f"{filename}: image-pins lists a key twice")
    return block


def _procedures(block, filename):
    if not isinstance(block, list):
        raise EnvironmentError_(f"{filename}: procedures must be a list")
    for row in block:
        if (not isinstance(row, dict) or row.keys() != {"path", "runbooks"}
                or not _matches(row["path"], r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.*?-]+)*")
                or {".", ".."}.intersection(row["path"].split("/"))
                or not _strings(row["runbooks"]) or not row["runbooks"]
                or any(not _relative_manifest_path(path) for path in row["runbooks"])):
            raise EnvironmentError_(f"{filename}: procedures needs a relative path pattern and runbooks")
    if len({row["path"] for row in block}) != len(block):
        raise EnvironmentError_(f"{filename}: procedures lists a path twice")
    return block


def _manifest_config(doc, filename):
    roots, entries = doc.get("manifest-roots", {}), doc.get("manifests", [])
    repo_pattern = r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+"
    if not isinstance(roots, dict):
        raise EnvironmentError_(f"{filename}: manifest-roots must map repositories to directory globs")
    for repo, patterns in roots.items():
        if (not _matches(repo, repo_pattern) or not patterns or not _strings(patterns) or
                any(not pattern.endswith("/*") or not _relative_manifest_path(pattern[:-2]) for pattern in patterns)):
            raise EnvironmentError_(f"{filename}: manifest-roots needs repositories and relative directory/* globs")
    if not isinstance(entries, list):
        raise EnvironmentError_(f"{filename}: manifests must be a list")
    required = {"repository", "chart", "name", "namespace", "values"}
    optional = {"ui", "values-inline"}
    for entry in entries:
        if not isinstance(entry, dict) or not required <= entry.keys() <= required | optional:
            raise EnvironmentError_(f"{filename}: manifests entry has missing or unknown fields")
        for field, limit in (("name", 53), ("namespace", 63)):
            if not _matches(entry[field], r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?") or len(entry[field]) > limit:
                raise EnvironmentError_(f"{filename}: manifests.{field} needs a DNS label")
        repo, values = entry["repository"], entry["values"]
        if (not _matches(repo, repo_pattern) or repo not in roots or not _relative_manifest_path(entry["chart"]) or
                not _strings(values) or any(not _relative_manifest_path(path) for path in values)):
            raise EnvironmentError_(f"{filename}: manifests needs declared repositories and relative chart and values paths")
        if entry.get("ui") not in (None, "argocd", "grafana") or not isinstance(entry.get("values-inline", {}), dict):
            raise EnvironmentError_(f"{filename}: manifests needs a supported UI and a mapping of inline values")
    return entries, roots


def _sources(sources, kind, log_key, accounts, regions, filename):
    label = f"{filename}: {kind}"
    if not isinstance(sources, list):
        raise EnvironmentError_(f"{label} must be a list")
    required = {"name", "account", "region", log_key}
    optional = set()
    if kind == "gateways":
        required.update({"stage", "authentication"})
        optional.update({"telemetry-write-routes", "telemetry-tenant-header", "cluster-deletion-route"})
    seen = set()
    for row in sources:
        if not isinstance(row, dict) or not required <= row.keys() <= required | optional:
            raise EnvironmentError_(f"{label} entries need {', '.join(sorted(required))}")
        if not _matches(row["name"], r"[A-Za-z0-9_-]+") or row["account"] not in accounts:
            raise EnvironmentError_(f"{label} entries need a name and declared account")
        if row["region"] not in regions or not _matches(row["region"], r"[a-z]{2}(?:-[a-z]+)+-[0-9]+"):
            raise EnvironmentError_(f"{label} entries need a declared AWS region")
        if not _matches(row[log_key], r"[A-Za-z0-9./_#-]{1,512}"):
            raise EnvironmentError_(f"{label}.{log_key} must be an exact log-group name")
        key = row["name"]
        if kind == "gateways":
            if not _matches(row["stage"], r"[A-Za-z0-9_-]{1,128}") or row["authentication"] not in ("aws-iam", "none"):
                raise EnvironmentError_(f"{label} entries need a stage and authentication (aws-iam or none)")
            routes = row.get("telemetry-write-routes", [])
            if not _strings(routes) or any(not route.startswith("/") for route in routes):
                raise EnvironmentError_(f"{label}.telemetry-write-routes must list unique paths starting with /")
            if (routes or "telemetry-tenant-header" in row) and not _matches(
                row.get("telemetry-tenant-header"), r"[A-Za-z0-9!#$%&'*+.^_`|~-]+"
            ):
                raise EnvironmentError_(f"{label}.telemetry-tenant-header must name a valid HTTP header")
            if "cluster-deletion-route" in row and not _matches(
                row["cluster-deletion-route"], r"(?:/[A-Za-z0-9_-]+)+/\{[A-Za-z][A-Za-z0-9_-]*\}"
            ):
                raise EnvironmentError_(f"{label}.cluster-deletion-route must end in a single route parameter")
            key = row["name"], row["account"], row["region"], row["stage"]
        if key in seen:
            raise EnvironmentError_(f"{label} lists a source twice")
        seen.add(key)
    return sources


def _trail_log_groups(trails, accounts, regions, filename):
    if not isinstance(trails, list):
        raise EnvironmentError_(f"{filename}: trail-log-groups must be a list")
    for row in trails:
        if (not isinstance(row, dict) or row.keys() != {"account", "region", "log-group"}
                or row["account"] not in accounts or row["region"] not in regions
                or not _matches(row["log-group"], r"[A-Za-z0-9./_#-]{1,512}")):
            raise EnvironmentError_(f"{filename}: trail-log-groups needs a declared account and region and an exact name")
    return trails


def _log_query_groups(clusters, gateways, trails, filename):
    groups = {}
    for sources, field in ((clusters, "audit-log-group"), (gateways, "access-log-group"), (trails, "log-group")):
        for entry in sources:
            names = groups.setdefault(entry["account"], {}).setdefault(entry["region"], [])
            if entry[field] in names:
                raise EnvironmentError_(f"{filename}: {entry['account']}.{entry['region']} lists a log group twice")
            names.append(entry[field])
    return groups


def _metrics(block, accounts, clusters, filename):
    if block is None:
        return None
    if (not isinstance(block, dict) or block.keys() != {"account", "clusters"}
            or block["account"] not in accounts or not block["clusters"] or not _strings(block["clusters"])
            or not set(block["clusters"]) <= {cluster["name"] for cluster in clusters}):
        raise EnvironmentError_(f"{filename}: metrics needs a declared account and cluster names")
    return block


def _github(block, filename):
    if block is None:
        return {}
    required = {"dependency-bots", "automation-authors", "merge-gate-context", "required-contexts", "prow-labeler-login",
                "prow-config-repository", "prow-config-directory"}
    if (not isinstance(block, dict) or block.keys() != required
            or not _strings(block["dependency-bots"]) or not _strings(block["automation-authors"])
            or not _strings([block["merge-gate-context"]])
            or not isinstance(block["required-contexts"], dict)):
        raise EnvironmentError_(f"{filename}: github needs bot names, a merge gate context and repository contexts")
    if not _matches(block["prow-labeler-login"], r"[A-Za-z0-9_-]+(?:\[bot\])?"):
        raise EnvironmentError_(f"{filename}: github.prow-labeler-login must be a GitHub login")
    directory = block["prow-config-directory"]
    if (not _matches(block["prow-config-repository"], r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+")
            or not _matches(directory, r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*")
            or {".", ".."}.intersection(directory.split("/"))):
        raise EnvironmentError_(f"{filename}: github needs a Prow configuration repository and relative directory")
    for repository, contexts in block["required-contexts"].items():
        if not _matches(repository, r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+") or not _strings(contexts):
            raise EnvironmentError_(f"{filename}: github.required-contexts must map owner/name to context names")
    return block


def _thresholds(block, filename):
    if block is None:
        return {}
    minutes_and_counts = {"privileged-session-seconds", "deployment-lag-minutes", "app-unhealthy-minutes",
                          "dependency-pr-max-weekdays", "insight-warning-days", "insight-max-age-hours"}
    required = minutes_and_counts | {"best-practices-fail-severities"}
    extra_counts = {"leftover-grace-hours", "node-max-age-days", "teardown-max-hours", "missed-run-days",
                    "alarm-insufficient-data-hours", "network-probe-max-gap-seconds"}
    extra = extra_counts | {"vulnerability-days", "finding-deadline-days", "exploitability-epss-threshold",
                            "finding-route-min-severity"}
    if not isinstance(block, dict) or not required <= block.keys() <= required | extra:
        raise EnvironmentError_(f"{filename}: thresholds must define the expected limits")
    for key in minutes_and_counts | (extra_counts & block.keys()):
        if type(block[key]) is not int or block[key] <= 0:
            raise EnvironmentError_(f"{filename}: thresholds.{key} must be a positive whole number")
    security_hub_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
    severities = block["best-practices-fail-severities"]
    if not severities or not _strings(severities) or not set(severities) <= security_hub_severities:
        raise EnvironmentError_(f"{filename}: thresholds.best-practices-fail-severities must list Security Hub severities")
    if block.get("finding-route-min-severity", "low") not in {"low", "medium", "high", "critical"}:
        raise EnvironmentError_(f"{filename}: thresholds.finding-route-min-severity must be low, medium, high or critical")
    if "finding-deadline-days" in block:
        _positive_days(block["finding-deadline-days"], {"violation", "incomplete"}, "finding-deadline-days", filename)
    if "exploitability-epss-threshold" in block:
        epss = block["exploitability-epss-threshold"]
        if type(epss) not in (int, float) or not 0 < epss <= 1:
            raise EnvironmentError_(f"{filename}: thresholds.exploitability-epss-threshold must be above zero and at most one")
    if "vulnerability-days" in block:
        deadlines = block["vulnerability-days"]
        if not isinstance(deadlines, dict) or deadlines.keys() != {"critical", "high", "medium", "low"}:
            raise EnvironmentError_(f"{filename}: thresholds.vulnerability-days must define all four impacts")
        for days in deadlines.values():
            _positive_days(days, {"internet-exploitable", "exploitable", "not-exploitable"}, "vulnerability-days", filename)
    return block


def _positive_days(value, keys, label, filename):
    if (not isinstance(value, dict) or value.keys() != keys
            or any(type(days) is not int or days <= 0 for days in value.values())):
        raise EnvironmentError_(f"{filename}: thresholds.{label} needs positive whole days for {', '.join(sorted(keys))}")


def _boundary(block, accounts, filename):
    if block is None:
        return None
    if not isinstance(block, dict) or block.keys() != {"inventory-account"} or block["inventory-account"] not in accounts:
        raise EnvironmentError_(f"{filename}: boundary.inventory-account must name a declared account")
    return block


def _deployment(block, account_names: list, regions: list, filename: str):
    """The validated deployment block, or None when the environment has none."""
    if block is None:
        return None
    if not isinstance(block, dict):
        raise EnvironmentError_(f"{filename}: deployment must be a mapping")
    repository, branch = block.get("repository"), block.get("branch")
    if not isinstance(repository, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise EnvironmentError_(f"{filename}: deployment.repository must be owner/name")
    if branch is not None and not (isinstance(branch, str) and re.fullmatch(r"[A-Za-z0-9_./-]+", branch)):
        raise EnvironmentError_(f"{filename}: deployment.branch must be a branch name or null")
    pipelines = []
    for p in block.get("pipelines") or []:
        pname, account = (p or {}).get("name"), (p or {}).get("account")
        if not isinstance(pname, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", pname):
            raise EnvironmentError_(f"{filename}: every deployment pipeline needs a name")
        if account not in account_names:
            raise EnvironmentError_(f"{filename}: pipeline {pname!r} names account {account!r}, which this environment does not list")
        pipeline = {"name": pname, "account": account}
        if "region" in p:
            if p["region"] not in regions:
                raise EnvironmentError_(f"{filename}: pipeline {pname!r} needs a declared region")
            pipeline["region"] = p["region"]
        pipelines.append(pipeline)
    if not pipelines:
        raise EnvironmentError_(f"{filename}: deployment needs at least one pipeline")
    if len({p["name"] for p in pipelines}) != len(pipelines):
        raise EnvironmentError_(f"{filename}: a deployment pipeline is listed twice")
    return {"repository": repository, "branch": branch, "pipelines": pipelines}


def deployment(name: str = None, environ: dict = None, env_dir: Path = ENV_DIR) -> dict:
    """The deployment block of an environment; an environment without one is an error,
    never a guess."""
    env = load(name, environ, env_dir)
    if env["deployment"] is None:
        raise EnvironmentError_(f"environment {env['name']!r} has no deployment block in environments/")
    return env["deployment"]


def cluster_names(name: str = None, environ: dict = None, env_dir: Path = ENV_DIR) -> list:
    """Logical names of the clusters of an environment (empty if none are configured)."""
    return [cluster["name"] for cluster in load(name, environ, env_dir)["clusters"]]


def pipeline_names(name: str = None, environ: dict = None, env_dir: Path = ENV_DIR) -> list:
    """Logical names of the deployment pipelines of an environment (empty if it has none)."""
    dep = load(name, environ, env_dir)["deployment"]
    return [p["name"] for p in dep["pipelines"]] if dep else []


def account_names(name: str = None, environ: dict = None, env_dir: Path = ENV_DIR) -> list:
    """Logical account names of an environment: what checks must reach (never IDs)."""
    return [a["name"] for a in load(name, environ, env_dir)["accounts"]]


def main() -> None:
    flags = {a for a in sys.argv[1:] if a.startswith("--")}
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    env_name = args[0] if args else None
    simple = {
        "--regions": lambda: ",".join(load(env_name)["regions"]),
        "--accounts": lambda: "\n".join(a["name"] for a in load(env_name)["accounts"]),
        "--pipelines": lambda: "\n".join(pipeline_names(env_name)),
        "--deployment": lambda: json.dumps(deployment(env_name)),
        "--clusters": lambda: "\n".join(cluster_names(env_name)),
    }
    if unknown := flags - simple.keys():
        sys.exit(f"ERROR: unknown environment option {', '.join(sorted(unknown))}")
    for flag, fn in simple.items():
        if flag in flags:
            try:
                print(fn())
            except EnvironmentError_ as e:
                sys.exit(f"ERROR: {e}")
            return
    import aws_access
    try:
        env = load(args[0] if args else None)
        status = aws_access.describe(env)
    except (EnvironmentError_, aws_access.AccessError) as e:
        sys.exit(f"ERROR: {e}")
    print(f"environment: {env['name']}  regions: {', '.join(env['regions'])}")
    print(f"  account snapshot: {status['snapshot']}")
    for a in env["accounts"]:
        print(f"  {a['name']:<20} {'resolvable' if status['resolved'].get(a['name']) else 'NOT FOUND in snapshot'}")
    if env["deployment"]:
        print(f"  deployment pipelines: {', '.join(p['name'] for p in env['deployment']['pipelines'])}")
    else:
        print("  deployment pipelines: none configured")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()


def _gateway_target(definition):
    # Keep regions and stages distinct even when they deploy the same API name.
    return "/".join(definition[field] for field in ("account", "region", "name", "stage"))


def gateway(env, target):
    for definition in env["gateways"]:
        if _gateway_target(definition) == target:
            return definition
    raise EnvironmentError_(f"unknown gateway target {target!r}")


def rate_limit_gateway(env):
    settings = env["rate-limit"]
    definitions = [definition for definition in env["gateways"]
                   if (definition["account"], definition["name"]) == (settings.get("account"), settings.get("gateway"))]
    if len(definitions) != 1:
        raise EnvironmentError_("rate-limit needs one declared gateway in its configured account")
    return definitions[0]


def targets(env, kind, account=None, *, repositories=None, account_from=None, gateway_scope=None):
    dep = env.get("deployment") or {}
    if account_from:
        source = env.get(account_from)
        if not source:
            return []
        account = source["inventory-account"] if account_from == "boundary" else source.get("account")
        if not any(a["name"] == account for a in env["accounts"]):
            raise EnvironmentError_(f"{env['name']}: {account_from} must name a declared account")
    if kind == "repos":
        if repositories == "deployment":
            return [{"name": dep["repository"], "account": None, "branch": dep.get("branch")}] if dep else []
        if repositories == "manifests":
            names = dict.fromkeys(env.get("manifest-roots", {}))
            names.update(dict.fromkeys(entry["repository"] for entry in env.get("manifests", [])))
            return [{"name": name, "account": None} for name in names]
        repos = {name: {"name": name, "account": None} for name in env["repos"]}
        records = env.get("records")
        if records:
            name = records["repository"]
            repos[name] = {"name": name, "account": None, "branch": records["branch"]}
        return list(repos.values())
    if kind == "accounts":
        return [{"name": a["name"], "account": a["name"]} for a in env["accounts"]
                if account is None or a["name"] == account]
    if kind == "pipelines":
        return dep.get("pipelines", [])
    if kind == "clusters":
        if account is not None and not any(a["name"] == account for a in env["accounts"]):
            raise EnvironmentError_(f"{env['name']}: unknown cluster target account override {account!r}")
        return [{"name": cluster["name"], "account": account or cluster["account"], "region": cluster["region"]}
                for cluster in env.get("clusters", [])
                if account_from != "metrics" or cluster["name"] in env["metrics"]["clusters"]]
    if kind == "gateways":
        definitions = env.get("gateways", [])
        if gateway_scope == "telemetry":
            definitions = [entry for entry in definitions if entry.get("telemetry-write-routes")]
        if gateway_scope == "rate-limit":
            definitions = [rate_limit_gateway(env)] if env.get("rate-limit") else []
        if gateway_scope == "cluster-api":
            definitions = [entry for entry in definitions if entry.get("cluster-deletion-route")]
        return [{"name": _gateway_target(entry), "account": entry["account"], "region": entry["region"]}
                for entry in definitions if account is None or entry["account"] == account]
    raise ValueError(f"unknown target type: {kind}")
