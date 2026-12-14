"""Render pinned Helm charts locally and keep their policy evidence."""

import configparser
import subprocess
from pathlib import Path

import yaml

from collectors.runtime import CollectionError

WORKLOADS = {"Deployment", "DaemonSet", "StatefulSet", "Job", "CronJob", "Pod"}
TEST_HOOKS = {"test", "test-success", "test-failure"}
UI_ROWS = {"argocd": "delivery_ui", "grafana": "dashboard_ui"}


class ManifestLoader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    """Accept the equals scalar emitted in rendered metric relabeling rules."""


ManifestLoader.add_constructor("tag:yaml.org,2002:value", ManifestLoader.construct_scalar)


def local_file(root, name):
    relative = Path(name)
    path = (root / relative).resolve()
    if relative.is_absolute() or not path.is_relative_to(root.resolve()) or not path.is_file():
        raise CollectionError("missing or out-of-tree Helm input")
    return path


def helm_documents(root, entry):
    chart = local_file(root, Path(entry["chart"]) / "Chart.yaml").parent
    values = [local_file(root, name) for name in entry["values"]]
    command = ["helm", "template", entry["name"], str(chart), "--namespace", entry["namespace"]]
    for path in values:
        command.extend(["--values", str(path)])
    inline_values = entry.get("values-inline", {})
    if not isinstance(inline_values, dict):
        raise CollectionError("inline Helm values must be a mapping")
    if inline_values:
        command.extend(["--values", "-"])
    try:
        output = subprocess.run(command, cwd=root, input=yaml.safe_dump(inline_values) if inline_values else None,
                                capture_output=True, text=True, timeout=90, check=True)
        documents = [document for document in yaml.load_all(output.stdout, Loader=ManifestLoader)
                     if document is not None]
    except (OSError, subprocess.SubprocessError, yaml.YAMLError):
        raise CollectionError(f"could not render chart {entry['chart']}") from None
    return documents


def containers(spec):
    for field in ("containers", "initContainers", "ephemeralContainers"):
        for container in spec.get(field, []):
            security = container.get("securityContext") or {}
            yield {"name": container["name"], "privileged": security.get("privileged", False),
                   "allow_privilege_escalation": security.get("allowPrivilegeEscalation"),
                   "run_as_non_root": security.get("runAsNonRoot"),
                   "capabilities_added": (security.get("capabilities") or {}).get("add", [])}


def workload(document, identity):
    kind, spec = document["kind"], document["spec"]
    if kind == "CronJob":
        spec = spec["jobTemplate"]["spec"]
    if kind != "Pod":
        spec = spec["template"]["spec"]
    return {**identity, "containers": list(containers(spec)),
            "run_as_non_root": (spec.get("securityContext") or {}).get("runAsNonRoot"),
            "host_namespaces": {name: spec.get(key, False) for name, key in (
                ("network", "hostNetwork"), ("pid", "hostPID"), ("ipc", "hostIPC"))},
            "host_paths": [volume["name"] for volume in spec.get("volumes", []) if "hostPath" in volume]}


def role(document, identity):
    return {**identity, "rules": [
        {key: rule.get(key, []) for key in ("apiGroups", "resources", "verbs", "nonResourceURLs")}
        for rule in document.get("rules") or []]}


def grafana(data, identity):
    ini = configparser.ConfigParser(interpolation=None)
    try:
        ini.read_string(data["grafana.ini"])
        return {**identity, "anonymous_enabled": ini.getboolean("auth.anonymous", "enabled", fallback=False),
                "anonymous_role": ini.get("auth.anonymous", "org_role", fallback="Viewer"),
                "login_form_disabled": ini.getboolean("auth", "disable_login_form", fallback=False)}
    except (ValueError, configparser.Error):
        raise CollectionError("invalid Grafana authentication configuration") from None


def chart_reference(entry):
    values = ", ".join(entry["values"])
    return f"{entry['chart']} [{values}]" if values else entry["chart"]


def manifest_objects(documents):
    for document in documents:
        if document["kind"] == "List":
            yield from manifest_objects(document["items"])
        else:
            yield document


def document_rows(documents, entry):
    rows = {"workloads": [], "roles": [], "delivery_ui": [], "dashboard_ui": []}
    skipped_hooks = 0
    maps = {}
    chart = chart_reference(entry)
    for document in manifest_objects(documents):
        kind = document["kind"]
        if kind not in WORKLOADS | {"Role", "ClusterRole", "ConfigMap"}:
            continue
        metadata = document["metadata"]
        hooks = (metadata.get("annotations") or {}).get("helm.sh/hook", "")
        if TEST_HOOKS.intersection(hook.strip() for hook in hooks.split(",")):
            skipped_hooks += 1
            continue
        namespace = "-" if kind == "ClusterRole" else metadata.get("namespace", entry["namespace"])
        name = metadata["name"]
        identity = {"chart": chart, "subject": f"{kind}/{namespace}/{name}"}
        if kind in WORKLOADS:
            rows["workloads"].append(workload(document, identity))
        elif kind in {"Role", "ClusterRole"}:
            rows["roles"].append(role(document, identity))
        elif kind == "ConfigMap":
            data = document.get("data") or {}
            if name in {"argocd-cm", "argocd-rbac-cm"}:
                maps.setdefault(namespace, {})[name] = (identity, data)
            if "grafana.ini" in data:
                rows["dashboard_ui"].append(grafana(data, identity))
    for configurations in maps.values():
        if "argocd-cm" not in configurations:
            continue
        identity, data = configurations["argocd-cm"]
        _, rbac = configurations.get("argocd-rbac-cm", ({}, {}))
        enabled = {"true": True, "false": False}[data.get("admin.enabled", "true").lower()]
        rows["delivery_ui"].append({**identity, "admin_enabled": enabled,
                                    "default_role": rbac.get("policy.default", "")})
    return rows, skipped_hooks


def observations(root, entries, roots):
    evidence = {"workloads": [], "roles": [], "delivery_ui": [], "dashboard_ui": []}
    skipped = 0
    renders = []
    discovery = [{"root": pattern, "charts": sorted(path.relative_to(root).as_posix()
                  for path in root.glob(pattern) if path.is_dir())} for pattern in roots]
    for entry in entries:
        rows, hooks = document_rows(helm_documents(root, entry), entry)
        for key in evidence:
            evidence[key].extend(rows[key])
        skipped += hooks
        ui = entry.get("ui")
        ui_count = len(rows[UI_ROWS[ui]]) if ui else 0
        renders.append({"chart": entry["chart"], "reference": chart_reference(entry), "ui": ui, "ui_count": ui_count})
    return {**evidence, "discovery": discovery, "renders": renders, "skipped_test_hooks": skipped}
