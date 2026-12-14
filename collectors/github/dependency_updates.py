"""Read dependency manifest presence and the open update queue from GitHub."""
import json
import re
import subprocess
from datetime import timedelta
from pathlib import PurePosixPath
from urllib.parse import urlencode

import json5
import yaml
from jsonschema import ValidationError, validate

from collectors.github.commits import SHA_RE
from collectors.github.github import PAGE_SIZE, content_text
from collectors.runtime import CollectionError
from lib.day_window import parse_time, utc_iso

MANIFESTS = {
    "gomod": r"go\.mod", "npm": r"package\.json", "pip": r"requirements.*\.txt",
    "docker": r"(?:Dockerfile|Containerfile)(?:\..+)?", "helm": r"Chart\.yaml",
}
RENOVATE_MANAGERS = {"gomod": "gomod", "npm": "npm", "pip": "pip_requirements", "docker": "dockerfile",
                     "helm": "helmv3", "terraform": "terraform"}
UPDATER_PATHS = {
    "dependabot": (".github/dependabot.yml", ".github/dependabot.yaml"),
    "renovate": ("renovate.json", "renovate.json5", ".github/renovate.json", ".github/renovate.json5",
                 ".gitlab/renovate.json", ".gitlab/renovate.json5", ".renovaterc", ".renovaterc.json", ".renovaterc.json5"),
}
UPDATER_SCHEMAS = {
    "dependabot": {"type": "object", "required": ["version", "updates"], "properties": {
        "version": {"const": 2}, "updates": {"type": "array", "items": {
            "type": "object", "required": ["package-ecosystem"],
            "properties": {"package-ecosystem": {"type": "string", "pattern": r"\S"}},
        }},
    }},
    "renovate": {"type": "object", "properties": {
        "enabled": {"type": "boolean"},
        "enabledManagers": {"type": "array", "items": {"type": "string", "pattern": r"\S"}},
    }},
}
MAX_SEARCH_RESULTS = 1000


def _terraform_providers(text, path):
    try:
        result = subprocess.run(["conftest", "parse", "--parser", "hcl2", "-"], input=text,
                                capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CollectionError(f"could not parse Terraform manifest {path}") from error
    if result.returncode:
        raise CollectionError(f"could not parse Terraform manifest {path}")
    config = json.loads(result.stdout)
    return bool(config.get("provider")) or any(row.get("required_providers") for row in config.get("terraform", []))


def repository_files(gh, repo, revision):
    """Read the complete blob inventory for the pinned commit."""
    base = f"repos/{repo}"
    commit = gh.api(f"{base}/git/commits/{revision}")
    sha = commit["tree"]["sha"]
    if commit["sha"] != revision or not SHA_RE.fullmatch(sha):
        raise CollectionError("invalid tree for the pinned commit")
    data = gh.api(f"{base}/git/trees/{sha}?recursive=1")
    if data["truncated"]:
        raise CollectionError("the recursive dependency tree was truncated")
    return {row["path"]: row for row in data["tree"] if row["type"] == "blob"}


def manifest_inventory(gh, repo, files):
    """Return an example manifest for each ecosystem present in the complete tree."""
    manifests = {}
    for path in sorted(files):
        name = PurePosixPath(path).name
        for ecosystem, pattern in MANIFESTS.items():
            if re.fullmatch(pattern, name):
                manifests.setdefault(ecosystem, path)
    terraform = sorted((path for path in files if path.endswith(".tf")),
                       key=lambda path: (PurePosixPath(path).name not in {"providers.tf", "versions.tf"}, path))
    for path in terraform:
        blob = files[path]["sha"]
        if not SHA_RE.fullmatch(blob):
            raise CollectionError("the Terraform blob identifier is invalid")
        text = content_text(gh, f"repos/{repo}/git/blobs/{blob}")
        if text is None:
            raise CollectionError(f"the Terraform manifest {path} could not be read")
        if _terraform_providers(text, path):
            manifests["terraform"] = path
            break
    return [{"ecosystem": name, "path": manifests[name]} for name in sorted(manifests)]


def configured_updaters(gh, repo, revision, files):
    configured = []
    for name, paths in UPDATER_PATHS.items():
        path = next((candidate for candidate in paths if candidate in files), None)
        if path is None:
            continue
        text = content_text(gh, f"repos/{repo}/contents/{path}?ref={revision}")
        if text is None:
            raise CollectionError(f"updater configuration at {path} could not be read")
        parser = yaml.safe_load if name == "dependabot" else _renovate_parser(path)
        try:
            config = parser(text)
        except (ValueError, yaml.YAMLError) as error:
            raise CollectionError(f"could not parse updater configuration {path}") from error
        try:
            validate(config, UPDATER_SCHEMAS[name])
        except ValidationError as error:
            raise CollectionError(f"updater configuration at {path} violates its schema at {error.json_path}") from None
        if name == "dependabot":
            ecosystems = {row["package-ecosystem"] for row in config["updates"]} & RENOVATE_MANAGERS.keys()
        elif config.get("enabled", True):
            managers = set(config.get("enabledManagers", RENOVATE_MANAGERS.values()))
            ecosystems = {ecosystem for ecosystem, manager in RENOVATE_MANAGERS.items() if manager in managers}
        else:
            ecosystems = set()
        if ecosystems:
            configured.append({"name": name, "ecosystems": sorted(ecosystems)})
    return configured


def _renovate_parser(path):
    return json5.loads if path.endswith(".json5") or path == ".renovaterc" else json.loads


def open_weekdays(created, now):
    """Whole elapsed weekdays measured in UTC, excluding Saturdays and Sundays."""
    days = max(0, (now - created) // timedelta(days=1))
    weeks, remaining = divmod(days, 7)
    return weeks * 5 + sum((created.weekday() + offset) % 7 < 5 for offset in range(1, remaining + 1))


def open_updates(gh, repo, branch, bots, now):
    """Search the branch's open PR queue and normalize the recognized updater proposals."""
    search = f"repo:{repo} is:pr is:open base:{branch}"
    seen, updates, total = set(), [], None
    for page in range(1, MAX_SEARCH_RESULTS // PAGE_SIZE + 1):
        params = urlencode({"q": search, "sort": "created", "order": "asc", "per_page": PAGE_SIZE, "page": page})
        data = gh.api(f"search/issues?{params}")
        count, items = data["total_count"], data["items"]
        if data["incomplete_results"] or count > MAX_SEARCH_RESULTS:
            raise CollectionError("the open pull request search was incomplete")
        if (total is not None and count != total) or len(items) != min(PAGE_SIZE, count - len(seen)):
            raise CollectionError("the open pull request search changed during collection")
        total = count
        for row in items:
            number = row["number"]
            if number in seen:
                raise CollectionError("the open pull request search returned a duplicate")
            seen.add(number)
            if row["user"] is None:
                continue
            author = row["user"]["login"].casefold().removesuffix("[bot]")
            if author in bots:
                created = parse_time(row["created_at"])
                updates.append({"number": number, "author": author, "created_at": utc_iso(created),
                                "open_weekdays": open_weekdays(created, now)})
        if len(seen) == total:
            return updates
    raise CollectionError("the open pull request search exceeded its result limit")
