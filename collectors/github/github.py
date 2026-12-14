"""Read normalized GitHub review, branch and merge-time status facts."""
import base64
import os
import re
from urllib.parse import quote, urlencode

import yaml

from collectors.github.commits import GhError, SHA_RE, branch_sha, default_branch
from collectors.runtime import CollectionError
from lib.day_window import parse_time

PAGE_SIZE = 100
MAX_PAGES = 20
MAX_FIRST_PARENT_COMMITS = 1000
APPROVAL_LABELS = {"lgtm", "approved"}
LGTM_COMMAND = re.compile(r"^/lgtm(?:[ \t]+(cancel))?[ \t]*\r?$", re.MULTILINE)


class HistoryLimit(CollectionError):
    """The available listing could not establish complete coverage."""


def pages(gh, path, query=None, *, rows_key=None):
    """Read a bounded listing. Raise after yielding the available rows at the cap."""
    for page in range(1, MAX_PAGES + 1):
        options = urlencode({**(query or {}), "per_page": PAGE_SIZE, "page": page})
        response = gh.api(f"{path}?{options}")
        rows = response[rows_key] if rows_key else response
        yield from rows
        if len(rows) < PAGE_SIZE:
            return
    raise HistoryLimit(f"pagination limit reached for {path}")


def assessed_branch(gh, repo):
    return os.environ.get("RSC_BASE_REF") or default_branch(gh, repo)


def first_parent_changes(gh, repo, branch, start, end):
    """Read changes back to the first PR with a trusted merge time before the window."""
    start, end = parse_time(start), parse_time(end)
    sha = branch_sha(gh, repo, branch)
    direct, pulls, incomplete, child = [], [], [], None
    for _ in range(MAX_FIRST_PARENT_COMMITS):
        row = gh.api(f"repos/{repo}/commits/{sha}")
        if row["sha"] != sha:
            raise CollectionError("commit response does not match the first-parent revision")
        committed = parse_time(row["commit"]["committer"]["date"])
        if child and child[1] < committed:
            incomplete.append(f"commit {child[0]} has a committer date older than its first parent {sha}")
        try:
            pull = pull_for_commit(gh, repo, sha, branch=branch)
        except HistoryLimit:
            incomplete.append(f"pull requests associated with {sha} exceeded the page limit")
        else:
            if pull is not None:
                merged = parse_time(pull["merged_at"])
                if merged < start:
                    break
                if merged < end:
                    pulls.append(pull)
                    if committed > end:
                        incomplete.append(f"commit {sha} has a committer date newer than the window end")
            elif start <= committed < end:
                direct.append(sha)
        parents = row["parents"]
        if not parents:
            break
        child = (sha, committed)
        sha = parents[0]["sha"]
        if not SHA_RE.fullmatch(sha):
            raise CollectionError("invalid first-parent revision")
    else:
        incomplete.append("first-parent history reached the commit limit")
    return direct, pulls, incomplete


def pull_for_commit(gh, repo, sha, *, branch=None):
    """Resolve the merged PR whose recorded merge commit is this exact SHA."""
    base = f"repos/{repo}"
    candidates = [row for row in pages(gh, f"{base}/commits/{sha}/pulls")
                  if row["merge_commit_sha"] == sha and row["merged_at"]
                  and (branch is None or row["base"]["ref"] == branch)]
    if not candidates:
        return None
    if len(candidates) != 1:
        raise CollectionError("more than one merged pull request claims the same branch commit")
    pull = gh.api(f"{base}/pulls/{candidates[0]['number']}")
    if pull["merge_commit_sha"] != sha or not pull["merged_at"] or pull["base"]["ref"] != candidates[0]["base"]["ref"]:
        raise CollectionError("pull request details do not match the merged commit")
    return pull


def _branch_rules(gh, repo, branch):
    base, ref = f"repos/{repo}", quote(branch, safe="")
    try:
        classic = gh.api(f"{base}/branches/{ref}/protection")
    except GhError as error:
        # GitHub distinguishes absence from permission errors in this response.
        if "Branch not protected" not in str(error) or "HTTP 404" not in str(error):
            raise
        classic = None
    return classic, list(pages(gh, f"{base}/rules/branches/{ref}"))


def _context_names(classic, rules):
    checks = (classic or {}).get("required_status_checks") or {}
    contexts = set(checks.get("contexts", []))
    contexts.update(check["context"] for check in checks.get("checks", []))
    contexts.update(check["context"] for rule in rules if rule["type"] == "required_status_checks"
                    for check in rule["parameters"]["required_status_checks"])
    return sorted(contexts)


def required_contexts(gh, repo, branch):
    """Return required status contexts from classic protection and active rulesets."""
    return _context_names(*_branch_rules(gh, repo, branch))


def _enabled(classic, setting, default=False):
    return (classic.get(setting) or {}).get("enabled", default)


def protection(gh, repo, branch):
    """Normalize active branch restrictions, including the ruleset bypass lists."""
    classic, rules = _branch_rules(gh, repo, branch)
    pull_counts = [rule["parameters"]["required_approving_review_count"]
                   for rule in rules if rule["type"] == "pull_request"]
    classic_reviews = ((classic or {}).get("required_pull_request_reviews") or {}).get("required_approving_review_count", 0)
    actors = []
    for ruleset in sorted({rule["ruleset_id"] for rule in rules}):
        detail = gh.api(f"repos/{repo}/rulesets/{ruleset}?includes_parents=true")
        if "bypass_actors" not in detail:
            raise CollectionError(f"cannot read bypass actors for branch ruleset {ruleset}")
        actors.extend({"ruleset": ruleset, "type": row["actor_type"], "id": row["actor_id"], "mode": row["bypass_mode"]}
                      for row in detail["bypass_actors"])
    return {"protected": classic is not None or bool(rules),
            "required_contexts": _context_names(classic, rules),
            "github_required_reviews": max([classic_reviews, *pull_counts]),
            "force_push_allowed": (classic is None or _enabled(classic, "allow_force_pushes", default=True))
            and not any(rule["type"] == "non_fast_forward" for rule in rules),
            "applies_to_admins": _enabled(classic, "enforce_admins") if classic is not None else bool(rules),
            "bypass_actors": actors}


def content_text(gh, path):
    """Read a file from a Contents or Git Blobs endpoint. Return None on an absent path."""
    try:
        row = gh.api(path)
    except GhError as error:
        if "HTTP 404" not in str(error):
            raise
        return None
    if row.get("type", "file") != "file" or row["encoding"] != "base64":
        raise CollectionError(f"expected base64 file content from {path}")
    return base64.b64decode("".join(row["content"].split()), validate=True).decode("utf-8")


def tide_gate(gh, repo, branch, *, source, directory):
    """Check whether every applicable Tide query requires the two approval labels."""
    org = repo.split("/", 1)[0]
    applicable = []
    for scope in (repo, org):
        path = quote(f"{directory}/{scope}/_prowconfig.yaml")
        text = content_text(gh, f"repos/{source}/contents/{path}")
        if text is None:
            continue
        try:
            config = yaml.safe_load(text) or {}
        except yaml.YAMLError as error:
            raise CollectionError("invalid Tide configuration YAML") from error
        for query in (config.get("tide") or {}).get("queries") or []:
            in_scope = repo in (query.get("repos") or []) or org in (query.get("orgs") or [])
            included = query.get("includedBranches")
            if (in_scope and repo not in (query.get("excludedRepos") or [])
                    and (included is None or branch in included) and branch not in (query.get("excludedBranches") or [])):
                applicable.append(query)
    return bool(applicable) and all(APPROVAL_LABELS <= set(query.get("labels") or []) for query in applicable)


def _prow_reviewers(comments, reviews, merged):
    commands = []
    for rows, field in ((comments, "created_at"), (reviews, "submitted_at")):
        for row in rows:
            user, timestamp = row["user"], row.get(field)
            if not user or user["type"] != "User" or not timestamp:
                continue
            when = parse_time(timestamp)
            if when >= merged or (row.get("updated_at") and parse_time(row["updated_at"]) >= merged):
                continue
            for cancelled in LGTM_COMMAND.findall(row.get("body") or ""):
                commands.append((when, user["login"].casefold(), bool(cancelled)))
    # When timestamps tie, a cancellation takes precedence over a grant.
    active = {user: not cancelled for _, user, cancelled in sorted(commands)}
    return sorted(user for user, is_active in active.items() if is_active)


def _prow_labels(events, merged):
    labels = {}
    for event in sorted((row for row in events if row["event"] in {"labeled", "unlabeled"}),
                        key=lambda row: parse_time(row["created_at"])):
        label, when, actor = event["label"]["name"], parse_time(event["created_at"]), event["actor"]
        if label not in APPROVAL_LABELS or when > merged:
            continue
        if event["event"] == "labeled" and when < merged and actor:
            labels[label] = actor["login"].casefold()
        else:
            labels.pop(label, None)
    return labels


def prow_approval_facts(gh, repo, number, merged_at, *, reviews=None):
    """Return active human LGTM commands and label actors as they stood before merge."""
    merged = parse_time(merged_at)
    base = f"repos/{repo}"
    if reviews is None:
        reviews = list(pages(gh, f"{base}/pulls/{number}/reviews"))
    comments = pages(gh, f"{base}/issues/{number}/comments")
    events = pages(gh, f"{base}/issues/{number}/timeline")
    return _prow_reviewers(comments, reviews, merged), _prow_labels(events, merged)


def statuses_at(gh, repo, sha, merged_at):
    """Return the latest status per context known before merge, including unfinished runs."""
    merged = parse_time(merged_at)
    path = f"repos/{repo}/commits/{sha}"
    observations = []
    for row in pages(gh, f"{path}/statuses"):
        observations.append((row["context"], parse_time(row["created_at"]), row["state"]))
    for row in pages(gh, f"{path}/check-runs", {"filter": "all"}, rows_key="check_runs"):
        started = row.get("created_at") or row.get("started_at")
        if not started:
            raise CollectionError(f"check run {row['name']} has no observable creation or start time")
        completed = row["completed_at"] and parse_time(row["completed_at"]) < merged
        state = row["conclusion"] if completed else "pending"
        observations.append((row["name"], parse_time(started), state or "pending"))
    latest = {}
    for name, when, state in sorted(observations, key=lambda obs: obs[1]):
        if when >= merged:
            continue
        previous = latest.get(name)
        if previous is None or when > previous[0] or state != "success":
            latest[name] = (when, state)
    return {name: state for name, (_, state) in latest.items()}
