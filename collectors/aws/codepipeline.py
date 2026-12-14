"""Read pipeline push filters, recent executions and explicit Apply output revisions."""
import re
from datetime import timezone

from collectors.github.commits import SHA_RE
from collectors.runtime import CollectionError
from lib.day_window import parse_time

EXECUTION_LIMIT = 50
STATUS = {
    "Succeeded": "succeeded", "Failed": "failed", "InProgress": "in-progress",
    "Stopped": "stopped", "Stopping": "stopping", "Cancelled": "cancelled",
    "Superseded": "superseded",
}
GLOB_TOKENS = re.compile(r"\\.|\*\*/|\*\*|\[[!^]?\]?[^\]]*\]|.", re.DOTALL)
GLOB_WILDCARDS = {"*": "[^/]*", "**": ".*", "**/": "(?:[^/]+/)*", "?": "[^/]"}


def _glob_matches(pattern, value):
    """Match a CodePipeline glob with slash-separated paths and brace groups."""
    expression, in_group = [], False
    for token in GLOB_TOKENS.findall(pattern):
        if token in GLOB_WILDCARDS:
            expression.append(GLOB_WILDCARDS[token])
        elif token.startswith("\\") and len(token) > 1:
            expression.append(re.escape(token[1:]))
        elif token.startswith("[") and len(token) > 1:
            inner = token[1:-1]
            if inner.startswith("!"):
                inner = "^" + inner[1:]
            expression.append(f"(?!/)[{inner}]")
        elif token == "{":
            expression.append("(?:")
            in_group = True
        elif in_group and token in (",", "}"):
            expression.append("|" if token == "," else ")")
            in_group = token != "}"
        else:
            expression.append(re.escape(token))
    return re.fullmatch("".join(expression), value, re.DOTALL) is not None


def _matches_filter(config, value):
    includes, excludes = config.get("includes", ()), config.get("excludes", ())
    return (not includes or any(_glob_matches(pattern, value) for pattern in includes)) and not any(
        _glob_matches(pattern, value) for pattern in excludes)


def push_path_filters(aws, pipeline, region, branch):
    """Return the file filters for push conditions that can match the deployment branch."""
    response = aws.call("codepipeline", "get-pipeline", "--name", pipeline, "--region", region, region=region)
    triggers = response["pipeline"].get("triggers", ())
    if not triggers:
        return [{}]
    return [push.get("filePaths", {}) for trigger in triggers if trigger["providerType"] == "CodeStarSourceConnection"
            for push in trigger["gitConfiguration"].get("push", ())
            if not push.get("tags") and _matches_filter(push.get("branches", {}), branch)]


def matches_push(paths, filters):
    return any(not config or any(_matches_filter(config, path) for path in paths) for config in filters)


def execution_summary(row):
    started = parse_time(row["startTime"]).astimezone(timezone.utc)
    return {"status": STATUS[row["status"]], "started": started.isoformat().replace("+00:00", "Z")}


def applied_revision(aws, pipeline, execution_id, region):
    actions = aws.list("codepipeline", "list-action-executions", "actionExecutionDetails",
                       "--pipeline-name", pipeline, "--filter", f"pipelineExecutionId={execution_id}",
                       region=region)
    revisions = set()
    for action in actions:
        if action["status"] != "Succeeded":
            continue
        variables = (action.get("output") or {}).get("outputVariables") or {}
        if variables.get("APPLIED", "").lower() == "true" and variables.get("APPLIED_SHA"):
            sha = variables["APPLIED_SHA"].lower()
            if not SHA_RE.fullmatch(sha):
                raise CollectionError("pipeline returned an invalid applied revision")
            revisions.add(sha)
    if len(revisions) > 1:
        raise CollectionError("successful pipeline actions reported different applied revisions")
    return next(iter(revisions), None)


def recent_deployment(aws, pipeline, region):
    """Return the newest execution and the newest successful execution with its Apply receipt."""
    rows = aws.list("codepipeline", "list-pipeline-executions", "pipelineExecutionSummaries",
                    "--pipeline-name", pipeline, "--max-items", str(EXECUTION_LIMIT), region=region)
    rows = sorted(rows, key=lambda row: parse_time(row["startTime"]), reverse=True)[:EXECUTION_LIMIT]
    latest = execution_summary(rows[0]) if rows else None
    successful = next((row for row in rows if row["status"] == "Succeeded"), None)
    if successful is None:
        return latest, None
    sha = applied_revision(aws, pipeline, successful["pipelineExecutionId"], region)
    return latest, {**execution_summary(successful), "sha": sha}
