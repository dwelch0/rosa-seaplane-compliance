"""Project exact audit-log resources into IAM statement intersections."""
import re
from collections import Counter
from functools import lru_cache

from collectors.aws.iam_policy import statements, strings

GROUP_ACTIONS = ("logs:filterlogevents", "logs:getqueryresults", "logs:startquery")
STREAM_ACTION = "logs:getlogevents"
READ_ACTIONS = (*GROUP_ACTIONS, STREAM_ACTION)
VARIABLE = re.compile(r"\$\{[^}]+\}")


@lru_cache(maxsize=4096)
def aws_glob(pattern):
    """IAM wildcards are * and ?. Brackets and braces are literal."""
    return re.compile(re.escape(pattern).replace(r"\*", ".*").replace(r"\?", "."), re.DOTALL)


def log_permission_facts(document):
    rows = []
    for statement in statements(document):
        negate = "NotAction" in statement
        patterns = [aws_glob(value.lower()) for value in strings(statement["NotAction" if negate else "Action"])]
        actions = {action for action in READ_ACTIONS if any(p.fullmatch(action) for p in patterns) != negate}
        if actions:
            excludes = "NotResource" in statement
            resources = strings(statement["NotResource" if excludes else "Resource"])
            variable = any(VARIABLE.search(resource) for resource in resources)
            rows.append({"effect": statement["Effect"], "actions": actions,
                         "resources": [aws_glob(VARIABLE.sub("*", resource)) for resource in resources],
                         "not_resource": excludes, "conditional": bool(statement.get("Condition")) or variable,
                         "unknown_exclusion": excludes and variable})
    return rows


def matches_resources(statement, arns):
    if statement["unknown_exclusion"]:
        # An unresolved exception to an allow can still leave eligible resources.
        return True
    matched = any(pattern.fullmatch(arn) for pattern in statement["resources"] for arn in arns)
    return matched != statement["not_resource"]


def matched_policies(policies, action, arns):
    allow, deny = [], []
    for identifier, rows in policies.items():
        applicable = [row for row in rows if action in row["actions"] and matches_resources(row, arns)]
        if any(row["effect"] == "Allow" for row in applicable):
            allow.append(identifier)
        if any(row["effect"] == "Deny" and not row["conditional"] for row in applicable):
            deny.append(identifier)
    return tuple(allow), tuple(deny)


def groups_in_region(aws, region, partition, account, names, policies):
    for name in sorted(names):
        group = f"arn:{partition}:logs:{region}:{account}:log-group:{name}"
        streams = aws.list("logs", "describe-log-streams", "logStreams", "--log-group-name", name, region=region)
        stream_names = {stream["logStreamName"] for stream in streams}
        actions = [
            (action, {matched_policies(policies, action, (group, f"{group}:*")): 1})
            for action in GROUP_ACTIONS
        ]
        actions.append((STREAM_ACTION, Counter(
            matched_policies(policies, STREAM_ACTION, (f"{group}:log-stream:{stream}",))
            for stream in stream_names
        )))
        yield {
            "region": region, "group": name, "listed_streams": len(stream_names),
            "intersections": [{"action": action, "allow": allow, "deny": deny, "resources": count}
                              for action, combinations in actions
                              for (allow, deny), count in sorted(combinations.items())],
        }
