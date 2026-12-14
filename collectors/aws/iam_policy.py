"""Normalize directly assigned IAM policies and configured role trust."""

import json
from fnmatch import fnmatchcase
from urllib.parse import unquote

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError

ENTITIES = (
    ("User", "UserDetailList"),
    ("Group", "GroupDetailList"),
    ("Role", "RoleDetailList"),
)
READ_ERRORS = (AwsError, CollectionError, OSError, TypeError, ValueError)
ASSUME_ACTIONS = ("sts:assumerole", "sts:assumerolewithsaml", "sts:assumerolewithwebidentity")


def records(obj, key):
    value = obj.get(key)
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise CollectionError(f"invalid or missing IAM {key}")
    return value


def statements(value):
    """AWS may return a JSON document or its URL-encoded string representation."""
    if isinstance(value, str):
        value = json.loads(unquote(value))
    if not isinstance(value, dict):
        raise CollectionError("invalid IAM policy document")
    entries = value.get("Statement")
    if isinstance(entries, dict):
        entries = [entries]
    if not isinstance(entries, list) or not entries or not all(
        isinstance(row, dict) and row.get("Effect") in ("Allow", "Deny") for row in entries
    ):
        raise CollectionError("invalid IAM policy statements")
    return entries


def strings(value):
    if isinstance(value, str) and value:
        return [value]
    if isinstance(value, list) and value and all(isinstance(item, str) and item for item in value):
        return value
    raise CollectionError("invalid IAM policy field")


def permission_facts(document):
    rows = []
    for row in statements(document):
        actions = strings(row["NotAction"] if "NotAction" in row else row["Action"])
        resources = strings(row["NotResource"] if "NotResource" in row else row["Resource"])
        rows.append({"effect": row["Effect"], "actions": [action.lower() for action in actions if "*" in action],
                     "action_count": len(actions),
                     "not_action": "NotAction" in row, "resources": resources,
                     "not_resource": "NotResource" in row, "conditional": bool(row.get("Condition"))})
    return rows


def trust_facts(document):
    rows = []
    for row in statements(document):
        exclude = "NotAction" in row
        actions = strings(row["NotAction"] if exclude else row["Action"])
        if not any(any(fnmatchcase(action, pattern.lower()) for pattern in actions) != exclude
                   for action in ASSUME_ACTIONS):
            continue
        principal = row.get("Principal")
        if "NotPrincipal" in row and row["Effect"] == "Deny":
            # Broad allows are evaluated independently of explicit denies.
            continue
        if principal is None:
            raise CollectionError("role trust statement is missing its principal")
        if principal == "*":
            principal = {"AWS": "*"}
        if not principal or principal.keys() - {"AWS", "Service", "Federated"}:
            raise CollectionError("role trust statement contains an unsupported principal")
        rows.append({"effect": row["Effect"], "conditional": bool(row.get("Condition")),
                     "principals": {key.lower(): strings(principal[key]) if key in principal else []
                                    for key in ("AWS", "Service", "Federated")}})
    return rows


def inline_for_user(aws, user):
    for name in aws.list("iam", "list-user-policies", "PolicyNames", "--user-name", user):
        policy = aws.call("iam", "get-user-policy", "--user-name", user, "--policy-name", name)
        if policy["UserName"] != user or policy["PolicyName"] != name:
            raise CollectionError("IAM inline policy response does not match the request")
        yield policy


def attached_policy_ids(aws, row, kind, policies, project=permission_facts):
    name = row[kind + "Name"]
    ids = [policy["PolicyArn"] for policy in row.get("AttachedManagedPolicies", [])]
    inline = row.get(kind + "PolicyList", [])
    if kind == "User" and "UserPolicyList" not in row:
        # The inventory can omit inline user documents even when they exist.
        inline = inline_for_user(aws, name)
    for policy in inline:
        key = f"inline/{kind.lower()}/{name}/{policy['PolicyName']}"
        policies[key] = project(policy["PolicyDocument"])
        ids.append(key)
    return ids


def authorization_facts(aws, *, roles_only=False, skip_service_role_policies=False,
                        project=permission_facts, include_identity=False):
    """Read the identity-policy graph once, including group policies for users."""
    entities = ENTITIES[-1:] if roles_only else ENTITIES
    filters = [kind for kind, _ in entities] + ["LocalManagedPolicy", "AWSManagedPolicy"]
    result = aws.call("iam", "get-account-authorization-details", "--filter", *filters)
    if any(result.get(key) for key in ("IsTruncated", "Marker", "NextToken")):
        raise CollectionError("IAM authorization inventory was truncated")

    policies, principals = {}, []
    groups = {row["GroupName"]: attached_policy_ids(aws, row, "Group", policies, project)
              for row in result["GroupDetailList"]} if not roles_only else {}
    for kind, key in entities:
        if kind == "Group":
            continue
        for row in result[key]:
            ids = attached_policy_ids(aws, row, kind, policies, project)
            if kind == "User":
                ids.extend(policy for group in row.get("GroupList", []) for policy in groups[group])
            item = {"type": kind.lower(), "name": row[kind + "Name"], "policy_ids": sorted(set(ids))}
            if include_identity:
                item.update(arn=row["Arn"], path=row["Path"],
                            boundary_id=row.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn"))
            if kind == "Role":
                item["arn"] = row["Arn"]
                if not roles_only:
                    item["trust"] = trust_facts(row["AssumeRolePolicyDocument"])
            principals.append(item)

    referenced = {key for item in principals for key in item["policy_ids"]}
    boundaries = {item["boundary_id"] for item in principals if include_identity and item["boundary_id"]}
    referenced.update(boundaries)
    skipped = {key for key in referenced if ":policy/aws-service-role/" in key} if skip_service_role_policies else set()
    for principal in principals:
        principal["policy_ids"] = [key for key in principal["policy_ids"] if key not in skipped]
    referenced -= skipped
    for policy in result["Policies"]:
        arn = policy["Arn"]
        if arn in referenced:
            [default] = [version for version in policy["PolicyVersionList"] if version["IsDefaultVersion"]]
            policies[arn] = project(default["Document"])
    for arn in boundaries & referenced - policies.keys():
        version = aws.call("iam", "get-policy", "--policy-arn", arn)["Policy"]["DefaultVersionId"]
        document = aws.call("iam", "get-policy-version", "--policy-arn", arn, "--version-id", version)
        policies[arn] = project(document["PolicyVersion"]["Document"])
    return {key: policies[key] for key in sorted(referenced)}, principals, len(skipped)

def broad_grant(principal, policies):
    """Select roles for event lookup without discounting conditional grants or exclusions."""
    return any(row["effect"] == "Allow" and (row["not_resource"] or "*" in row["resources"])
               and (row["not_action"] or {"*", "iam:*"}.intersection(row["actions"]))
               for key in principal["policy_ids"] for row in policies[key])
