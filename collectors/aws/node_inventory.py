"""Normalize running Kubernetes nodes, image metadata and assigned IAM policies."""
import re

from collectors.aws.iam_policy import statements, strings
from collectors.runtime import CollectionError
from lib.day_window import utc_iso

CLUSTER_TAGS = ("eks:cluster-name", "aws:eks:cluster-name", "eks:eks-cluster-name")
POOL_TAGS = ("karpenter.sh/nodepool", "eks:nodegroup-name", "aws:eks:nodegroup-name")
CLUSTER_PREFIX = "kubernetes.io/cluster/"
SLOT_TAG = "seaplane.io/hcp-slot"
IMAGE_ID = re.compile(r"ami-(?:[0-9a-f]{8}|[0-9a-f]{17})")
SESSION_CAPABILITIES = {
    "ssm:startsession": "start-session",
    "ssmmessages:createcontrolchannel": "create-control-channel",
    "ssmmessages:createdatachannel": "create-data-channel",
    "ssmmessages:opencontrolchannel": "open-control-channel",
    "ssmmessages:opendatachannel": "open-data-channel",
}


def running_nodes(aws, region):
    reservations = aws.list("ec2", "describe-instances", "Reservations", "--filters",
                            "Name=instance-state-name,Values=running", region=region)
    nodes, excluded = [], 0
    for instance in (row for reservation in reservations for row in reservation["Instances"]):
        tags = {tag["Key"]: tag["Value"] for tag in instance.get("Tags", []) if tag["Value"]}
        node_tags = {key: value for key, value in tags.items()
                     if key in (*CLUSTER_TAGS, *POOL_TAGS, SLOT_TAG) or key.startswith(CLUSTER_PREFIX)}
        if not node_tags:
            excluded += 1
            continue
        clusters = {tags[key] for key in CLUSTER_TAGS if key in tags}
        clusters.update(key.removeprefix(CLUSTER_PREFIX) for key, value in node_tags.items()
                        if key.startswith(CLUSTER_PREFIX) and value in {"owned", "shared"})
        metadata = instance["MetadataOptions"]
        nodes.append({
            "id": instance["InstanceId"], "image_id": instance["ImageId"], "launch_time": utc_iso(instance["LaunchTime"]),
            "clusters": sorted(clusters), "tags": node_tags, "metadata_hops": metadata["HttpPutResponseHopLimit"],
            "metadata_tokens": metadata["HttpTokens"], "metadata_endpoint": metadata["HttpEndpoint"],
            "profile": (instance.get("IamInstanceProfile") or {}).get("Arn"),
        })
    return nodes, excluded


def image_metadata(aws, region, ids):
    images = {}
    ordered_ids = sorted(ids)
    for offset in range(0, len(ordered_ids), 100):
        batch = ordered_ids[offset:offset + 100]
        rows = aws.list("ec2", "describe-images", "Images", "--include-deprecated", "--include-disabled",
                        "--image-ids", *batch, region=region)
        for row in rows:
            images[row["ImageId"]] = {"owner": row["OwnerId"], "owner_alias": row.get("ImageOwnerAlias"),
                                      "name": row["Name"], "created_at": utc_iso(row["CreationDate"])}
    if images.keys() != ids:
        raise CollectionError(f"image inventory did not describe every requested image in {region}")
    return images


def profile_role(aws, arn):
    name = arn.rsplit("/", 1)[-1]
    row = aws.call("iam", "get-instance-profile", "--instance-profile-name", name)["InstanceProfile"]
    if row["Arn"] != arn or len(row["Roles"]) != 1:
        raise CollectionError("instance profile did not describe a single matching role")
    return row["Roles"][0]["RoleName"]


def _matches(action, pattern):
    regex = re.escape(pattern.lower()).replace(r"\*", ".*").replace(r"\?", ".")
    return re.fullmatch(regex, action) is not None


def session_statements(policy, document):
    for statement in statements(document):
        excludes = "NotAction" in statement
        patterns = strings(statement["NotAction" if excludes else "Action"])
        capabilities = [capability for action, capability in SESSION_CAPABILITIES.items()
                        if any(_matches(action, pattern) for pattern in patterns) != excludes]
        if capabilities:
            resource_key = "NotResource" if "NotResource" in statement else "Resource"
            yield {"policy": policy, "effect": statement["Effect"], "capabilities": capabilities,
                   "conditions": bool(statement.get("Condition")), "resources": strings(statement[resource_key]),
                   "excludes_resources": resource_key == "NotResource"}


def managed_document(aws, arn):
    policy = aws.call("iam", "get-policy", "--policy-arn", arn)["Policy"]
    if policy["Arn"] != arn:
        raise CollectionError("managed IAM policy did not match the requested ARN")
    version = policy["DefaultVersionId"]
    row = aws.call("iam", "get-policy-version", "--policy-arn", arn, "--version-id", version)["PolicyVersion"]
    if row["VersionId"] != version or not row["IsDefaultVersion"]:
        raise CollectionError("managed IAM policy default version changed during collection")
    return row["Document"]


def role_policy_facts(aws, roles):
    managed, facts = {}, {}
    for role in sorted(roles):
        attached = aws.list("iam", "list-attached-role-policies", "AttachedPolicies", "--role-name", role)
        inline = sorted(aws.list("iam", "list-role-policies", "PolicyNames", "--role-name", role))
        arns = sorted({row["PolicyArn"] for row in attached})
        grants = []
        for arn in arns:
            if arn not in managed:
                managed[arn] = list(session_statements(arn, managed_document(aws, arn)))
            grants.extend(managed[arn])
        for name in inline:
            row = aws.call("iam", "get-role-policy", "--role-name", role, "--policy-name", name)
            if row["RoleName"] != role or row["PolicyName"] != name:
                raise CollectionError("inline IAM policy did not match the requested role and name")
            grants.extend(session_statements(name, row["PolicyDocument"]))
        facts[role] = {"attached": arns, "inline": inline, "session_statements": grants}
    return facts
