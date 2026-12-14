"""Read regional AWS inventories and normalize cluster ownership for reuse."""

import json
import re
import subprocess
from collections import Counter
from datetime import timedelta
from functools import lru_cache

from collectors.aws.boundary import region_status
from collectors.runtime import CollectionError
from lib.day_window import fmt, parse_time

UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
CLUSTER_ID = re.compile(UUID)
CLUSTER_NAMESPACE = re.compile(rf"cluster-({UUID})(?:-[a-z0-9-]+)?")
CLUSTER_TAGS = ("kubernetes.io/cluster/", "sigs.k8s.io/cluster-api-provider-aws/cluster/")


def enabled_regions(aws, declared):
    enabled = [row["name"] for row in region_status(aws, declared[0]) if row["opt_in"] != "not-opted-in"]
    if not set(declared) <= set(enabled):
        raise CollectionError("a declared region is absent from the enabled-region inventory")
    return enabled


def cluster_resources(aws, region):
    """Return exact tag suffixes, including those with no known namespace mapping."""
    pairs = set()
    rows = aws.list("resourcegroupstaggingapi", "get-resources", "ResourceTagMappingList", region=region)
    for row in rows:
        for tag in row["Tags"]:
            for prefix in CLUSTER_TAGS:
                if tag["Key"].startswith(prefix):
                    pairs.add((row["ResourceARN"], tag["Key"].removeprefix(prefix)))
    return sorted(pairs)


def hosted_ids(namespaces):
    """Extract the same platform UID from management and hosted-plane namespaces."""
    return {match[1] for namespace in namespaces if (match := CLUSTER_NAMESPACE.fullmatch(namespace))}


def volumes(aws, region):
    rows = aws.list("ec2", "describe-volumes", "Volumes", region=region)
    return [{"id": row["VolumeId"], "created": fmt(parse_time(row["CreateTime"])),
             "state": row["State"], "attachments": len(row["Attachments"])} for row in rows]


def address_allocated(aws, region, allocation, at):
    rows = aws.list("cloudtrail", "lookup-events", "Events", "--lookup-attributes",
                    f"AttributeKey=ResourceName,AttributeValue={allocation}",
                    "--start-time", fmt(at - timedelta(days=90)), "--end-time", fmt(at), region=region)
    times = []
    for row in rows:
        event = json.loads(row["CloudTrailEvent"])
        response = event.get("responseElements") or {}
        if (event["eventSource"] == "ec2.amazonaws.com"
                and event["eventName"] in {"AllocateAddress", "AcceptAddressTransfer"}
                and not event.get("errorCode") and allocation in
                (response.get("allocationId"), response.get("addressTransfer", {}).get("allocationId"))):
            times.append(parse_time(row["EventTime"]))
    return fmt(max(times)) if times else None


def addresses(aws, region, at, incomplete):
    rows = aws.list("ec2", "describe-addresses", "Addresses", region=region)
    result = []
    for row in rows:
        identifier = row["AllocationId"]
        associated = any(row.get(key) for key in ("AssociationId", "InstanceId", "NetworkInterfaceId"))
        created = None if associated else address_allocated(aws, region, identifier, at)
        if not associated and created is None:
            incomplete.append(f"{region}: no allocation time for address {identifier} in CloudTrail event history")
        result.append({"id": identifier, "associated": associated, "created": created})
    return result


def security_groups(aws, region):
    interfaces = aws.list("ec2", "describe-network-interfaces", "NetworkInterfaces", region=region)
    counts = Counter(group["GroupId"] for interface in interfaces for group in interface["Groups"])
    groups = aws.list("ec2", "describe-security-groups", "SecurityGroups", region=region)
    return [{"id": row["GroupId"], "default": row["GroupName"] == "default",
             "interfaces": counts[row["GroupId"]]} for row in groups]


def load_balancers(aws, region):
    classic = aws.list("elb", "describe-load-balancers", "LoadBalancerDescriptions", region=region)
    modern = aws.list("elbv2", "describe-load-balancers", "LoadBalancers", region=region)
    return classic, modern


def target_counts(aws, region, modern):
    counts = Counter({row["LoadBalancerArn"]: 0 for row in modern})
    if not counts:
        return counts
    groups = aws.list("elbv2", "describe-target-groups", "TargetGroups", region=region)
    for row in groups:
        owners = counts.keys() & set(row.get("LoadBalancerArns", []))
        if owners:
            targets = aws.list("elbv2", "describe-target-health", "TargetHealthDescriptions",
                               "--target-group-arn", row["TargetGroupArn"], region=region)
            counts.update({owner: len(targets) for owner in owners})
    return counts


def balancer_rows(aws, region):
    classic, modern = load_balancers(aws, region)
    counts = target_counts(aws, region, modern)
    return ([{"id": row["LoadBalancerName"], "dns": row["DNSName"], "targets": len(row.get("Instances", []))}
             for row in classic]
            + [{"id": row["LoadBalancerArn"], "dns": row["DNSName"], "targets": counts[row["LoadBalancerArn"]]}
               for row in modern])


def dns_name(value):
    return value.lower().rstrip(".").removeprefix("dualstack.")


def region_inventory(aws, region, at, platform_ids, incomplete):
    tags = cluster_resources(aws, region)
    candidates = [{"id": resource, "cluster": identifier} for resource, identifier in tags
                  if identifier not in platform_ids]
    mapped = [row for row in candidates if CLUSTER_ID.fullmatch(row["cluster"])]
    unmapped = [row for row in candidates if not CLUSTER_ID.fullmatch(row["cluster"])]
    if unmapped:
        incomplete.append(f"{region}: {len(unmapped)} resource tags have no verified hosted-cluster identity mapping")
    return {"name": region, "volumes": volumes(aws, region), "addresses": addresses(aws, region, at, incomplete),
            "groups": security_groups(aws, region), "balancers": balancer_rows(aws, region),
            "cluster_tags": mapped, "unmapped_tags": unmapped, "platform_tag_count": len(tags) - len(candidates)}


@lru_cache(maxsize=256)
def dns_status(name):
    """Use a recursive NXDOMAIN only if its negative authority is a provider SOA."""
    try:
        answer = subprocess.run(["dig", "-q", name + ".", "-t", "A", "+time=2", "+tries=1",
                                 "+noall", "+comments", "+authority"], capture_output=True,
                                text=True, timeout=4, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return "UNRESOLVED"
    if answer.returncode != 0 or not re.search(r"\bstatus: NXDOMAIN,", answer.stdout):
        return "UNRESOLVED"
    suffix = "cloudfront.net" if name.endswith(".cloudfront.net") else "amazonaws.com"
    zones = re.findall(r"^([a-z0-9.-]+)\.\s+\d+\s+in\s+soa\s", answer.stdout.lower(), re.M)
    if any((zone == suffix or zone.endswith("." + suffix)) and name.endswith("." + zone) for zone in zones):
        return "NXDOMAIN"
    return "UNRESOLVED"
