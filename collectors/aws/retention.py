"""Normalize data-store recovery controls from AWS inventory APIs."""

from collections import Counter, defaultdict

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from lib.day_window import parse_time, utc_iso

# These resource types have snapshot-based AWS Backup recovery points.
SNAPSHOT_TYPES = {"DynamoDB", "EBS", "EC2", "EFS"}
AVAILABLE_POINT_STATES = {"COMPLETED", "AVAILABLE"}


def store(kind, name, mode, periods=(), *, earliest=None, latest=None, unknown=0, no_expiry=0, states=None):
    return {"kind": kind, "store": name, "mode": mode, "retention_days": sorted(set(periods)),
            "earliest_recoverable_at": utc_iso(earliest) if earliest is not None else None,
            "latest_recoverable_at": utc_iso(latest) if latest is not None else None,
            "unknown_retention_count": unknown, "no_expiry_count": no_expiry, "source_states": states or {}}


def dynamodb(aws, region):
    names = aws.list("dynamodb", "list-tables", "TableNames", region=region)
    for name in names:
        response = aws.call("dynamodb", "describe-continuous-backups", "--table-name", name,
                            "--region", region, region=region)["ContinuousBackupsDescription"]
        recovery = response.get("PointInTimeRecoveryDescription", {})
        status = recovery.get("PointInTimeRecoveryStatus")
        periods = recovery.get("RecoveryPeriodInDays")
        mode = {"ENABLED": "enabled", "DISABLED": "disabled"}.get(status, "unknown")
        states = {status or "unreported": 1}
        if response["ContinuousBackupsStatus"] == "DISABLED":
            mode = "disabled"
        yield store("dynamodb", name, mode, () if periods is None else (periods,),
                    earliest=recovery.get("EarliestRestorableDateTime"),
                    latest=recovery.get("LatestRestorableDateTime"), states=states)


def rds(aws, region):
    clusters = aws.list("rds", "describe-db-clusters", "DBClusters", region=region)
    instances = aws.list("rds", "describe-db-instances", "DBInstances", region=region)
    names = {row["DBClusterIdentifier"] for row in clusters}
    nodes, excluded = [], 0
    for instance in instances:
        parent = instance.get("DBClusterIdentifier")
        if parent:
            if parent not in names:
                raise CollectionError(f"database instance references a cluster missing from the {region} inventory")
            excluded += 1
        else:
            nodes.append(instance)
    rows = []
    for group, key in ((clusters, "DBClusterIdentifier"), (nodes, "DBInstanceIdentifier")):
        for item in group:
            days = item["BackupRetentionPeriod"]
            rows.append(store("rds", item[key], "enabled" if days else "disabled", (days,),
                              earliest=item.get("EarliestRestorableTime"), latest=item.get("LatestRestorableTime"),
                              states={item["Status" if key == "DBClusterIdentifier" else "DBInstanceStatus"]: 1}))
    return rows, excluded


def bucket_regions(aws, region):
    buckets = aws.list("s3api", "list-buckets", "Buckets", "--page-size", "1000", region=region)
    for bucket in buckets:
        name = bucket["Name"]
        location = bucket.get("BucketRegion")
        if not location:
            response = aws.call("s3api", "get-bucket-location", "--bucket", name,
                                "--region", region, region=region)
            location = response["LocationConstraint"]
        yield name, {"EU": "eu-west-1", None: "us-east-1"}.get(location, location)


def s3(aws, region, name):
    args = ("--bucket", name, "--region", region)
    version = aws.call("s3api", "get-bucket-versioning", *args, region=region).get("Status", "unversioned")
    try:
        rules = aws.call("s3api", "get-bucket-lifecycle-configuration", *args, region=region)["Rules"]
    except AwsError as error:
        if "(NoSuchLifecycleConfiguration)" not in str(error):
            raise
        rules = []
    expiry = [rule["NoncurrentVersionExpiration"] for rule in rules
              if rule["Status"] == "Enabled" and "NoncurrentVersionExpiration" in rule]
    periods = [rule["NoncurrentDays"] for rule in expiry if "NoncurrentDays" in rule]
    mode = {"Enabled": "enabled", "Suspended": "disabled", "unversioned": "disabled"}.get(version, "unknown")
    return store("s3", name, mode, periods, unknown=len(expiry) - len(periods), no_expiry=int(not expiry),
                 states={version: 1})


def recovery_timing(point):
    lifecycle = point.get("Lifecycle", {})
    days = lifecycle.get("DeleteAfterDays")
    created = point.get("CreationDate")
    expires = point.get("CalculatedLifecycle", {}).get("DeleteAt")
    periods = [days] if days is not None and days >= 0 else []
    if created is not None and expires is not None:
        periods.append(max(0, (parse_time(expires) - parse_time(created)).total_seconds() / 86400))
    no_expiry = days == -1 and expires is None and not lifecycle.get("DeleteAfterEvent")
    unknown = bool(lifecycle.get("DeleteAfterEvent")) or not (periods or no_expiry)
    return periods, no_expiry, unknown


def backup_store(name, points):
    available = [point for point in points if point["Status"] in AVAILABLE_POINT_STATES]
    periods, timestamps, unknown, no_expiry = [], [], 0, 0
    for point in available:
        durations, unbounded, unspecified = recovery_timing(point)
        periods.extend(durations)
        unknown += unspecified
        no_expiry += unbounded
        created = point.get("CreationDate")
        if (created is not None and point["ResourceType"] in SNAPSHOT_TYPES
                and not point.get("SourceBackupVaultArn")):
            timestamps.append(parse_time(point.get("InitiationDate") or created))
    return store("aws-backup", name, "enabled" if available else "unknown", [min(periods)] if periods else [],
                 earliest=min(timestamps, default=None), latest=max(timestamps, default=None),
                 unknown=unknown, no_expiry=no_expiry, states=dict(Counter(point["Status"] for point in points)))


def backup(aws, region):
    vaults = aws.list("backup", "list-backup-vaults", "BackupVaultList", region=region)
    points = defaultdict(list)
    for vault in vaults:
        for point in aws.list("backup", "list-recovery-points-by-backup-vault", "RecoveryPoints",
                              "--backup-vault-name", vault["BackupVaultName"], region=region):
            points[point["ResourceArn"]].append(point)
    return [backup_store(name, rows) for name, rows in sorted(points.items())], len(vaults)
