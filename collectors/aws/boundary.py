"""Read AWS region availability and deployed inventories."""

from concurrent.futures import ThreadPoolExecutor

from collectors.runtime import CollectionError

REGION_STATUS = {"opt-in-not-required", "opted-in", "not-opted-in"}


def region_status(aws, home_region):
    rows = aws.list("ec2", "describe-regions", "Regions", "--all-regions", region=home_region)
    statuses = {}
    for item in rows:
        name, status = item["RegionName"], item["OptInStatus"]
        if not name or status not in REGION_STATUS:
            raise CollectionError("invalid AWS region availability")
        if name in statuses:
            raise CollectionError("duplicate AWS region availability")
        statuses[name] = status
    return [{"name": region, "opt_in": statuses[region]} for region in sorted(statuses)]


def deployable_units(aws, regions):
    """Read both deployable resource inventories for every enabled region."""
    def read(region):
        clusters = aws.list("eks", "list-clusters", "clusters", region=region)
        pipelines = aws.list("codepipeline", "list-pipelines", "pipelines", region=region)
        return {"name": region, "clusters": sorted(clusters), "pipelines": sorted(row["name"] for row in pipelines)}

    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(read, regions))
