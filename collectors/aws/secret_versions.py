"""Read version metadata without retrieving secret values."""

from collectors.runtime import CollectionError
from lib.day_window import utc_iso


def current_secret_version(aws, region, name):
    """Return the ID and creation time of the version labelled AWSCURRENT."""
    versions = aws.list("secretsmanager", "list-secret-version-ids", "Versions", "--secret-id", name, region=region)
    current = [version for version in versions if "AWSCURRENT" in version["VersionStages"]]
    if len(current) != 1:
        raise CollectionError(f"could not identify a unique current version of {name}")
    return {"id": current[0]["VersionId"], "created_at": utc_iso(current[0]["CreatedDate"])}
