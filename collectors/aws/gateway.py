"""Read declared gateway configuration and metrics signing credentials."""
import json
import re

from collectors.aws.client import Aws, AwsError
from collectors.runtime import CollectionError


def read_credentials(aws: Aws) -> dict:
    try:
        creds = aws.call("configure", "export-credentials", "--format", "process")
    except AwsError as e:
        raise CollectionError(f"could not obtain credentials for the read-only profile: {e}") from None
    if not creds.get("AccessKeyId") or not creds.get("SecretAccessKey"):
        raise CollectionError("the read-only profile gave no usable credentials")
    return creds


def declared_rest_api(aws, definition):
    """Find the REST API that matches the exact name in the environment."""
    name, region = definition["name"], definition["region"]
    matches = [api for api in aws.list("apigateway", "get-rest-apis", "items", region=region)
               if api["name"] == name]
    if len(matches) != 1:
        raise CollectionError(f"{region}: expected one REST API named {name}, found {len(matches)}")
    return matches[0]


FIELDS = {
    "request_id": ("requestId", "extendedRequestId"),
    "caller": ("identity.userArn", "identity.caller"),
    "method": ("httpMethod",),
    "resource": ("resourcePath",),
    "status": ("status",),
    "request_time": ("requestTime", "requestTimeEpoch"),
    "source_ip": ("identity.sourceIp",),
    "integration_status": ("integration.status", "integration.integrationStatus", "integrationStatus"),
    "integration_latency": ("integration.latency", "integrationLatency"),
}


def access_log_template(template):
    """Return recognized fields, usable JSON keys and the configured context variables."""
    variables = set(re.findall(r"\$context\.([\w.]+)", template))
    found = sorted(f"$context.{variable}" for variable in variables)
    present = sorted(field for field, aliases in FIELDS.items() if variables.intersection(aliases))
    # Some access formats substitute numeric variables without JSON quotes.
    numeric = re.sub(r'(:\s*)(\$context\.[\w.]+)(?=\s*[,}])', r'\1"\2"', template)
    try:
        values = json.loads(numeric or "{}").items()
    except (ValueError, AttributeError):
        return present, None, found
    keys = {field: [key for key, value in values if value in [f"$context.{var}" for var in aliases]]
            for field, aliases in FIELDS.items()}
    if not all(re.fullmatch(r"[\w ./:-]+", key) for aliases in keys.values() for key in aliases):
        return present, None, found
    return sorted(field for field, names in keys.items() if names), keys, found
