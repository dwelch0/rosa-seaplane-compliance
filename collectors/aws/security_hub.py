"""Read Security Hub posture controls and active findings."""

import json
import os
from collections import defaultdict

import yaml
from jsonschema import Draft202012Validator

from collectors.aws.client import Aws
from collectors.github.commits import Gh
from collectors.github.registers import read_register
from collectors.runtime import CollectionError, envelope
from tool import environment


FSBP = "standards/aws-foundational-security-best-practices/v/1.0.0"
CIS = "standards/cis-aws-foundations-benchmark/v/1.4.0"
REQUIRED_STANDARDS = {FSBP, CIS}
CONTROL_LIST = Draft202012Validator({
    "type": "array", "minItems": 1,
    "items": {
        "type": "object", "required": ["id", "scope", "measures"], "additionalProperties": False,
        "properties": {
            "id": {"type": "string", "pattern": r"^[A-Za-z0-9]+\.[0-9]+$"},
            "scope": {"enum": ["account", "resource"]},
            "measures": {"type": "string", "pattern": r"^[^\n]*\S[^\n]*$"},
        },
    },
})


def read_controls(path):
    """Load the check's nonempty list of distinct controls and measurements."""
    try:
        controls = yaml.safe_load(path.read_text())
    except yaml.YAMLError as error:
        raise CollectionError(f"invalid Security Hub control list in {path.name}") from error
    if not CONTROL_LIST.is_valid(controls):
        raise CollectionError(f"invalid Security Hub control list in {path.name}")
    if len({row["id"] for row in controls}) != len(controls):
        raise CollectionError(f"duplicate Security Hub controls in {path.name}")
    return controls


def require_hub(aws, region):
    """Require both configured standards to be ready before interpreting findings."""
    aws.call("securityhub", "describe-hub", "--region", region, region=region)
    subscriptions = aws.list("securityhub", "get-enabled-standards", "StandardsSubscriptions", region=region)
    statuses = {row["StandardsArn"].split(":", 5)[-1]: row["StandardsStatus"] for row in subscriptions}
    unavailable = sorted(standard for standard in REQUIRED_STANDARDS if statuses.get(standard) != "READY")
    if unavailable:
        raise CollectionError(f"Security Hub standards not READY in {region}: {', '.join(unavailable)}")


def active_findings(aws, region, product, **filters):
    """Read active findings with equality filters, ORed within each field."""
    values = {**filters, "RecordState": ["ACTIVE"], "ProductName": [product]}
    query = {key: [{"Value": value, "Comparison": "EQUALS"} for value in matches]
             for key, matches in values.items()}
    return aws.list("securityhub", "get-findings", "Findings", "--filters", json.dumps(query), region=region)


def _batches(ids, size):
    for start in range(0, len(ids), size):
        yield ids[start:start + size]


def _control_metadata(aws, region, ids):
    metadata = {}
    for batch in _batches(ids, 100):
        response = aws.call("securityhub", "batch-get-security-controls", "--region", region,
                            "--security-control-ids", *batch, region=region)
        controls = response["SecurityControls"]
        by_id = {row["SecurityControlId"]: row for row in controls}
        if response.get("UnprocessedIds") or by_id.keys() != set(batch) or len(controls) != len(batch):
            raise CollectionError(f"incomplete Security Hub control metadata in {region}")
        metadata.update(by_id)
    return metadata


def _control_findings(aws, region, ids):
    by_id = defaultdict(list)
    for batch in _batches(ids, 20):
        rows = active_findings(aws, region, "Security Hub", ComplianceSecurityControlId=batch)
        for row in rows:
            compliance = row["Compliance"]
            id_ = compliance["SecurityControlId"]
            if id_ not in batch or not row["Resources"]:
                raise CollectionError(f"unusable Security Hub finding in {region}")
            by_id[id_].append({"resource": row["Resources"][0]["Id"], "status": compliance["Status"],
                               "updated_at": row["UpdatedAt"]})
    return by_id


def control_results(aws, region, controls):
    """Return normalized control settings and findings for one region."""
    require_hub(aws, region)
    ids = [row["id"] for row in controls]
    metadata = _control_metadata(aws, region, ids)
    findings = _control_findings(aws, region, ids)
    rows = []
    for control in controls:
        id_ = control["id"]
        item = metadata[id_]
        rows.append({"id": id_, "scope": control["scope"], "title": item["Title"],
                     "enabled": {"ENABLED": True, "DISABLED": False}[item["SecurityControlStatus"]],
                     "severity": item["SeverityRating"], "findings": findings[id_]})
    return {"region": region, "controls": rows}


def read_exceptions(config, target):
    """Return the active control exceptions scoped to this account and their provenance."""
    register = read_register(Gh(), config["records"], "exceptions", environment=config["name"], account=target)
    return {"exceptions": [{"subject": row["subject"], "region": row["region"]}
                           for row in register["entries"] if row["kind"] == "security-control"],
            "provenance": register["provenance"]}


def collect_controls(target, controls_path):
    """Collect one account's regional reports for the declared controls."""
    controls = read_controls(controls_path)
    config = environment.load()
    expected = read_exceptions(config, target)
    aws = Aws(os.environ["AWS_PROFILE"])
    regions = [control_results(aws, region, controls) for region in config["regions"]]
    return envelope(target, regions=regions, expected=expected)
