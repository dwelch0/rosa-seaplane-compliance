"""Project gateway attempts and application completions to an audit evidence shape."""
from collections import defaultdict
import json
import re

from lib.day_window import fmt, parse_time

FIELDS = {
    "id": {"extendedRequestId"},
    "method": {"httpMethod"},
    "caller": {"identity.userArn"},
    "status": {"status"},
    "integration_status": {"integration.status", "integration.integrationStatus", "integrationStatus"},
    "integration_latency": {"integration.latency", "integrationLatency"},
}
APP_FIELDS = ("gateway_extended_request_id", "method", "caller_arn", "operation", "resource_id", "authorization_decision")
EVENT = "api_request_completed"
ID = re.compile(r"[A-Za-z0-9_+=/-]{1,128}")
METHOD = re.compile(r"[A-Z][A-Z0-9_-]{0,31}")
CALLER = re.compile(r"arn:aws:(?:iam|sts)::[0-9]{12}:[A-Za-z0-9+=,.@_/-]{1,512}")
TIME = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,9})?(Z|[+-]\d\d:\d\d)")
MAX_EVIDENCE_BYTES = 800_000


def decode(raw):
    try:
        result = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    return result if isinstance(result, dict) else {}


def template_fields(template):
    # Flat formats can leave numeric context variables unquoted.
    template = re.sub(r'(:\s*)(\$context\.[\w.]+)(?=\s*[,}])', r'\1"\2"', template)
    declared = decode(template)
    keys = {field: [key for key, value in declared.items()
                    if any(value == f"$context.{alias}" for alias in aliases)]
            for field, aliases in FIELDS.items()}
    if not all(keys[field] for field in ("id", "method", "caller", "status")):
        return None
    return keys if keys["integration_latency"] or keys["integration_status"] else None


def number(value, pattern):
    return type(value) in (str, int) and re.fullmatch(pattern, str(value)) is not None


def value_of(row, keys, field):
    values = [row[key] for key in keys[field] if key in row and row[key] not in ("", "-")]
    return values[0] if values and all(value == values[0] for value in values) else None


def attempt_state(row, keys):
    status = any(number(row.get(field), r"[1-5][0-9]{2}") for field in keys["integration_status"])
    latency = any(number(row.get(field), r"[0-9]+") for field in keys["integration_latency"])
    if status or latency:
        return "forwarded"
    http_status = value_of(row, keys, "status")
    indicator_keys = keys["integration_status"] + keys["integration_latency"]
    if number(http_status, r"[45][0-9]{2}") and all(key in row and row[key] in ("", "-") for key in indicator_keys):
        return "gateway_only"
    return "unclassified"


def utc_instant(value):
    match = TIME.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ValueError("invalid RFC3339 log time")
    whole, fraction, zone = match.groups()
    return fmt(parse_time(whole + zone))[:-1] + (fraction or "") + "Z"


def gateway_rows(raw_rows, keys):
    groups, counts = defaultdict(list), dict(records=len(raw_rows), forwarded=0, gateway_only=0, unclassified=0)
    for raw in raw_rows:
        row = decode(raw.get("@message"))
        state = attempt_state(row, keys)
        extended_id = value_of(row, keys, "id")
        if not isinstance(extended_id, str) or not ID.fullmatch(extended_id):
            counts["unclassified"] += 1
            continue
        if state != "forwarded":
            counts[state] += 1
            continue
        method = value_of(row, keys, "method")
        caller = value_of(row, keys, "caller")
        try:
            cloudwatch_time = raw["@timestamp"]
            observed = utc_instant(cloudwatch_time.replace(" ", "T") + "Z" if " " in cloudwatch_time else cloudwatch_time)
        except (KeyError, ValueError):
            counts["unclassified"] += 1
            continue
        if (not isinstance(method, str) or not METHOD.fullmatch(method)
                or not isinstance(caller, str) or not CALLER.fullmatch(caller)):
            counts["unclassified"] += 1
            continue
        counts["forwarded"] += 1
        groups[extended_id].append({"time": observed, "method": method, "caller": caller})
    return groups, counts


def application_rows(raw_rows, candidate_ids):
    groups, invalid = defaultdict(list), 0
    for _, line in raw_rows:
        row = decode(line)
        if row.get("event") != EVENT or not all(isinstance(row.get(key), str) for key in APP_FIELDS):
            invalid += 1
            continue
        extended_id = row["gateway_extended_request_id"]
        # Direct application requests have no gateway correlation by design.
        if not extended_id:
            continue
        if not ID.fullmatch(extended_id):
            invalid += 1
            continue
        if extended_id not in candidate_ids:
            continue
        status = row.get("status")
        if (not METHOD.fullmatch(row["method"]) or not CALLER.fullmatch(row["caller_arn"])
                or type(status) is not int or (status != 0 and not 100 <= status <= 599)
                or row["authorization_decision"] not in {"allow", "deny", "error", "unknown"}):
            invalid += 1
            continue
        try:
            observed = utc_instant(row.get("time"))
        except ValueError:
            invalid += 1
            continue
        groups[extended_id].append({
            "time": observed, "method": row["method"], "caller": row["caller_arn"],
            "operation": row["operation"], "resource": row["resource_id"],
            "authorization": row["authorization_decision"], "status": status,
        })
    return groups, invalid


def bounded_pairs(gateway, application):
    pairs, used = {}, 0
    for identifier, rows in sorted(gateway.items()):
        pair = {"gateway": rows, "application": application.get(identifier, [])}
        size = len(json.dumps({identifier: pair}, separators=(",", ":")))
        if used + size > MAX_EVIDENCE_BYTES:
            break
        pairs[identifier] = pair
        used += size
    return pairs
