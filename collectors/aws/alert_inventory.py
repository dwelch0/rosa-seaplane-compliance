"""Read alert routes and project EventBridge matching facts."""
import json
import operator
import re

from collectors.runtime import CollectionError
from lib.day_window import fmt, parse_time

TYPES = {
    "guardduty": ("aws.guardduty", ("GuardDuty Finding",)),
    "security-hub": ("aws.securityhub", ("Security Hub Findings - Imported", "Findings Imported V2")),
}
VARIABLE_FIELDS = {"detail", "id", "resources", "time"}
KNOWN_PRESENT = {"id", "time"}
SEVERITIES = ("low", "medium", "high", "critical")
# Representative new, active findings about the observed account at each severity, keyed by
# envelope type. Security Hub samples come from a product without its own check (vulnerability
# and control results have dedicated checks) and carry no control compliance status.
SAMPLE_PRODUCT = "Example product"
SAMPLE_DETAILS = {
    "GuardDuty Finding": lambda level, account: {
        "accountId": account, "severity": {"low": 1.0, "medium": 4.0, "high": 7.0, "critical": 9.0}[level]},
    "Security Hub Findings - Imported": lambda level, account: {"findings": [{
        "AwsAccountId": account, "ProductName": SAMPLE_PRODUCT, "RecordState": "ACTIVE",
        "Workflow": {"Status": "NEW"}, "Severity": {"Label": level.upper()}}]},
    "Findings Imported V2": lambda level, account: {"findings": [{
        "cloud": {"account": {"uid": account}}, "metadata": {"product": {"name": SAMPLE_PRODUCT}},
        "status": "New", "status_id": 1, "severity": level.capitalize(), "severity_id": SEVERITIES.index(level) + 2}]},
}
NUMERIC = {"<": operator.lt, "<=": operator.le, "=": operator.eq, ">=": operator.ge, ">": operator.gt}


def string_match(name, operand, actual):
    if name == "numeric":
        return (type(actual) in (int, float)
                and all(NUMERIC[sign](actual, bound) for sign, bound in zip(operand[::2], operand[1::2])))
    if name == "cidr" or not isinstance(actual, str):
        return False
    if isinstance(operand, list):
        return any(string_match(name, item, actual) for item in operand)
    if name == "equals-ignore-case":
        return actual.casefold() == operand.casefold()
    if name in {"prefix", "suffix"}:
        if isinstance(operand, dict):
            actual, operand = actual.casefold(), operand["equals-ignore-case"].casefold()
        return actual.startswith(operand) if name == "prefix" else actual.endswith(operand)
    if name == "wildcard":
        pieces = re.findall(r"\\[*\\]|.", operand, re.DOTALL)
        pattern = "".join(".*" if piece == "*" else re.escape(piece[-1]) for piece in pieces)
        return re.fullmatch(pattern, actual) is not None
    raise CollectionError(f"unrecognized event pattern operator {name}")


def alternative(clause, actual):
    if not isinstance(clause, dict):
        return actual is not None and clause == actual
    [(name, operand)] = clause.items()
    if name == "exists":
        return (actual is not None) == operand
    if actual is None:
        return False
    if name == "anything-but":
        options = operand if isinstance(operand, list) else [operand]
        return not any(alternative(part, actual) for part in options)
    return string_match(name, operand, actual)


def constraint(key, clauses, metadata):
    """0 excludes a finding, 1 restricts unknown data, 2 matches the envelope."""
    parent = key.split(".", 1)[0]
    if parent not in VARIABLE_FIELDS:
        if not isinstance(clauses, list):
            return 0
        return 2 if any(alternative(clause, metadata.get(key)) for clause in clauses) else 0
    if key in KNOWN_PRESENT and clauses == [{"exists": False}]:
        return 0
    if key in KNOWN_PRESENT and isinstance(clauses, list) and {"exists": True} in clauses:
        return 2
    return 1


def pattern_match(pattern, metadata):
    results = [max(pattern_match(branch, metadata) for branch in clauses) if key == "$or"
               else constraint(key, clauses, metadata) for key, clauses in pattern.items()]
    return min(results, default=2)


def event_match(pattern, event):
    """Apply a pattern to a complete event. Arrays of objects match through any element."""
    for key, clauses in pattern.items():
        if key == "$or":
            matched = any(event_match(branch, event) for branch in clauses)
        elif isinstance(clauses, dict):
            values = event.get(key)
            matched = any(event_match(clauses, value if isinstance(value, dict) else {})
                          for value in (values if isinstance(values, list) else [values]))
        else:
            values = event.get(key)
            matched = any(alternative(clause, value) for clause in clauses
                          for value in (values if isinstance(values, list) else [values]))
        if not matched:
            return False
    return True


def finding_matches(pattern, region, account, minimum):
    """2 when every sample at or above the minimum severity matches, 1 when filters exclude some."""
    levels = SEVERITIES[SEVERITIES.index(minimum):]
    results = {}
    for name, (source, types) in TYPES.items():
        envelopes = [{"version": "0", "account": account, "region": region, "source": source,
                      "detail-type": event_type} for event_type in types]
        proven = all(any(event_match(pattern, {**envelope, "id": "example", "time": "2026-01-01T00:00:00Z",
                                               "detail": SAMPLE_DETAILS[envelope["detail-type"]](level, account)})
                         for envelope in envelopes) for level in levels)
        results[name] = 2 if proven else min(1, max(pattern_match(pattern, envelope) for envelope in envelopes))
    return results


def event_routes(aws, account, region, minimum):
    rules = aws.list("events", "list-rules", "Rules", "--event-bus-name", "default", region=region)
    routes = []
    for row in rules:
        if "EventPattern" not in row:
            continue
        pattern = json.loads(row["EventPattern"])
        matches = finding_matches(pattern, region, account, minimum)
        if not any(matches.values()):
            continue
        targets = aws.list("events", "list-targets-by-rule", "Targets",
                           "--event-bus-name", "default", "--rule", row["Name"], region=region)
        routes.append({"name": row["Name"], "enabled": row["State"] in
                       {"ENABLED", "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"},
                       "matched_sources": sorted(key for key, rank in matches.items() if rank == 2),
                       "filtered_sources": sorted(key for key, rank in matches.items() if rank == 1),
                       "targets": sorted({target["Arn"] for target in targets})})
    return routes, len(rules) - len(routes)


def alarms(aws, region):
    listing = aws.call("cloudwatch", "describe-alarms", "--region", region,
                       "--alarm-types", "MetricAlarm", "CompositeAlarm", region=region)
    if listing.get("NextToken"):
        raise CollectionError("alarm inventory has unconsumed pages")
    fields = ("MetricAlarms", "CompositeAlarms")
    if all(field not in listing for field in fields):
        raise CollectionError("alarm response has no metric or composite inventory")
    for field in fields:
        for alarm in listing.get(field, []):
            transitioned = alarm.get("StateTransitionedTimestamp")
            since = transitioned if transitioned is not None else alarm["StateUpdatedTimestamp"]
            yield {"name": alarm["AlarmName"], "enabled": alarm["ActionsEnabled"],
                   "state": alarm["StateValue"].lower().replace("_", "-"),
                   "state_since": fmt(parse_time(since)), "alarm_actions": alarm["AlarmActions"]}


def sns_arn(arn):
    return len(arn.split(":")) == 6 and arn.split(":")[2] == "sns"


def topic_receivers(aws, arn):
    region = arn.split(":")[3]
    rows = aws.list("sns", "list-subscriptions-by-topic", "Subscriptions", "--topic-arn", arn, region=region)
    if any(row["TopicArn"] != arn for row in rows):
        raise CollectionError("SNS returned subscriptions for a different topic")
    return {"arn": arn, "confirmed": sum(row["SubscriptionArn"].startswith(arn + ":") for row in rows),
            "total": len(rows)}
