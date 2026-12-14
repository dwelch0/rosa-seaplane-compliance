"""Read successful privileged sessions from CloudTrail by target role."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from collectors.aws import boundary
from collectors.runtime import CollectionError
from lib.day_window import fmt, parse_time

SESSION_EVENTS = {"AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"}
MAX_PAGES = 1000


def enabled_regions(aws, configured):
    if not configured:
        raise CollectionError("no AWS region is configured for regional discovery")
    rows = boundary.region_status(aws, configured[0])
    regions = [row["name"] for row in rows if row["opt_in"] != "not-opted-in"]
    if not regions:
        raise CollectionError("region discovery returned no enabled AWS region")
    return regions


def duration_seconds(event, when):
    response = event.get("responseElements") or {}
    expiry = (response.get("credentials") or {}).get("expiration")
    if expiry is not None:
        try:
            expiration = parse_time(expiry)
        except ValueError:
            expiration = datetime.strptime(expiry, "%b %d, %Y, %I:%M:%S %p").replace(tzinfo=timezone.utc)
        duration = int((expiration - when).total_seconds())
    elif event["eventName"] == "AssumeRole":
        # A successful direct assumption issues the requested duration, defaulting to one hour.
        duration = event["requestParameters"].get("durationSeconds", 3600)
    else:
        # Federation can issue shorter sessions than requested.
        return None
    if duration <= 0:
        raise CollectionError("successful role assumption had an invalid session duration")
    return duration


def caller_name(identity):
    if arn := identity.get("arn"):
        return arn
    origin = identity.get("accountId") or identity.get("identityProvider")
    principal = identity.get("principalId") or identity.get("userName")
    if not origin or not principal:
        raise CollectionError("successful role assumption lacked a usable caller identity")
    return f"{identity['type']}:{origin}:{principal}"


def session_row(row, role_arn, role, region, start, end):
    action = row["EventName"]
    when = parse_time(row["EventTime"])
    if action not in SESSION_EVENTS or row["EventSource"] != "sts.amazonaws.com" or not start <= when < end:
        return None
    event = json.loads(row["CloudTrailEvent"])
    if (event["eventName"] != action or event["eventSource"] != row["EventSource"]
            or event["eventID"] != row["EventId"] or parse_time(event["eventTime"]) != when):
        raise CollectionError("session event identifiers did not match the lookup")
    if event.get("errorCode") or event.get("errorMessage"):
        return None
    request = event["requestParameters"]
    if request["roleArn"] != role_arn:
        raise CollectionError("successful role assumption did not match the queried role")
    caller = event["userIdentity"]
    context = caller.get("sessionContext") or {}
    response = event.get("responseElements") or {}
    source_identity = response.get("sourceIdentity", request.get("sourceIdentity", context.get("sourceIdentity")))
    return {"role": role, "caller": caller_name(caller), "caller_type": caller["type"],
            "source_identity": source_identity,
            "duration_seconds": duration_seconds(event, when), "time": fmt(when),
            "region": region, "event_id": event["eventID"]}


def lookup(aws, region, arn, name, start, end):
    selector = json.dumps([{"AttributeKey": "ResourceName", "AttributeValue": arn}])
    args = ("--lookup-attributes", selector, "--region", region,
            "--start-time", fmt(start), "--end-time", fmt(end), "--no-paginate")
    sessions, seen_tokens = {}, set()
    token = None
    for _ in range(MAX_PAGES):
        pagination = ("--next-token", token) if token is not None else ()
        response = aws.call("cloudtrail", "lookup-events", *args, *pagination, region=region)
        for row in response["Events"]:
            session = session_row(row, arn, name, region, start, end)
            if session is not None:
                previous = sessions.setdefault(session["event_id"], session)
                if previous != session:
                    raise CollectionError("CloudTrail contained conflicting observations for the same event")
        token = response.get("NextToken")
        if token is None:
            return sessions.values(), False
        if not token or token in seen_tokens:
            break
        seen_tokens.add(token)
    return sessions.values(), True


def collect(aws, regions, roles, start, end):
    def scan(region):
        sessions, incomplete = [], []
        for arn, role in roles.items():
            found, truncated = lookup(aws, region, arn, role, start, end)
            sessions.extend(found)
            if truncated:
                incomplete.append(f"role lookup truncated in {region} for {role}")
        unknown = sum(session["duration_seconds"] is None for session in sessions)
        if unknown:
            incomplete.append(f"CloudTrail omitted the issued duration of {unknown} session(s) in {region}")
        return sessions, incomplete

    sessions, incomplete = [], []
    with ThreadPoolExecutor(max_workers=len(regions)) as pool:
        for observed, partial in pool.map(scan, regions):
            sessions.extend(observed)
            incomplete.extend(partial)
    return sorted(sessions, key=lambda row: (row["time"], row["region"], row["event_id"])), incomplete
