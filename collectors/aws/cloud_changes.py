"""List and normalize CloudTrail management writes from regional event history."""
import json
import re
from collections import defaultdict

from collectors.runtime import CollectionError
from lib.day_window import fmt, parse_time

MAX_PAGES = 1000
IAM_ARN = re.compile(r"arn:[^:]+:iam::([0-9]+):(role|user)/(.+)")
SESSION_ARN = re.compile(r"arn:[^:]+:sts::([0-9]+):assumed-role/([^/]+)/[^/]+")
IAM_NAME = re.compile(r"[A-Za-z0-9+=,.@_-]+")


class LookupPageLimit(CollectionError):
    def __init__(self, events):
        super().__init__(f"CloudTrail event history reached its {MAX_PAGES}-page limit")
        self.events = events


def _iam_actor(identity, kind, owner, principal):
    if kind == "role":
        issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
        arn = IAM_ARN.fullmatch(issuer.get("arn") or "")
        session = SESSION_ARN.fullmatch(identity.get("arn") or "")
        name = issuer.get("userName")
        aliases = [session[2] if session else None]
        accounts = [issuer.get("accountId"), arn[1] if arn else None, session[1] if session else None]
    else:
        arn = IAM_ARN.fullmatch(identity.get("arn") or "")
        name = identity.get("userName")
        aliases = []
        accounts = [arn[1] if arn else None]
    if arn:
        if arn[2] != kind:
            raise CollectionError("CloudTrail returned a conflicting IAM identity type")
        aliases.append(arn[3].rsplit("/", 1)[-1])
    names = {value for value in [name, *aliases] if value}
    if len(names) > 1:
        raise CollectionError("CloudTrail returned conflicting IAM identity names")
    if not names or not IAM_NAME.fullmatch(name := names.pop()):
        return principal
    accounts = {account for account in [identity.get("accountId"), *accounts] if account}
    if accounts == {owner}:
        return f"iam:{kind}/{name}"
    return f"external:{','.join(sorted(accounts)) or 'unknown'}:iam:{kind}/{name}"


def actor(identity, owner, event_type=None):
    kind = identity.get("type")
    service = identity.get("invokedBy")
    if service and (kind == "AWSService" or (kind is None and event_type == "AwsServiceEvent")):
        return f"aws-service:{service}"
    subject = (identity.get("arn") or identity.get("principalId")
               or (identity.get("onBehalfOf") or {}).get("userId") or service or "unknown")
    principal = f"identity:{kind or 'Unknown'}:{subject}"
    if kind == "AssumedRole":
        return _iam_actor(identity, "role", owner, principal)
    if kind == "IAMUser":
        return _iam_actor(identity, "user", owner, principal)
    return principal


def lookup(aws, region, start, end):
    args = ("--lookup-attributes", "AttributeKey=ReadOnly,AttributeValue=false",
            "--region", region, "--start-time", fmt(start), "--end-time", fmt(end),
            "--max-results", "50", "--no-paginate")
    events, tokens, token = [], set(), None
    for _ in range(MAX_PAGES):
        next_page = ("--next-token", token) if token is not None else ()
        response = aws.call("cloudtrail", "lookup-events", *args, *next_page, region=region)
        for row in response["Events"]:
            event = json.loads(row["CloudTrailEvent"])
            if (event["eventID"] != row["EventId"] or event["eventSource"] != row["EventSource"]
                    or event["eventName"] != row["EventName"]
                    or parse_time(event["eventTime"]) != parse_time(row["EventTime"])):
                raise CollectionError("CloudTrail event identifiers did not match the lookup")
            events.append(event)
        token = response.get("NextToken")
        if token is None:
            return events
        if not token or token in tokens:
            raise CollectionError("CloudTrail event history returned an invalid pagination token")
        tokens.add(token)
    raise LookupPageLimit(events)


def summarize(events, *, region, owner, start, end, history):
    """Keep distinct event IDs and group the in-scope writes by actor and action."""
    by_id, groups, excluded = {}, defaultdict(list), 0
    for event in events:
        when = parse_time(event["eventTime"])
        if (event["awsRegion"] != region or not start <= when < end
                or event.get("recipientAccountId", owner) != owner):
            excluded += 1
            continue
        category = event.get("eventCategory")
        management = event.get("managementEvent")
        if (category and category != "Management") or management is False:
            excluded += 1
            continue
        if category is None and management is None and not history:
            raise CollectionError("trail log record did not identify its event category")
        if event.get("errorCode") or event.get("errorMessage"):
            excluded += 1
            continue
        read_only = event.get("readOnly")
        if read_only in (True, "true"):
            excluded += 1
            continue
        if read_only not in (False, "false") and not (history and read_only is None):
            raise CollectionError("CloudTrail did not identify whether an event was a write")
        principal = actor(event.get("userIdentity") or {}, owner, event.get("eventType"))
        key = (principal, event["eventSource"], event["eventName"])
        event_id = event["eventID"]
        if event_id in by_id:
            if by_id[event_id] != (key, when):
                raise CollectionError("CloudTrail returned conflicting observations for the same event")
            excluded += 1
            continue
        by_id[event_id] = (key, when)
        groups[key].append(when)
    return [
        {"actor": principal, "event_source": source, "event_name": name,
         "count": len(times), "first": fmt(min(times)), "last": fmt(max(times))}
        for (principal, source, name), times in sorted(groups.items())
    ], excluded
