"""Read scoped Loki log records through the existing signed telemetry gateway."""
import json

from collectors.prometheus import Metrics
from collectors.runtime import CollectionError

NANOSECOND = 1_000_000_000
PAGE_SIZE = 500
MAX_PAGES = 128
MIN_SLICE = NANOSECOND


class Loki(Metrics):
    def records(self, labels, text, start, end):
        match = ",".join(f"{key}={json.dumps(value)}" for key, value in labels.items())
        data = self._get("/loki/api/v1/query_range",
                         {"query": "{" + match + "} |= " + json.dumps(text), "direction": "forward",
                          "limit": PAGE_SIZE, "start": start, "end": end})
        return _entries(data, labels, start, end)


def _entries(data, labels, start, end):
    if data.get("resultType") != "streams" or not isinstance(data.get("result"), list):
        raise CollectionError("Loki did not return log streams")
    rows = []
    for group in data["result"]:
        if any(group["stream"].get(key) != value for key, value in labels.items()):
            raise CollectionError("Loki returned a stream outside the requested labels")
        for value in group["values"]:
            # Some Loki versions append structured metadata after the log line.
            timestamp, line = value[:2]
            if not isinstance(timestamp, str) or not timestamp.isascii() or not timestamp.isdecimal():
                raise CollectionError("Loki returned an invalid log timestamp")
            observed = int(timestamp)
            if not start <= observed < end or not isinstance(line, str):
                raise CollectionError("Loki returned an invalid or out-of-window log entry")
            rows.append((observed, line))
    return rows


def read_window(client, labels, text, start, end):
    """Refine capped ranges without discarding rows from any unfinished range."""
    pending = [(start, end, [])]
    rows, complete, requests = [], True, 0
    while pending:
        lower, upper, sample = pending.pop()
        if requests == MAX_PAGES:
            rows.extend(sample)
            complete = False
            continue
        page = client.records(labels, text, lower, upper)
        requests += 1
        if len(page) < PAGE_SIZE:
            rows.extend(page)
        elif upper - lower > MIN_SLICE:
            middle = (upper + lower) // 2
            pending.append((middle, upper, [row for row in page if row[0] >= middle]))
            pending.append((lower, middle, [row for row in page if row[0] < middle]))
        else:
            rows.extend(page)
            complete = False
    return rows, complete
