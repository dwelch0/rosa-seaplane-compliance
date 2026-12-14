"""Read completed run folders and count the latest result for each UTC day."""
import json
import re
from collections import Counter, defaultdict
from datetime import date, timedelta

from lib.day_window import fmt, parse_time

REPORT_DAYS = 365
LOCAL_RULE = "runner.registers-local"


def completed_records(root):
    """Read only published run folders, including partial runs."""
    for path in sorted((root / "runs").glob("*/*/results.json")):
        if not re.fullmatch(r"\d{8}T\d{6}Z", path.parent.name):
            continue
        record = json.loads(path.read_text())
        if record["run_id"] != path.parent.name or record["covers_date"] != path.parent.parent.name:
            raise ValueError(f"run identity differs from its folder: {path}")
        yield record


def records(root):
    runs = list(completed_records(root))
    if not runs:
        raise ValueError("no completed run yet. Run make run first.")
    return sorted(runs, key=lambda rec: rec["run_id"])


def latest_by_day(runs):
    return {rec["covers_date"]: rec for rec in sorted(runs, key=lambda r: r["run_id"])}


def daily_result(keys, run):
    if not run or not keys:
        return "not_run"
    results = [run["checks"].get(key, {}).get("result") for key in keys]
    if "fail" in results:
        return "fail"
    if all(result == "pass" for result in results):
        return "pass"
    return "unknown" if any(results) else "not_run"


def metrics(requirements, runs, now):
    end = now.date() - timedelta(days=1)
    days = [(end - timedelta(days=n)).isoformat() for n in reversed(range(REPORT_DAYS))]
    by_day = latest_by_day(runs)
    values = {}
    for key, linked in requirements.items():
        daily = {day: daily_result(linked, by_day.get(day)) for day in days}
        item = {"daily": daily}
        for size in [30, 365]:
            counts = Counter(daily[d] for d in days[-size:])
            item[f"last_{size}"] = {s: counts[s] for s in ("pass", "fail", "unknown", "not_run")}
        values[key] = item
    return {"generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "days": days, "ksis": values}


def alarms(runs, today):
    dates = sorted({date.fromisoformat(run["covers_date"]) for run in runs})
    newest = max(runs, key=lambda run: run["run_id"])
    age = (today - timedelta(days=1) - date.fromisoformat(newest["covers_date"])).days
    messages = []
    if age > 1:
        messages.append(f"{'ALERT' if age > 3 else 'WARN'}: newest evidence day is {age} days behind yesterday.")
    for prev, cur in zip(dates, dates[1:]):
        if (cur - prev).days > 3:
            messages.append(f"ALERT: {prev} and {cur} are {(cur - prev).days} days apart.")
    return messages


def _result_rows(run, inventory):
    for (check, target), kind in inventory.items():
        result = run["checks"].get(check)
        if result is None or result["kind"] != kind:
            continue
        if target in result["targets"]:
            yield (check, target, kind), result["targets"][target]


def _complete(result, local):
    status = result["result"]
    denials = result.get("denials", ())
    if status in ("pass", "fail"):
        # Older reports predate the separate coverage field.
        if "evidence_coverage" not in result:
            return all(denial["kind"] != "incomplete" for denial in denials)
        return result["evidence_coverage"] == "complete"
    # This synthetic denial only marks register provenance. The source ran.
    return local and status == "incomplete" and {denial["rule"] for denial in denials} == {LOCAL_RULE}


def _identities(result):
    by_rule = defaultdict(set)
    for denial in result.get("denials", ()):
        if denial["rule"] != LOCAL_RULE:
            by_rule[denial["rule"], denial["kind"]].add(denial.get("resource_key"))
    return by_rule


def _still_observed(identity, seen):
    rule, kind, key = identity
    keys = seen.get((rule, kind), ())
    return bool(keys) and (key is None or None in keys or key in keys)


def _observe(active, check, target, day, at, seen, complete):
    if complete:
        for identity in tuple(active):
            if not _still_observed(identity, seen):
                yield {**active.pop(identity), "closed_at": at}

    for (rule, kind), keys in seen.items():
        for resource_key in keys:
            identity = rule, kind, resource_key
            finding = active.setdefault(identity, {"check": check, "target": target, "rule": rule, "kind": kind,
                                                  "resource_key": resource_key, "event_day": day,
                                                  "first_seen": at, "closed_at": None})
            finding["last_seen"] = at


def _missing_windows(first, through, complete):
    start = first
    for current in sorted(day for day in complete if first <= day <= through):
        if current > start:
            yield _gap(start, current - timedelta(days=1))
        start = current + timedelta(days=1)
    if start <= through:
        yield _gap(start, through)


def _gap(first, last):
    return {"first_day": first.isoformat(), "last_day": last.isoformat(), "days": (last - first).days + 1}


def finding_history(runs, inventory, environment, through):
    """Report closure only from a single full run covering the relevant scope."""
    active, closed, complete_days, observed_days = defaultdict(dict), [], set(), set()
    eligible = (run for run in runs if run["environment"] == environment and run["covers_date"] <= through.isoformat())
    ordered = sorted(eligible, key=lambda run: (parse_time(run["finished_at"]), run["run_id"]))
    for run in ordered:
        rows = list(_result_rows(run, inventory))
        if not rows:
            continue
        day = date.fromisoformat(run["covers_date"])
        observed_days.add(day)
        local = run.get("registers") == "local"
        complete = len(rows) == len(inventory) and all(_complete(result, local) for _, result in rows)
        if complete:
            complete_days.add(day)
        at = fmt(parse_time(run["finished_at"]))
        for (check, target, kind), result in rows:
            event_day = day.isoformat() if kind == "event" else None
            closures = list(_observe(active[check, target, event_day], check, target, event_day, at,
                                     _identities(result), complete))
            if day == through:
                closed.extend(closures)

    earliest = through - timedelta(days=REPORT_DAYS - 1)
    first = max(earliest, min(observed_days, default=earliest))
    findings = sorted([*closed, *(row for bucket in active.values() for row in bucket.values())],
                      key=lambda row: (row["check"], row["target"], row["rule"], row["kind"], row["resource_key"] or "",
                                       row["event_day"] or "", row["first_seen"], row["last_seen"]))
    return findings, list(_missing_windows(first, through, complete_days))
