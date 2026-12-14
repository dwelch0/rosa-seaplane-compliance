import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from tests.fakes import set_env
from tool import history


DAY = "2026-01-08"
STATE = "state-source"
EVENT = "event-source"
DENIAL = {"rule": "example.action", "kind": "violation", "message": "example finding"}
DEVELOPMENT = {"rule": history.LOCAL_RULE, "kind": "incomplete", "message": "local fixture"}
CATALOG = {
    STATE: {"frequency": "daily", "kind": "state", "targets": "repos"},
    EVENT: {"frequency": "daily", "kind": "event", "targets": "accounts"},
    "findings-resolved-in-time": {"frequency": "daily", "kind": "event", "targets": "accounts",
                                "account-from": "boundary"},
    "weekly-source": {"frequency": "weekly", "kind": "state", "targets": "repos"},
}
CONFIG = {"name": "example", "repos": ["example/repo"], "accounts": [{"name": "example-account"}],
          "thresholds": {"finding-deadline-days": {"violation": 7, "incomplete": 3}, "missed-run-days": 3}}


def result(*denials, error=False):
    kinds = {denial["kind"] for denial in denials}
    verdict = "error" if error else "fail" if "violation" in kinds else "incomplete" if kinds else "pass"
    return {"result": verdict, "evidence_coverage": "incomplete" if error or "incomplete" in kinds else "complete",
            "denials": denials}


class FindingHistoryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.collect = runpy.run_path(str(CHECK / "collect"))["collect"]
        self.enterContext(set_env(RSC_ROOT=self.root, RSC_CHECK="findings-resolved-in-time", RSC_DATE=DAY))
        self.enterContext(patch("tool.environment.load", return_value=CONFIG))
        self.enterContext(patch("tool.checks.load", return_value=CATALOG))

    def publish(self, day, at, state=None, event=None, environment="example", **metadata):
        identifier = at.replace("-", "").replace(":", "")
        folder = self.root / "runs" / day / identifier
        folder.mkdir(parents=True)
        checks = {}
        if state is not None:
            checks[STATE] = {"kind": "state", "targets": {"example/repo": state}}
        if event is not None:
            checks[EVENT] = {"kind": "event", "targets": {"example-account": event}}
        doc = {"run_id": identifier, "covers_date": day, "finished_at": at, "environment": environment, "checks": checks}
        (folder / "results.json").write_text(json.dumps({**doc, **metadata}))
        return folder

    def test_quiet_complete_day_survives_later_filtered_reruns(self):
        self.publish("2026-01-02", "2026-01-03T03:00:00Z", result(), result(DEVELOPMENT), registers="local")
        self.publish(DAY, "2026-01-09T03:00:00Z", result(), result())
        self.publish(DAY, "2026-01-09T04:00:00Z", result())
        self.publish("2026-01-04", "2026-01-05T03:00:00Z", result(), result(), environment="other")
        evidence = self.collect("example-account")
        self.assertEqual(evidence["missing"], [{"first_day": "2026-01-03", "last_day": "2026-01-07", "days": 5}])
        self.assertEqual(evidence["findings"], [])
        self.assertEqual(evidence["expected"], {"deadline_days": {"violation": 7, "incomplete": 3}, "missed_run_days": 3})

    def test_separate_check_runs_do_not_complete_the_day_or_close_a_state_finding(self):
        changed = {**DENIAL, "message": "new diagnostic count for same rule"}
        self.publish("2026-01-06", "2026-01-07T03:00:00Z", result(DENIAL), result())
        self.publish("2026-01-07", "2026-01-08T03:00:00Z", result(changed))
        self.publish(DAY, "2026-01-09T03:00:00Z", result())
        self.publish(DAY, "2026-01-09T04:00:00Z", event=result())
        evidence = self.collect("example-account")
        self.assertEqual(evidence["missing"], [{"first_day": "2026-01-07", "last_day": DAY, "days": 2}])
        self.assertEqual(evidence["findings"], [{
            "check": STATE, "target": "example/repo", "rule": DENIAL["rule"], "kind": "violation",
            "resource_key": None, "event_day": None, "first_seen": "2026-01-07T03:00:00Z",
            "last_seen": "2026-01-08T03:00:00Z", "closed_at": None,
        }])

    def test_explicit_resource_keys_close_independently_and_reopen(self):
        first, second = ({**DENIAL, "resource_key": key} for key in ("first", "second"))
        self.publish("2026-01-07", "2026-01-08T03:00:00Z", result(first, second), result())
        self.publish(DAY, "2026-01-09T03:00:00Z", result(second), result())
        self.publish(DAY, "2026-01-09T04:00:00Z", result(first, second))
        records = self.collect("example-account")["findings"]
        self.assertEqual([(r["resource_key"], r["first_seen"], r["closed_at"]) for r in records], [
            ("first", "2026-01-08T03:00:00Z", "2026-01-09T03:00:00Z"),
            ("first", "2026-01-09T04:00:00Z", None), ("second", "2026-01-08T03:00:00Z", None),
        ])

    def test_real_partial_evidence_and_unkeyed_rows_cannot_close_a_specific_resource(self):
        failure = {**DENIAL, "resource_key": "specific"}
        gap = {**DENIAL, "rule": "example.coverage", "kind": "incomplete"}
        self.publish("2026-01-06", "2026-01-07T03:00:00Z", result(failure), result())
        self.publish("2026-01-07", "2026-01-08T03:00:00Z", result(gap), result())
        self.publish(DAY, "2026-01-09T03:00:00Z", result(DENIAL), result())
        records = self.collect("example-account")["findings"]
        self.assertEqual([(r["resource_key"], r["closed_at"]) for r in records],
                         [(None, None), ("specific", None), (None, "2026-01-09T03:00:00Z")])

    def test_later_quiet_event_day_cannot_close_original_event(self):
        self.publish("2026-01-07", "2026-01-08T03:00:00Z", result(), result(DENIAL))
        self.publish(DAY, "2026-01-09T03:00:00Z", result(), result())
        finding, = self.collect("example-account")["findings"]
        self.assertEqual((finding["event_day"], finding["closed_at"]), ("2026-01-07", None))

    def test_same_day_full_event_replay_retains_first_last_and_closure_timestamps(self):
        self.publish(DAY, "2026-01-09T03:00:00Z", result(), result(DENIAL))
        self.publish(DAY, "2026-01-10T03:00:00Z", result(), result(DENIAL))
        self.publish(DAY, "2026-01-28T03:00:00Z", result(), result())
        finding, = self.collect("example-account")["findings"]
        self.assertEqual((finding["event_day"], finding["first_seen"], finding["last_seen"], finding["closed_at"]),
                         (DAY, "2026-01-09T03:00:00Z", "2026-01-10T03:00:00Z", "2026-01-28T03:00:00Z"))

    def test_legacy_reports_distinguish_mixed_findings_from_complete_failures(self):
        gap = {**DENIAL, "rule": "example.coverage", "kind": "incomplete"}
        fail, mixed, quiet = (result(*denials) for denials in ((DENIAL,), (DENIAL, gap), ()))
        for row in (fail, mixed, quiet):
            del row["evidence_coverage"]
        self.publish("2026-01-07", "2026-01-08T03:00:00Z", fail, quiet)
        self.publish(DAY, "2026-01-09T03:00:00Z", mixed, quiet)
        self.publish("2026-01-09", "2026-01-10T03:00:00Z", quiet, quiet)
        evidence = self.collect("example-account")
        self.assertEqual(evidence["missing"], [{"first_day": DAY, "last_day": DAY, "days": 1}])
        self.assertEqual({row["rule"] for row in evidence["findings"]}, {DENIAL["rule"], gap["rule"]})

    def test_empty_archive_preserves_gap_and_malformed_published_report_raises(self):
        self.assertEqual(self.collect("example-account")["missing"][0]["days"], 365)
        folder = self.publish(DAY, "2026-01-09T03:00:00Z", result(), result())
        (folder / "results.json").write_text("{}")
        with self.assertRaises(KeyError):
            self.collect("example-account")
