import json
import sys
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tool import history


class HistoryTests(unittest.TestCase):
    def test_latest_per_day_and_missing_days(self):
        def record(day, start, **checks):
            return {"covers_date": day, "run_id": start, "checks": {k: {"result": v} for k,v in checks.items()}}
        runs = [record("2026-10-10", "1", a="error", b="fail"), record("2026-10-11", "2", a="pass"),
                record("2026-10-11", "3", a="pass", b="pass"), record("2026-10-15", "4", a="pass", b="incomplete")]
        series = history.metrics({"KSI": ["a", "b"], "empty": []}, runs, datetime(2026,10,18,tzinfo=timezone.utc))
        self.assertEqual(len(series["days"]), 365)
        self.assertEqual(series["ksis"]["KSI"]["last_30"], dict(fail=1, unknown=1, not_run=27, **{"pass":1}))
        self.assertEqual(series["ksis"]["empty"]["last_365"]["not_run"], 365)
        self.assertEqual(history.daily_result(["a","b"], runs[1]), "unknown")
        self.assertEqual(len(history.alarms(runs,date(2026,10,21))), 2)


    def test_completed_reader_ignores_unpublished_runs_and_preserves_no_history_error(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            staging = root / "runs" / "2026-10-10" / ".tmp-20261010T010000Z"
            staging.mkdir(parents=True)
            (staging / "results.json").write_text("unfinished")
            self.assertEqual(list(history.completed_records(root)), [])
            with self.assertRaisesRegex(ValueError, "no completed run"):
                history.records(root)

            published = staging.with_name(staging.name.removeprefix(".tmp-"))
            staging.rename(published)
            record = {"run_id": published.name, "covers_date": published.parent.name}
            (published / "results.json").write_text(json.dumps(record))
            self.assertEqual(history.records(root), [record])
            (published / "results.json").write_text(json.dumps({**record, "covers_date": "2026-10-09"}))
            with self.assertRaisesRegex(ValueError, "run identity differs"):
                history.records(root)
