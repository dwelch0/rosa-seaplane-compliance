import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collectors import runtime


class EvidenceEnvelope(unittest.TestCase):
    def test_state_evidence_has_utc_timestamp_at_second_precision(self):
        now = datetime(2026, 12, 9, 20, 50, 18, 123456, tzinfo=timezone.utc)
        with patch.dict(runtime.os.environ, {"RSC_CHECK": "example"}, clear=True), \
                patch.object(runtime, "datetime") as clock:
            clock.now.return_value = now
            evidence = runtime.envelope("logical-target", regions=[{"name": "one"}])
        clock.now.assert_called_once_with(timezone.utc)
        self.assertEqual(evidence, {"check": "example", "target": "logical-target",
                                    "collected_at": "2026-12-09T20:50:18Z",
                                    "regions": [{"name": "one"}]})

    def test_event_evidence_carries_runner_supplied_day(self):
        with patch.dict(runtime.os.environ, {"RSC_CHECK": "example", "RSC_DATE": "2026-12-08"}):
            self.assertEqual(runtime.envelope("logical-target")["covers_date"], "2026-12-08")

    def test_compact_evidence_preserves_every_fact(self):
        evidence = {"target": "example", "policies": {"sample": [{"actions": ["iam:read"]}]}}
        with tempfile.TemporaryDirectory() as temporary, patch.object(sys, "argv", ["collect", "example"]):
            outputs = []
            for compact in (False, True):
                output = Path(temporary) / f"{compact}.json"
                with patch.dict(runtime.os.environ, {"RSC_OUT": str(output)}):
                    runtime.run(lambda target: evidence, compact=compact)
                outputs.append(output.read_text())
        self.assertEqual([json.loads(output) for output in outputs], [evidence, evidence])
        self.assertLess(len(outputs[1]), len(outputs[0]))
