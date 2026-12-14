"""Common entry point for executable Python collectors."""
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

from lib.day_window import fmt


class CollectionError(RuntimeError):
    pass


def mask_account_ids(text):
    return re.sub(r"[0-9]{12}", "<ID>", text)


def check_limits(module):
    return yaml.safe_load(Path(module).with_name("check.yaml").read_text())["limits"]


def envelope(target, **fields):
    """Add the collector contract metadata to the observed fields."""
    evidence = {**fields, "check": os.environ["RSC_CHECK"], "target": target,
                "collected_at": fmt(datetime.now(timezone.utc))}
    if date := os.environ.get("RSC_DATE"):
        evidence["covers_date"] = date
    return evidence


def run(collect, *, compact=False):
    if len(sys.argv) != 2:
        sys.exit("usage: collect <target>")
    try:
        evidence = collect(sys.argv[1])
        output = json.dumps(evidence, separators=(",", ":")) if compact else json.dumps(evidence, indent=2)
        Path(os.environ["RSC_OUT"]).write_text(output + "\n")
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        sys.exit(f"ERROR: {mask_account_ids(str(error))}")
