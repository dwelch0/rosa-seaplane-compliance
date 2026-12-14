"""Resolve a private registry account from the deployment's declared sources."""
import hashlib
import json
import os
import re
from pathlib import Path

from collectors.aws.client import AwsError

ROOT = Path(__file__).resolve().parents[2]


def _parameter(aws, name, region):
    try:
        account = aws.call("ssm", "get-parameter", "--name", name, "--region", region,
                           region=region)["Parameter"]["Value"]
    except AwsError:
        return None, "unavailable"
    if re.fullmatch(r"[0-9]{12}", account):
        return account, "resolved"
    return None, "invalid"


def _deployment_file(settings):
    override = os.environ.get("RSC_ECR_ACCOUNT_FILE")
    relative = settings.get("ecr-account-file")
    if not override and not relative:
        return None, "not-configured", None
    path = Path(override) if override else ROOT.parent / "rosa-seaplane-internal" / relative
    try:
        contents = path.read_bytes()
        account = str(json.loads(contents)["ecr_account_id"])
    except OSError:
        return None, "unavailable", None
    except (ValueError, KeyError, TypeError):
        return None, "invalid", None
    if not re.fullmatch(r"[0-9]{12}", account):
        return None, "invalid", None
    return account, "resolved", hashlib.sha256(contents).hexdigest()


def registry_account(aws, settings, region):
    """Report source status without copying the parameter or file's raw contents."""
    account, parameter = _parameter(aws, settings["ecr-account-parameter"], region)
    if account is not None:
        return account, {"parameter": parameter, "deployment_file": "unused", "file_sha256": None}
    account, deployment, digest = _deployment_file(settings)
    return account, {"parameter": parameter, "deployment_file": deployment, "file_sha256": digest}
