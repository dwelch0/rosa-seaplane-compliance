"""Read IAM credentials and normalize the account credential report."""
import base64
import csv
import io
import time

from collectors.aws.client import Aws

REQUIRED = ("user", "access_key_1_active", "access_key_2_active")
ROOT_ROW = "<root_account>"


class ReportError(ValueError):
    pass


def parse_bool(value: str, column: str, user: str) -> bool:
    v = (value or "").strip().lower()
    if v in ("true", "false"):
        return v == "true"
    # "N/A" and "not_supported" mean the column does not apply to this principal.
    if v in ("n/a", "not_supported"):
        return False
    raise ReportError(f"unexpected value {value!r} in {column} for {user!r}")


def credential_report_principals(report: dict) -> list:
    try:
        text = base64.b64decode(report["Content"]).decode()
    except (KeyError, ValueError, UnicodeDecodeError) as e:
        raise ReportError(f"credential report content is missing or unreadable: {e}") from None
    reader = csv.DictReader(io.StringIO(text))
    missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
    if missing:
        raise ReportError(f"credential report is missing columns: {', '.join(missing)}")
    principals = []
    for row in reader:
        user = row["user"]
        credentials = [
            {"active": parse_bool(row[column], column, user)}
            for column in REQUIRED[1:]
        ]
        principal = {"principal_type": "root" if user == ROOT_ROW else "iam-user",
                     "name": "root" if user == ROOT_ROW else user, "credentials": credentials}
        password = (row.get("password_enabled") or "").strip().lower()
        if user != ROOT_ROW and password in ("true", "false"):
            principal["console_password_enabled"] = password == "true"
        principals.append(principal)
    if not any(p["principal_type"] == "root" for p in principals):
        raise ReportError("credential report has no root row; it is not a complete inventory")
    return principals


def account_summary(aws: Aws) -> dict:
    return aws.call("iam", "get-account-summary")["SummaryMap"]


def credential_report(aws: Aws, tries: int, wait: float) -> dict:
    for attempt in range(tries):
        state = aws.call("iam", "generate-credential-report")["State"]
        if state == "COMPLETE":
            return aws.call("iam", "get-credential-report")
        if attempt + 1 < tries:
            time.sleep(wait)
    raise ReportError("credential report not ready")
