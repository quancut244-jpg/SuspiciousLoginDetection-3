"""Validation helpers for CSV login records."""
from datetime import datetime
import ipaddress

REQUIRED_COLUMNS = {"timestamp", "username", "ip_address", "status"}


def validate_record(row: dict, row_number: int):
    """Return (record, error). Invalid rows are rejected, not silently accepted."""
    from src.models import LoginRecord

    missing = [field for field in REQUIRED_COLUMNS if not row.get(field)]
    if missing:
        return None, f"Row {row_number}: missing value(s): {', '.join(sorted(missing))}"

    try:
        timestamp = datetime.fromisoformat(row["timestamp"].strip())
    except (ValueError, TypeError):
        return None, f"Row {row_number}: invalid timestamp"

    username = row["username"].strip()
    ip_text = row["ip_address"].strip()
    status = row["status"].strip().upper()

    if not username:
        return None, f"Row {row_number}: empty username"

    try:
        ip_address = str(ipaddress.ip_address(ip_text))
    except ValueError:
        return None, f"Row {row_number}: invalid IP address"

    if status not in {"SUCCESS", "FAILURE"}:
        return None, f"Row {row_number}: status must be SUCCESS or FAILURE"

    return LoginRecord(timestamp, username, ip_address, status), None
