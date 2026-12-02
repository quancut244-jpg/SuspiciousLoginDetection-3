"""Data models used by the Suspicious Login Detection System."""
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class LoginRecord:
    timestamp: datetime
    username: str
    ip_address: str
    status: str


@dataclass
class LoadResult:
    records: list[LoginRecord]
    rejected_rows: list[str]
