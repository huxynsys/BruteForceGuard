"""CSV export of alerts for reports and spreadsheets.

Usernames and other fields come from attackers. A cell that starts with
``=``, ``+``, ``-``, ``@``, a tab or a carriage return is run as a formula by
Excel and LibreOffice, so such text is prefixed with an apostrophe (OWASP
"CSV injection" guidance).
"""
from __future__ import annotations

import csv
import io
from collections.abc import Iterable
from typing import Any

COLUMNS = (
    "id",
    "created_at",
    "severity",
    "status",
    "alert_type",
    "source_ip",
    "username",
    "service",
    "risk_score",
    "risk_level",
    "mitre_technique",
    "confidence",
    "title",
    "status_updated_by",
)

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value: Any) -> Any:
    """Return a cell value that a spreadsheet will not execute."""
    if value is None:
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    text = value.isoformat() if hasattr(value, "isoformat") else str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def alerts_to_csv(alerts: Iterable[Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    for alert in alerts:
        writer.writerow([safe_cell(getattr(alert, column, None)) for column in COLUMNS])
    return buffer.getvalue()
