"""UTC time helpers. Every instant in the package is an integer count of seconds since the epoch."""

from __future__ import annotations

import calendar
from datetime import UTC, datetime


def parse_iso(text: str) -> int:
    """Parse an ISO-8601 timestamp; a missing zone means UTC."""
    value = datetime.fromisoformat(text.strip())
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return calendar.timegm(value.astimezone(UTC).timetuple())


def format_iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_sigtime(text: str) -> int:
    """RRSIG time field: YYYYMMDDHHMMSS (UTC) or a plain integer."""
    if len(text) == 14 and text.isdigit():
        return calendar.timegm(datetime.strptime(text, "%Y%m%d%H%M%S").timetuple())
    return int(text)


def format_sigtime(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y%m%d%H%M%S")


def parse_duration(text: str) -> int:
    """Zone-file TTL syntax: 3600, 1h, 2d, 1w2d3h ..."""
    if text.isdigit():
        return int(text)
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    total, digits = 0, ""
    for ch in text.lower():
        if ch.isdigit():
            digits += ch
        elif ch in units and digits:
            total += int(digits) * units[ch]
            digits = ""
        else:
            raise ValueError(f"bad duration {text!r}")
    if digits:
        raise ValueError(f"bad duration {text!r}")
    return total
