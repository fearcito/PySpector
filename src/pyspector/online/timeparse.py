"""Strict parsing of relative durations and timestamps for ``--since`` style options.

Invariants:
* ``parse_duration`` accepts only ``<int><unit>`` groups (units ``s m h d w``, case-insensitive,
  concatenated like ``1h30m``); bare numbers, signs, fractions, unknown units, empty text and a
  zero total are rejected with ``ValueError``.
* ``parse_timestamp`` always returns a timezone-aware UTC ``datetime``; naive inputs are UTC.
* ``parse_since`` accepts either form and resolves a duration against an explicit ``now``.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400}
_GROUP = re.compile(r"(\d{1,9})([smhdwSMHDW])")
_FULL = re.compile(r"^(?:\d{1,9}[smhdwSMHDW])+$")
_MAX_SECONDS = 20 * 365 * 86400


def parse_duration(text: str) -> timedelta:
    """``'24h'``, ``'7d'``, ``'90m'``, ``'2w'``, ``'1h30m'`` -> ``timedelta`` (strictly positive)."""
    if not isinstance(text, str):
        raise ValueError("duration must be a string, got %r" % (type(text).__name__,))
    raw = text.strip()
    if not _FULL.match(raw):
        raise ValueError("invalid duration %r (expected e.g. 24h, 7d, 90m, 2w, 1h30m)" % text)
    total = sum(int(n) * _UNITS[u.lower()] for n, u in _GROUP.findall(raw))
    if total <= 0:
        raise ValueError("duration must be positive: %r" % text)
    if total > _MAX_SECONDS:
        raise ValueError("duration too large: %r" % text)
    return timedelta(seconds=total)


def looks_like_duration(text: str) -> bool:
    return isinstance(text, str) and bool(_FULL.match(text.strip()))


def parse_timestamp(text: str) -> datetime:
    """ISO-8601 date or datetime (``Z`` or numeric offset accepted) -> aware UTC datetime."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("invalid timestamp %r" % (text,))
    raw = text.strip()
    if raw[-1] in "zZ":
        raw = raw[:-1] + "+00:00"
    # Python 3.9 fromisoformat is picky: normalise "+0000" and fractional seconds length.
    match = re.match(r"^(.*?)([+-]\d{2})(\d{2})$", raw) if "T" in raw or " " in raw else None
    if match and ":" not in raw[-5:]:
        raw = "%s%s:%s" % match.groups()
    frac = re.match(r"^(.*T\d{2}:\d{2}:\d{2})\.(\d+)(.*)$", raw)
    if frac:
        raw = "%s.%s%s" % (frac.group(1), (frac.group(2) + "000000")[:6], frac.group(3))
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        raise ValueError("invalid timestamp %r (expected ISO-8601)" % text) from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_since(text: str, now: Optional[datetime] = None) -> datetime:
    """A duration (``24h`` = 24 hours before ``now``) or an absolute timestamp -> aware UTC datetime."""
    if looks_like_duration(text):
        current = now if now is not None else datetime.now(timezone.utc)
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        return current.astimezone(timezone.utc) - parse_duration(text)
    return parse_timestamp(text)


def format_github_time(moment: datetime) -> str:
    """Search-API form ``YYYY-MM-DDTHH:MM:SSZ``."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
