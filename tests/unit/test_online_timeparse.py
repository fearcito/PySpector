from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from pyspector.online.timeparse import (format_github_time, looks_like_duration, parse_duration, parse_since,
                                        parse_timestamp)

NOW = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("text,expected", [
    ("24h", timedelta(hours=24)), ("7d", timedelta(days=7)), ("90m", timedelta(minutes=90)),
    ("2w", timedelta(weeks=2)), ("30s", timedelta(seconds=30)), ("1h30m", timedelta(minutes=90)),
    (" 5M ", timedelta(minutes=5)), ("1D12H", timedelta(hours=36)),
])
def test_duration_valid(text, expected):
    assert parse_duration(text) == expected


@pytest.mark.parametrize("text", ["", "  ", "24", "h", "-5h", "+5h", "1.5h", "5x", "0h", "0s0m", "1 h", "h5",
                                  "5h junk", "99999999999d", "1y", "24hours"])
def test_duration_invalid(text):
    with pytest.raises(ValueError):
        parse_duration(text)


def test_duration_non_string():
    with pytest.raises(ValueError):
        parse_duration(24)  # type: ignore[arg-type]


def test_looks_like_duration():
    assert looks_like_duration("24h") and not looks_like_duration("2026-01-01") and not looks_like_duration(None)


@pytest.mark.parametrize("text,expected", [
    ("2026-01-02T03:04:05Z", datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)),
    ("2026-01-02T03:04:05+00:00", datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)),
    ("2026-01-02T03:04:05", datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)),
    ("2026-01-02", datetime(2026, 1, 2, tzinfo=timezone.utc)),
    ("2026-01-02T05:04:05+02:00", datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)),
    ("2026-01-02T05:04:05+0200", datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)),
    ("2026-01-02T03:04:05.5Z", datetime(2026, 1, 2, 3, 4, 5, 500000, tzinfo=timezone.utc)),
    ("2026-01-02 03:04:05z", datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)),
])
def test_timestamp_valid(text, expected):
    got = parse_timestamp(text)
    assert got == expected and got.utcoffset() == timedelta(0)


@pytest.mark.parametrize("text", ["", "yesterday", "2026-13-01", "2026-01-32T00:00:00Z", "24h", None])
def test_timestamp_invalid(text):
    with pytest.raises(ValueError):
        parse_timestamp(text)  # type: ignore[arg-type]


def test_since_duration_and_absolute():
    assert parse_since("24h", NOW) == NOW - timedelta(hours=24)
    assert parse_since("2026-02-01", NOW) == datetime(2026, 2, 1, tzinfo=timezone.utc)
    assert parse_since("1w", NOW.replace(tzinfo=None)) == NOW - timedelta(weeks=1)
    with pytest.raises(ValueError):
        parse_since("soon", NOW)


def test_format_github_time():
    assert format_github_time(NOW) == "2026-03-01T12:00:00Z"
    assert format_github_time(datetime(2026, 3, 1, 14, 0, tzinfo=timezone(timedelta(hours=2)))) == "2026-03-01T12:00:00Z"
