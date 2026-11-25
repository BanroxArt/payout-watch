"""Low-monitoring windows: weekends, holidays, nights and dates you add.

CERT-In reports that the payout API attacks it tracked were "timed to coincide
with holidays, weekends and other low-monitoring windows" (CIAD-2026-0058).
This module answers two questions in the policy's local time zone: is this
instant inside such a window, and which windows are coming up.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from zoneinfo import ZoneInfo

from payoutwatch.holidays import MAX_YEAR, MIN_YEAR, federal_reserve_holidays
from payoutwatch.model import Policy


def _holiday_names(day: dt.date) -> list[str]:
    if not MIN_YEAR <= day.year <= MAX_YEAR:
        return []
    return [name for d, name in federal_reserve_holidays(day.year) if d == day]


def day_labels(day: dt.date, policy: Policy) -> list[str]:
    """Why a whole local calendar day counts as low coverage, possibly empty."""
    out: list[str] = []
    if policy.federal_holidays:
        out += _holiday_names(day)
    if day in policy.extra_dates:
        out.append("listed date")
    if policy.weekends and day.weekday() >= 5:
        out.append("weekend")
    return out


def _in_night(t: dt.time, night: tuple[dt.time, dt.time]) -> bool:
    start, end = night
    if start == end:
        return False
    if start < end:
        return start <= t < end
    return t >= start or t < end


def labels_at(ts: dt.datetime, policy: Policy) -> list[str]:
    """Labels for an instant. Empty when the instant is in normal coverage."""
    local = ts.astimezone(ZoneInfo(policy.timezone))
    out = day_labels(local.date(), policy)
    if policy.night is not None and _in_night(local.time(), policy.night):
        out.append("night")
    return out


@dataclass(frozen=True, slots=True)
class Window:
    start: dt.datetime
    end: dt.datetime
    labels: tuple[str, ...]

    @property
    def hours(self) -> float:
        # Same-zone aware datetimes subtract as wall clock in Python, which loses
        # or gains the DST hour. Go through UTC.
        span = self.end.astimezone(dt.UTC) - self.start.astimezone(dt.UTC)
        return span.total_seconds() / 3600


def upcoming(start: dt.date, days: int, policy: Policy, nights: bool = False) -> list[Window]:
    """Contiguous low-coverage windows from ``start`` for ``days`` local days.

    Whole days merge with neighbours (Thanksgiving, the listed Friday and the
    weekend become one window). With ``nights`` the overnight hours between
    normal days are listed too, and merge into adjacent day windows.
    """
    if days < 1:
        raise ValueError("days must be at least 1")
    tz = ZoneInfo(policy.timezone)
    spans: list[tuple[dt.datetime, dt.datetime, tuple[str, ...]]] = []
    for i in range(days):
        day = start + dt.timedelta(days=i)
        lo = dt.datetime.combine(day, dt.time(0), tz)
        hi = dt.datetime.combine(day + dt.timedelta(days=1), dt.time(0), tz)
        labels = day_labels(day, policy)
        if labels:
            spans.append((lo, hi, tuple(labels)))
        elif nights and policy.night is not None:
            a, b = policy.night
            if a > b:
                spans.append((lo, dt.datetime.combine(day, b, tz), ("night",)))
                spans.append((dt.datetime.combine(day, a, tz), hi, ("night",)))
            elif a < b:
                spans.append((dt.datetime.combine(day, a, tz), dt.datetime.combine(day, b, tz), ("night",)))
    out: list[Window] = []
    for lo, hi, why in sorted(spans, key=lambda s: s[0]):
        if out and lo <= out[-1].end:
            prev = out[-1]
            merged = prev.labels + tuple(x for x in why if x not in prev.labels)
            out[-1] = Window(prev.start, max(prev.end, hi), merged)
        else:
            out.append(Window(lo, hi, why))
    return out
