from __future__ import annotations

import datetime as dt
import itertools

from hypothesis import given, settings
from hypothesis import strategies as st

from payoutwatch.windows import day_labels, labels_at, upcoming
from tests.conftest import policy

NY = "America/New_York"


def test_thanksgiving_2026_through_the_weekend_is_one_window() -> None:
    p = policy(federal_holidays=True, weekends=True, extra_dates=frozenset({dt.date(2026, 11, 27)}))
    ws = upcoming(dt.date(2026, 11, 23), 7, p)
    assert len(ws) == 1
    w = ws[0]
    assert (w.start.date(), w.end.date()) == (dt.date(2026, 11, 26), dt.date(2026, 11, 30))
    assert w.hours == 96
    assert w.labels[0] == "Thanksgiving Day"


def test_without_the_listed_friday_the_window_splits() -> None:
    p = policy(federal_holidays=True, weekends=True)
    ws = upcoming(dt.date(2026, 11, 23), 7, p)
    assert [(w.start.day, w.end.day) for w in ws] == [(26, 27), (28, 30)]


def test_nights_merge_into_neighbouring_days() -> None:
    p = policy(weekends=True, night=(dt.time(22), dt.time(6)))
    ws = upcoming(dt.date(2026, 11, 20), 4, p, nights=True)  # Fri..Mon
    # Fri 00-06, Fri 22 -> Mon 06, Mon 22-24
    spans = [(w.start.strftime("%a %H"), w.end.strftime("%a %H")) for w in ws]
    assert spans == [("Fri 00", "Fri 06"), ("Fri 22", "Mon 06"), ("Mon 22", "Tue 00")]


def test_dst_end_day_has_25_hours() -> None:
    p = policy(weekends=True)
    ws = upcoming(dt.date(2026, 10, 31), 2, p)  # Sat, Sun Nov 1 (clocks go back)
    assert ws[0].hours == 49


def test_labels_at_uses_local_time() -> None:
    p = policy(federal_holidays=True, night=(dt.time(22), dt.time(6)))
    # 03:30 UTC on Nov 27 is 22:30 on Nov 26 in New York
    assert labels_at(dt.datetime(2026, 11, 27, 3, 30, tzinfo=dt.UTC), p) == ["Thanksgiving Day", "night"]
    assert labels_at(dt.datetime(2026, 11, 25, 17, 0, tzinfo=dt.UTC), p) == []


def test_night_that_does_not_wrap() -> None:
    p = policy(night=(dt.time(1), dt.time(5)))
    assert labels_at(dt.datetime(2026, 11, 17, 7, 0, tzinfo=dt.UTC), p) == ["night"]  # 02:00 local
    assert labels_at(dt.datetime(2026, 11, 17, 11, 0, tzinfo=dt.UTC), p) == []


def test_out_of_range_years_have_no_holidays() -> None:
    assert day_labels(dt.date(1990, 12, 25), policy(federal_holidays=True)) == []


@settings(max_examples=200, deadline=None)
@given(
    st.dates(dt.date(2025, 1, 1), dt.date(2030, 12, 31)),
    st.integers(1, 60),
    st.booleans(),
    st.booleans(),
    st.booleans(),
)
def test_windows_sorted_disjoint_and_cover_every_labelled_day(
    start: dt.date, days: int, weekends: bool, holidays: bool, nights: bool
) -> None:
    p = policy(weekends=weekends, federal_holidays=holidays, night=(dt.time(22), dt.time(6)))
    ws = upcoming(start, days, p, nights=nights)
    for a, b in itertools.pairwise(ws):
        assert a.end < b.start
    for w in ws:
        assert w.start < w.end
    for i in range(days):
        d = start + dt.timedelta(days=i)
        if day_labels(d, p):
            noon = dt.datetime.combine(d, dt.time(12), ws[0].start.tzinfo)
            assert any(w.start <= noon < w.end for w in ws)
