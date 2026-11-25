from __future__ import annotations

import datetime as dt
import random
from decimal import Decimal

from hypothesis import given, settings
from hypothesis import strategies as st

from payoutwatch.model import StatementLine
from payoutwatch.reconcile import Record, reconcile, records_from_events
from tests.conftest import T0, debit, ev


def rec(
    i: int, amount: str = "100.00", ref: str | None = None, ben: str | None = "b", s: float = 0
) -> Record:
    return Record(f"s{i}", T0 + dt.timedelta(seconds=s), Decimal(amount), "USD", ben, ref)


def line(ref: str, amount: str = "100.00", ben: str | None = "b", s: float = 0) -> StatementLine:
    return StatementLine(ref, T0 + dt.timedelta(seconds=s), Decimal(amount), "USD", ben)


def codes(res: object) -> list[str]:
    return [f.code for f in res.findings]  # type: ignore[attr-defined]


def test_bank_only_is_the_direct_api_call() -> None:
    res = reconcile([rec(1, ref="U1")], [line("U1"), line("U9", "24500.00", "mule")])
    assert codes(res) == ["PW-REC-BANK-ONLY"]
    assert res.findings[0].bank_ref == "U9" and res.matched == 1


def test_amount_and_beneficiary_mismatch_on_reference_match() -> None:
    res = reconcile([rec(1, "100.00", "U1"), rec(2, ref="U2")], [line("U1", "1000.00"), line("U2", ben="x")])
    assert sorted(codes(res)) == ["PW-REC-AMOUNT", "PW-REC-BENEF"]


def test_fallback_match_without_references_picks_closest() -> None:
    res = reconcile([rec(1, s=0), rec(2, s=3600)], [line("A", s=3500), line("B", s=100)])
    assert res.matched == 2 and res.findings == []


def test_system_only_waits_for_settlement_lag() -> None:
    lag = dt.timedelta(hours=24)
    res = reconcile([rec(1, s=0)], [line("Z", "5.00", s=3600)], settle_lag=lag)
    assert "PW-REC-SYSTEM-ONLY" not in codes(res)
    res = reconcile([rec(1, s=0)], [line("Z", "5.00", s=200_000)], settle_lag=lag)
    assert "PW-REC-SYSTEM-ONLY" in codes(res)


def test_duplicate_bank_reference() -> None:
    res = reconcile([rec(1, ref="U1")], [line("U1"), line("U1", s=5)])
    assert codes(res).count("PW-REC-DUP") == 1


def test_tolerance() -> None:
    res = reconcile([rec(1, s=0)], [line("A", s=10 * 86400)], tolerance=dt.timedelta(days=2))
    assert "PW-REC-BANK-ONLY" in codes(res)


def test_records_from_events_takes_successful_debits() -> None:
    events = [debit(0, bank_ref="U1"), debit(1, status=500), ev(2)]
    rs = records_from_events(events)
    assert [r.bank_ref for r in rs] == ["U1"]


@st.composite
def books(draw: st.DrawFn) -> tuple[list[Record], list[StatementLine]]:
    n = draw(st.integers(0, 25))
    recs, lines = [], []
    for i in range(n):
        amt = draw(st.sampled_from(["10.00", "25.00", "100.00"]))
        s = draw(st.integers(0, 5 * 86400))
        ref = f"U{i}" if draw(st.booleans()) else None
        recs.append(rec(i, amt, ref, "b", s))
        if draw(st.integers(0, 9)) > 0:
            lines.append(line(ref or f"X{i}", amt, "b", s + draw(st.integers(0, 120))))
    for j in range(draw(st.integers(0, 4))):
        lines.append(line(f"EXTRA{j}", "7777.00", "m", draw(st.integers(0, 5 * 86400))))
    return recs, lines


@settings(max_examples=200, deadline=None)
@given(books(), st.integers(0, 2**32))
def test_order_invariant_and_counts_add_up(b: tuple[list[Record], list[StatementLine]], seed: int) -> None:
    recs, lines = b
    a = reconcile(recs, lines)
    r2, l2 = list(recs), list(lines)
    random.Random(seed).shuffle(r2)
    random.Random(seed + 1).shuffle(l2)
    assert reconcile(r2, l2) == a
    bank_only = codes(a).count("PW-REC-BANK-ONLY")
    assert a.matched + bank_only == len(lines)
    assert a.matched <= len(recs)
    extras = sum(1 for x in lines if x.bank_ref.startswith("EXTRA"))
    assert bank_only >= extras


@settings(max_examples=100, deadline=None)
@given(books())
def test_statement_built_from_records_reconciles_clean(b: tuple[list[Record], list[StatementLine]]) -> None:
    recs, _ = b
    mirror = [
        StatementLine(r.bank_ref or f"M{r.id}", r.ts, r.amount, r.currency, r.beneficiary) for r in recs
    ]
    res = reconcile(recs, mirror)
    assert res.findings == [] and res.matched == len(recs)
