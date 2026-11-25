from __future__ import annotations

import datetime as dt
import itertools
from decimal import Decimal
from typing import Any

import pytest

from payoutwatch.model import Event, Policy, Thresholds

T0 = dt.datetime(2026, 11, 17, 15, 0, tzinfo=dt.UTC)  # a Tuesday, 10:00 in New York

_ids = itertools.count(1)


def ev(seconds: float = 0, **kw: Any) -> Event:
    """An event ``seconds`` after T0. Debits get sane defaults."""
    base: dict[str, Any] = {
        "id": f"t{next(_ids):06d}",
        "ts": T0 + dt.timedelta(seconds=seconds),
        "credential": "svc",
        "api": "payout.create",
    }
    if kw.get("kind") in ("payout", "settlement"):
        base.update(currency="USD", beneficiary="b1", amount=Decimal("100.00"))
    base.update(kw)
    if isinstance(base.get("amount"), str):
        base["amount"] = Decimal(base["amount"])
    return Event(**base)


def debit(seconds: float = 0, amount: str = "100.00", beneficiary: str = "b1", **kw: Any) -> Event:
    return ev(seconds, kind="payout", amount=Decimal(amount), beneficiary=beneficiary, **kw)


def policy(**kw: Any) -> Policy:
    base: dict[str, Any] = {
        "timezone": "America/New_York",
        "thresholds": {"USD": Thresholds(Decimal("5"), Decimal("1000"), Decimal("25000"), Decimal("40000"))},
        "night": None,
        "weekends": False,
        "federal_holidays": False,
    }
    base.update(kw)
    return Policy(**base)


@pytest.fixture
def pol() -> Policy:
    return policy()
