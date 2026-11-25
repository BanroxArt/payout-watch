from __future__ import annotations

import datetime as dt
import json
from decimal import Decimal
from pathlib import Path

import pytest

from payoutwatch.model import (
    InputError,
    parse_amount,
    parse_ts,
    policy_from_toml,
    read_approved,
    read_beneficiaries,
    read_credentials,
    read_events,
    read_statement,
)


def jl(tmp_path: Path, *recs: dict[str, object] | str) -> Path:
    p = tmp_path / "e.jsonl"
    p.write_text("\n".join(r if isinstance(r, str) else json.dumps(r) for r in recs) + "\n")
    return p


BASE = {"id": "a", "ts": "2026-11-26T21:40:00-05:00", "credential": "c", "api": "payout.create"}


def test_timestamps_need_an_offset_and_end_up_utc() -> None:
    assert parse_ts("2026-11-27T02:40:00Z", "x") == dt.datetime(2026, 11, 27, 2, 40, tzinfo=dt.UTC)
    assert parse_ts("2026-11-26T21:40:00-05:00", "x").hour == 2
    with pytest.raises(InputError, match="no UTC offset"):
        parse_ts("2026-11-26T21:40:00", "x")
    with pytest.raises(InputError):
        parse_ts("yesterday", "x")


def test_amounts() -> None:
    assert parse_amount("9800.00", "x") == Decimal("9800.00")
    assert parse_amount(12, "x") == Decimal(12)
    for bad in ("-1", "NaN", "Infinity", "abc", True, 1.5, None):
        with pytest.raises(InputError):
            parse_amount(bad, "x")


def test_json_float_amount_rejected(tmp_path: Path) -> None:
    p = jl(
        tmp_path,
        '{"id":"a","ts":"2026-11-27T02:40:00Z","credential":"c","api":"p","kind":"payout",'
        '"amount":9800.10,"currency":"USD","beneficiary":"b"}',
    )
    with pytest.raises(InputError, match="JSON float"):
        read_events(p)


def test_debit_needs_amount_currency_beneficiary(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="debit needs"):
        read_events(jl(tmp_path, {**BASE, "kind": "payout", "amount": "1.00"}))
    # a validation stage of a payout flow is not a debit and needs no amount
    evs = read_events(jl(tmp_path, {**BASE, "kind": "payout", "stage": "validate"}))
    assert not evs[0].is_debit


@pytest.mark.parametrize(
    ("patch", "msg"),
    [
        ({"signature": "maybe"}, "signature"),
        ({"attestation": "ok"}, "attestation"),
        ({"source_ip": "300.1.1.1"}, "source_ip"),
        ({"asn": "AS1"}, "asn"),
        ({"status": "200"}, "status"),
        ({"credential": ""}, "missing credential"),
    ],
)
def test_bad_fields(tmp_path: Path, patch: dict[str, object], msg: str) -> None:
    with pytest.raises(InputError, match=msg):
        read_events(jl(tmp_path, {**BASE, **patch}))


def test_duplicate_ids_and_non_objects(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="duplicate"):
        read_events(jl(tmp_path, BASE, BASE))
    with pytest.raises(InputError, match="JSON object"):
        read_events(jl(tmp_path, "[1,2]"))
    with pytest.raises(InputError, match="not JSON"):
        read_events(jl(tmp_path, "{oops"))


def test_blank_lines_skipped(tmp_path: Path) -> None:
    p = tmp_path / "e.jsonl"
    p.write_text(json.dumps(BASE) + "\n\n   \n")
    assert len(read_events(p)) == 1


def test_csv_readers(tmp_path: Path) -> None:
    a = tmp_path / "a.csv"
    a.write_text("reference,amount,currency,beneficiary\nR1,10.00,usd,b\n")
    assert read_approved(a)["R1"].currency == "USD"
    a.write_text("reference,amount,currency,beneficiary\nR1,10.00,usd,b\nR1,1,usd,b\n")
    with pytest.raises(InputError, match="duplicate"):
        read_approved(a)
    b = tmp_path / "b.csv"
    b.write_text("beneficiary,registered,validation\nb,2026-11-01T00:00:00Z,maybe\n")
    with pytest.raises(InputError, match="validation"):
        read_beneficiaries(b)
    c = tmp_path / "c.csv"
    c.write_text("credential,issued,revoked,static,allowlisted\nk,2026-01-01T00:00:00Z,,yes,perhaps\n")
    with pytest.raises(InputError, match="true or false"):
        read_credentials(c)
    c.write_text("credential,issued,revoked,static,allowlisted\nk,2026-01-01T00:00:00Z,,yes,no\n")
    cred = read_credentials(c)["k"]
    assert cred.static and not cred.allowlisted and cred.revoked is None
    s = tmp_path / "s.csv"
    s.write_text(
        "bank_ref,ts,amount,currency,direction\nU1,2026-11-01T00:00:00Z,5,USD,debit\n"
        "U2,2026-11-01T00:00:00Z,5,USD,credit\n"
    )
    assert [x.bank_ref for x in read_statement(s)] == ["U1"]
    s.write_text("bank_ref,ts\nU1,2026-11-01T00:00:00Z\n")
    with pytest.raises(InputError, match="missing columns"):
        read_statement(s)


def test_policy_parsing() -> None:
    p = policy_from_toml(
        {
            "policy": {
                "timezone": "Asia/Kolkata",
                "stage_order": ["validate", "debit"],
                "night": False,
                "fetcher_cidrs": ["192.0.2.0/24"],
                "extra_low_coverage_dates": ["2026-11-08"],
            },
            "thresholds": {"inr": {"micro_max": "10", "large_min": "50000"}},
            "limits": {"svc": {"INR": {"day_ceiling": "1000000"}}},
        }
    )
    assert p.night is None and p.stage_order == ("validate", "debit")
    assert p.thresholds["INR"].micro_max == Decimal(10)
    assert p.limits[("svc", "INR")] == (None, Decimal(1000000))
    assert dt.date(2026, 11, 8) in p.extra_dates


@pytest.mark.parametrize(
    "data",
    [
        {"policy": {"timezone": "Mars/Olympus"}},
        {"policy": {"stage_order": ["debit", "validate"]}},
        {"policy": {"night": ["25:00", "06:00"]}},
        {"policy": {"hosting_asns": ["AS1"]}},
        {"policy": {"fetcher_cidrs": ["not-a-net"]}},
        {"policy": {"velocity_count": 0}},
        {"policy": {"cooling_hours": -1}},
        {"policy": {"machine_median_gap_seconds": 0}},
        {"policy": {"extra_low_coverage_dates": ["26/11/2026"]}},
        {"thresholds": {"USD": {"micro_max": "1000", "large_min": "5"}}},
        {"thresholds": {"USD": {"micro_max": "1"}}},
        {"limits": {"svc": {"USD": {"weekly": "1"}}}},
        {"limits": {"svc": "1"}},
    ],
)
def test_policy_rejects(data: dict[str, object]) -> None:
    with pytest.raises(InputError):
        policy_from_toml(data)
