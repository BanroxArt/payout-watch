"""Input records and the policy, parsed and validated.

All timestamps are timezone-aware UTC ``datetime`` values. Amounts are ``Decimal``.
Readers reject what they cannot interpret instead of guessing: a payout without an
amount, a timestamp without an offset, a float amount in JSON.
"""

from __future__ import annotations

import csv
import datetime as dt
import ipaddress
import json
import tomllib
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

PAYOUT_KINDS = frozenset({"payout", "settlement"})
SIGNATURE_STATES = frozenset({"valid", "invalid", "missing"})
ATTESTATION_STATES = frozenset({"pass", "fail", "missing"})
VALIDATION_STATES = frozenset({"ok", "name_mismatch", "not_done"})


class InputError(ValueError):
    """A record that cannot be used. The message names the file and record."""


def parse_ts(value: object, where: str) -> dt.datetime:
    if not isinstance(value, str) or not value:
        raise InputError(f"{where}: timestamp must be a non-empty string")
    text = value.replace("Z", "+00:00") if value.endswith("Z") else value
    try:
        out = dt.datetime.fromisoformat(text)
    except ValueError as exc:
        raise InputError(f"{where}: bad timestamp {value!r}") from exc
    if out.tzinfo is None:
        raise InputError(f"{where}: timestamp {value!r} has no UTC offset")
    return out.astimezone(dt.UTC)


class JsonFloat(str):
    """A JSON number with a fraction or exponent, kept as its source text."""


def parse_amount(value: object, where: str) -> Decimal:
    if isinstance(value, JsonFloat):
        raise InputError(f"{where}: amount {value} is a JSON float; send it as a string")
    if isinstance(value, (bool, float)):
        raise InputError(f"{where}: amount must be a string or integer, not {type(value).__name__}")
    if not isinstance(value, (str, int)):
        raise InputError(f"{where}: amount missing")
    try:
        out = Decimal(str(value).strip())
    except InvalidOperation as exc:
        raise InputError(f"{where}: bad amount {value!r}") from exc
    if not out.is_finite() or out < 0:
        raise InputError(f"{where}: amount must be finite and not negative")
    return out


def _opt_str(rec: Mapping[str, Any], key: str) -> str | None:
    v = rec.get(key)
    if v is None or v == "":
        return None
    return str(v)


@dataclass(frozen=True, slots=True)
class Event:
    """One API call, normalised from gateway or application logs."""

    id: str
    ts: dt.datetime
    credential: str
    api: str
    kind: str = "other"
    stage: str | None = None
    flow: str | None = None
    status: int = 200
    source_ip: str | None = None
    asn: int | None = None
    user_agent: str | None = None
    env: str | None = None
    signature: str | None = None
    nonce: str | None = None
    signed_ts: dt.datetime | None = None
    attestation: str | None = None
    amount: Decimal | None = None
    currency: str | None = None
    beneficiary: str | None = None
    beneficiary_bank: str | None = None
    reference: str | None = None
    bank_ref: str | None = None
    body_sha256: str | None = None
    maker: str | None = None
    checker: str | None = None

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def is_debit(self) -> bool:
        """A call that moves money: a payout or settlement at its debit stage."""
        return self.kind in PAYOUT_KINDS and self.stage in (None, "debit")


def event_from_dict(rec: Mapping[str, Any], where: str) -> Event:
    for key in ("id", "ts", "credential", "api"):
        if rec.get(key) in (None, ""):
            raise InputError(f"{where}: missing {key}")
    kind = str(rec.get("kind") or "other")
    status = rec.get("status", 200)
    if isinstance(status, bool) or not isinstance(status, int):
        raise InputError(f"{where}: status must be an integer")
    sig = _opt_str(rec, "signature")
    if sig is not None and sig not in SIGNATURE_STATES:
        raise InputError(f"{where}: signature must be one of {sorted(SIGNATURE_STATES)}")
    att = _opt_str(rec, "attestation")
    if att is not None and att not in ATTESTATION_STATES:
        raise InputError(f"{where}: attestation must be one of {sorted(ATTESTATION_STATES)}")
    asn = rec.get("asn")
    if asn is not None and (isinstance(asn, bool) or not isinstance(asn, int)):
        raise InputError(f"{where}: asn must be an integer")
    ip = _opt_str(rec, "source_ip")
    if ip is not None:
        try:
            ipaddress.ip_address(ip)
        except ValueError as exc:
            raise InputError(f"{where}: bad source_ip {ip!r}") from exc
    amount = None if rec.get("amount") in (None, "") else parse_amount(rec["amount"], where)
    ev = Event(
        id=str(rec["id"]),
        ts=parse_ts(rec["ts"], where),
        credential=str(rec["credential"]),
        api=str(rec["api"]),
        kind=kind,
        stage=_opt_str(rec, "stage"),
        flow=_opt_str(rec, "flow"),
        status=status,
        source_ip=ip,
        asn=asn,
        user_agent=_opt_str(rec, "user_agent"),
        env=_opt_str(rec, "env"),
        signature=sig,
        nonce=_opt_str(rec, "nonce"),
        signed_ts=None if rec.get("signed_ts") in (None, "") else parse_ts(rec["signed_ts"], where),
        attestation=att,
        amount=amount,
        currency=None if rec.get("currency") in (None, "") else str(rec["currency"]).upper(),
        beneficiary=_opt_str(rec, "beneficiary"),
        beneficiary_bank=_opt_str(rec, "beneficiary_bank"),
        reference=_opt_str(rec, "reference"),
        bank_ref=_opt_str(rec, "bank_ref"),
        body_sha256=_opt_str(rec, "body_sha256"),
        maker=_opt_str(rec, "maker"),
        checker=_opt_str(rec, "checker"),
    )
    if ev.is_debit and (ev.amount is None or ev.currency is None or ev.beneficiary is None):
        raise InputError(f"{where}: a debit needs amount, currency and beneficiary")
    return ev


def read_events(path: Path) -> list[Event]:
    out: list[Event] = []
    seen: set[str] = set()
    with path.open(encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            where = f"{path.name}:{n}"
            try:
                rec = json.loads(line, parse_float=JsonFloat)
            except json.JSONDecodeError as exc:
                raise InputError(f"{where}: not JSON ({exc.msg})") from exc
            if not isinstance(rec, dict):
                raise InputError(f"{where}: expected a JSON object")
            ev = event_from_dict(rec, where)
            if ev.id in seen:
                raise InputError(f"{where}: duplicate event id {ev.id!r}")
            seen.add(ev.id)
            out.append(ev)
    return out


@dataclass(frozen=True, slots=True)
class Approved:
    reference: str
    amount: Decimal
    currency: str
    beneficiary: str


@dataclass(frozen=True, slots=True)
class Beneficiary:
    beneficiary: str
    registered: dt.datetime
    validation: str
    bank: str | None


@dataclass(frozen=True, slots=True)
class Credential:
    credential: str
    issued: dt.datetime
    revoked: dt.datetime | None
    static: bool
    allowlisted: bool


@dataclass(frozen=True, slots=True)
class StatementLine:
    bank_ref: str
    ts: dt.datetime
    amount: Decimal
    currency: str
    beneficiary: str | None


def _rows(path: Path, required: tuple[str, ...]) -> Iterator[tuple[str, dict[str, str]]]:
    with path.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in required if c not in (reader.fieldnames or [])]
        if missing:
            raise InputError(f"{path.name}: missing columns {missing}")
        for n, row in enumerate(reader, 2):
            yield f"{path.name}:{n}", {k: (v or "").strip() for k, v in row.items() if k is not None}


def _bool(value: str, where: str) -> bool:
    v = value.lower()
    if v in ("true", "yes", "1"):
        return True
    if v in ("false", "no", "0", ""):
        return False
    raise InputError(f"{where}: expected true or false, got {value!r}")


def read_approved(path: Path) -> dict[str, Approved]:
    out: dict[str, Approved] = {}
    for where, r in _rows(path, ("reference", "amount", "currency", "beneficiary")):
        if r["reference"] in out:
            raise InputError(f"{where}: duplicate reference {r['reference']!r}")
        out[r["reference"]] = Approved(
            r["reference"], parse_amount(r["amount"], where), r["currency"].upper(), r["beneficiary"]
        )
    return out


def read_beneficiaries(path: Path) -> dict[str, Beneficiary]:
    out: dict[str, Beneficiary] = {}
    for where, r in _rows(path, ("beneficiary", "registered", "validation")):
        if r["validation"] not in VALIDATION_STATES:
            raise InputError(f"{where}: validation must be one of {sorted(VALIDATION_STATES)}")
        out[r["beneficiary"]] = Beneficiary(
            r["beneficiary"], parse_ts(r["registered"], where), r["validation"], r.get("bank") or None
        )
    return out


def read_credentials(path: Path) -> dict[str, Credential]:
    out: dict[str, Credential] = {}
    for where, r in _rows(path, ("credential", "issued")):
        revoked = parse_ts(r["revoked"], where) if r.get("revoked") else None
        out[r["credential"]] = Credential(
            r["credential"],
            parse_ts(r["issued"], where),
            revoked,
            _bool(r.get("static", ""), where),
            _bool(r.get("allowlisted", ""), where),
        )
    return out


def read_statement(path: Path) -> list[StatementLine]:
    out: list[StatementLine] = []
    for where, r in _rows(path, ("bank_ref", "ts", "amount", "currency")):
        if r.get("direction", "debit").lower() not in ("debit", "dr", ""):
            continue
        out.append(
            StatementLine(
                r["bank_ref"],
                parse_ts(r["ts"], where),
                parse_amount(r["amount"], where),
                r["currency"].upper(),
                r.get("beneficiary") or None,
            )
        )
    return out


@dataclass(frozen=True, slots=True)
class Thresholds:
    micro_max: Decimal
    large_min: Decimal
    txn_ceiling: Decimal | None = None
    day_ceiling: Decimal | None = None


def _net(values: object, where: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    if not isinstance(values, list):
        raise InputError(f"{where}: expected a list of CIDR strings")
    try:
        return tuple(ipaddress.ip_network(str(v), strict=False) for v in values)
    except ValueError as exc:
        raise InputError(f"{where}: {exc}") from exc


@dataclass(frozen=True, slots=True)
class Policy:
    timezone: str = "UTC"
    thresholds: Mapping[str, Thresholds] = field(default_factory=dict)
    limits: Mapping[tuple[str, str], tuple[Decimal | None, Decimal | None]] = field(default_factory=dict)
    probe_window: dt.timedelta = dt.timedelta(hours=72)
    cooling: dt.timedelta = dt.timedelta(hours=24)
    velocity_count: int = 10
    velocity_window: dt.timedelta = dt.timedelta(minutes=10)
    fanout_beneficiaries: int = 5
    fanout_banks: int = 3
    fanout_window: dt.timedelta = dt.timedelta(minutes=60)
    stage_order: tuple[str, ...] = ()
    stage_ttl: dt.timedelta = dt.timedelta(minutes=30)
    ts_skew: dt.timedelta = dt.timedelta(seconds=300)
    machine_calls: int = 20
    machine_median_gap: float = 1.5
    burst_reset: dt.timedelta = dt.timedelta(minutes=5)
    dup_window: dt.timedelta = dt.timedelta(seconds=5)
    fail_run: int = 8
    fail_window: dt.timedelta = dt.timedelta(minutes=15)
    origin_learning: dt.timedelta = dt.timedelta(hours=72)
    static_max_age: dt.timedelta = dt.timedelta(days=90)
    night: tuple[dt.time, dt.time] | None = (dt.time(22, 0), dt.time(6, 0))
    weekends: bool = True
    federal_holidays: bool = True
    extra_dates: frozenset[dt.date] = frozenset()
    bump_in_low_coverage: bool = True
    fetcher_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    nonprod_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    hosting_asns: frozenset[int] = frozenset()


def _td(table: Mapping[str, Any], key: str, unit: str, default: dt.timedelta) -> dt.timedelta:
    if key not in table:
        return default
    v = table[key]
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0:
        raise InputError(f"policy: {key} must be a non-negative number")
    return dt.timedelta(**{unit: float(v)})


def _int(table: Mapping[str, Any], key: str, default: int, minimum: int = 1) -> int:
    v = table.get(key, default)
    if isinstance(v, bool) or not isinstance(v, int) or v < minimum:
        raise InputError(f"policy: {key} must be an integer >= {minimum}")
    return v


def policy_from_toml(data: Mapping[str, Any]) -> Policy:
    p = data.get("policy", {})
    if not isinstance(p, dict):
        raise InputError("policy: [policy] must be a table")
    th: dict[str, Thresholds] = {}
    for cur, t in (data.get("thresholds") or {}).items():
        where = f"policy: thresholds.{cur}"
        if not isinstance(t, dict) or "micro_max" not in t or "large_min" not in t:
            raise InputError(f"{where}: needs micro_max and large_min")
        micro, large = parse_amount(t["micro_max"], where), parse_amount(t["large_min"], where)
        if micro >= large:
            raise InputError(f"{where}: micro_max must be below large_min")
        th[cur.upper()] = Thresholds(
            micro,
            large,
            parse_amount(t["txn_ceiling"], where) if "txn_ceiling" in t else None,
            parse_amount(t["day_ceiling"], where) if "day_ceiling" in t else None,
        )
    limits: dict[tuple[str, str], tuple[Decimal | None, Decimal | None]] = {}
    for cred, per_cur in (data.get("limits") or {}).items():
        if not isinstance(per_cur, dict):
            raise InputError(f"policy: limits.{cred} must be a table of currencies")
        for cur, t in per_cur.items():
            where = f"policy: limits.{cred}.{cur}"
            if not isinstance(t, dict) or not set(t) <= {"txn_ceiling", "day_ceiling"} or not t:
                raise InputError(f"{where}: needs txn_ceiling and/or day_ceiling")
            limits[(str(cred), cur.upper())] = (
                parse_amount(t["txn_ceiling"], where) if "txn_ceiling" in t else None,
                parse_amount(t["day_ceiling"], where) if "day_ceiling" in t else None,
            )
    night: tuple[dt.time, dt.time] | None = Policy().night
    if "night" in p:
        if p["night"] in (False, None, []):
            night = None
        else:
            try:
                a, b = p["night"]
                night = (dt.time.fromisoformat(a), dt.time.fromisoformat(b))
            except (TypeError, ValueError) as exc:
                raise InputError('policy: night must be ["HH:MM", "HH:MM"] or false') from exc
    try:
        extra = frozenset(dt.date.fromisoformat(str(d)) for d in p.get("extra_low_coverage_dates", []))
    except ValueError as exc:
        raise InputError(f"policy: extra_low_coverage_dates: {exc}") from exc
    stage_order = p.get("stage_order", [])
    if not isinstance(stage_order, list) or not all(isinstance(s, str) for s in stage_order):
        raise InputError("policy: stage_order must be a list of stage names")
    if stage_order and stage_order[-1] != "debit":
        raise InputError('policy: stage_order must end with "debit"')
    asns = p.get("hosting_asns", [])
    if not isinstance(asns, list) or not all(isinstance(a, int) and not isinstance(a, bool) for a in asns):
        raise InputError("policy: hosting_asns must be a list of integers")
    gap = p.get("machine_median_gap_seconds", 1.5)
    if isinstance(gap, bool) or not isinstance(gap, (int, float)) or gap <= 0:
        raise InputError("policy: machine_median_gap_seconds must be positive")
    tz = str(p.get("timezone", "UTC"))
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    try:
        ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise InputError(f"policy: unknown timezone {tz!r}") from exc
    d = Policy()
    return Policy(
        timezone=tz,
        thresholds=th,
        limits=limits,
        probe_window=_td(p, "probe_window_hours", "hours", d.probe_window),
        cooling=_td(p, "cooling_hours", "hours", d.cooling),
        velocity_count=_int(p, "velocity_count", d.velocity_count),
        velocity_window=_td(p, "velocity_window_minutes", "minutes", d.velocity_window),
        fanout_beneficiaries=_int(p, "fanout_beneficiaries", d.fanout_beneficiaries, 2),
        fanout_banks=_int(p, "fanout_banks", d.fanout_banks),
        fanout_window=_td(p, "fanout_window_minutes", "minutes", d.fanout_window),
        stage_order=tuple(stage_order),
        stage_ttl=_td(p, "stage_ttl_minutes", "minutes", d.stage_ttl),
        ts_skew=_td(p, "ts_skew_seconds", "seconds", d.ts_skew),
        machine_calls=_int(p, "machine_calls", d.machine_calls, 3),
        machine_median_gap=float(gap),
        burst_reset=_td(p, "burst_reset_minutes", "minutes", d.burst_reset),
        dup_window=_td(p, "dup_window_seconds", "seconds", d.dup_window),
        fail_run=_int(p, "fail_run", d.fail_run, 2),
        fail_window=_td(p, "fail_window_minutes", "minutes", d.fail_window),
        origin_learning=_td(p, "origin_learning_hours", "hours", d.origin_learning),
        static_max_age=_td(p, "static_max_age_days", "days", d.static_max_age),
        night=night,
        weekends=bool(p.get("weekends", True)),
        federal_holidays=bool(p.get("federal_holidays", True)),
        extra_dates=extra,
        bump_in_low_coverage=bool(p.get("bump_in_low_coverage", True)),
        fetcher_nets=_net(p.get("fetcher_cidrs", []), "policy: fetcher_cidrs"),
        nonprod_nets=_net(p.get("nonprod_cidrs", []), "policy: nonprod_cidrs"),
        hosting_asns=frozenset(asns),
    )


def read_policy(path: Path) -> Policy:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise InputError(f"{path.name}: {exc}") from exc
    return policy_from_toml(data)
