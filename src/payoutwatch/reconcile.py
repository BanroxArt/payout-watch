"""Match your own payout records against the bank or aggregator statement.

CIAD-2026-0046 describes attackers who steal partner-bank API credentials and
call the bank's fund-transfer API directly. Those payouts never touch your
gateway or ledger, so the only place they show up is the statement. The
advisory asks for "near-real-time reconciliation of system records with
bank/aggregator statements"; this is that comparison.

Matching runs in two passes. First on the bank reference where both sides have
one, which is exact and lets amount and beneficiary differences surface. Then,
for what is left, on currency, amount and (when both sides know it) beneficiary
inside a time tolerance, pairing the closest timestamps first. Ties break on the
identifiers, so the result does not depend on input order.
"""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from decimal import Decimal

from payoutwatch.codes import CODES
from payoutwatch.model import Event, StatementLine


@dataclass(frozen=True, slots=True)
class Record:
    id: str
    ts: dt.datetime
    amount: Decimal
    currency: str
    beneficiary: str | None
    bank_ref: str | None


@dataclass(frozen=True, slots=True)
class RecFinding:
    code: str
    severity: str
    system_id: str | None
    bank_ref: str | None
    ts: dt.datetime
    amount: Decimal
    currency: str
    message: str


@dataclass(frozen=True, slots=True)
class RecResult:
    matched: int
    findings: list[RecFinding]


def records_from_events(events: Iterable[Event]) -> list[Record]:
    out = []
    for e in events:
        if e.is_debit and e.ok:
            assert e.amount is not None and e.currency is not None
            out.append(Record(e.id, e.ts, e.amount, e.currency, e.beneficiary, e.bank_ref))
    return out


def _rf(code: str, rec: Record | None, line: StatementLine | None, message: str) -> RecFinding:
    src = line if line is not None else rec
    assert src is not None
    return RecFinding(
        code,
        CODES[code][1],
        rec.id if rec is not None else None,
        line.bank_ref if line is not None else (rec.bank_ref if rec is not None else None),
        src.ts,
        src.amount,
        src.currency,
        message,
    )


def reconcile(
    system: Sequence[Record],
    statement: Sequence[StatementLine],
    tolerance: dt.timedelta = dt.timedelta(days=2),
    settle_lag: dt.timedelta = dt.timedelta(days=1),
) -> RecResult:
    findings: list[RecFinding] = []
    counts = Counter(s.bank_ref for s in statement)
    for ref, n in sorted(counts.items()):
        if n > 1:
            first = next(s for s in statement if s.bank_ref == ref)
            findings.append(_rf("PW-REC-DUP", None, first, f"bank reference {ref} appears {n} times"))
    by_ref: dict[str, list[StatementLine]] = {}
    for s in sorted(statement, key=lambda s: (s.ts, s.bank_ref)):
        by_ref.setdefault(s.bank_ref, []).append(s)
    used_lines: set[int] = set()
    used_recs: set[str] = set()
    matched = 0
    for r in sorted(system, key=lambda r: (r.ts, r.id)):
        if r.bank_ref is None or r.bank_ref not in by_ref:
            continue
        cand = [s for s in by_ref[r.bank_ref] if id(s) not in used_lines]
        if not cand:
            continue
        s = cand[0]
        used_lines.add(id(s))
        used_recs.add(r.id)
        matched += 1
        if s.amount != r.amount or s.currency != r.currency:
            findings.append(
                _rf(
                    "PW-REC-AMOUNT",
                    r,
                    s,
                    f"system {r.amount} {r.currency}, bank {s.amount} {s.currency}",
                )
            )
        if s.beneficiary is not None and r.beneficiary is not None and s.beneficiary != r.beneficiary:
            findings.append(_rf("PW-REC-BENEF", r, s, "bank paid a different beneficiary"))
    rest_recs = [r for r in system if r.id not in used_recs]
    rest_lines = [s for s in statement if id(s) not in used_lines]
    buckets: dict[tuple[str, Decimal], list[int]] = {}
    for j, s in enumerate(rest_lines):
        buckets.setdefault((s.currency, s.amount), []).append(j)
    pairs: list[tuple[float, str, str, int, int]] = []
    for i, r in enumerate(rest_recs):
        for j in buckets.get((r.currency, r.amount), ()):
            s = rest_lines[j]
            if r.beneficiary is not None and s.beneficiary is not None and r.beneficiary != s.beneficiary:
                continue
            gap = abs((s.ts - r.ts).total_seconds())
            if gap <= tolerance.total_seconds():
                pairs.append((gap, r.id, s.bank_ref, i, j))
    taken_r: set[int] = set()
    taken_s: set[int] = set()
    for _gap, _rid, _ref, i, j in sorted(pairs):
        if i in taken_r or j in taken_s:
            continue
        taken_r.add(i)
        taken_s.add(j)
        matched += 1
    horizon = max((s.ts for s in statement), default=None)
    for j, s in enumerate(rest_lines):
        if j not in taken_s:
            findings.append(
                _rf(
                    "PW-REC-BANK-ONLY",
                    None,
                    s,
                    f"bank debit {s.bank_ref} has no payout in the system records",
                )
            )
    for i, r in enumerate(rest_recs):
        if i in taken_r:
            continue
        if horizon is not None and horizon - r.ts < settle_lag:
            continue
        findings.append(_rf("PW-REC-SYSTEM-ONLY", r, None, f"system payout {r.id} not on the statement"))
    findings.sort(key=lambda f: (f.ts, f.code, f.bank_ref or "", f.system_id or ""))
    return RecResult(matched, findings)
