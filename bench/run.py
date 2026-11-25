#!/usr/bin/env python3
"""Throughput of scan and reconcile on synthetic traffic.

Usage: PYTHONPATH=src python3 bench/run.py [--events N]
"""

from __future__ import annotations

import argparse
import datetime as dt
import random
import time
from decimal import Decimal

from payoutwatch.detect import scan
from payoutwatch.model import Event, Policy, StatementLine, Thresholds
from payoutwatch.reconcile import reconcile, records_from_events

T0 = dt.datetime(2026, 11, 2, 14, 0, tzinfo=dt.UTC)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=int, default=200_000)
    args = ap.parse_args()
    rng = random.Random(7)
    events = []
    t = 0.0
    for i in range(args.events):
        t += rng.expovariate(1 / 1.5)
        cred = f"c{rng.randrange(50)}"
        if rng.random() < 0.4:
            events.append(
                Event(
                    id=f"e{i}",
                    ts=T0 + dt.timedelta(seconds=t),
                    credential=cred,
                    api="payout.create",
                    kind="payout",
                    amount=Decimal(rng.choice(["1.00", "250.00", "4800.00", "12000.00"])),
                    currency="USD",
                    beneficiary=f"b{rng.randrange(20_000)}",
                    beneficiary_bank=f"B{rng.randrange(30)}",
                    source_ip=f"198.51.100.{rng.randrange(256)}",
                    signature="valid",
                    nonce=f"n{i}",
                    body_sha256=f"{rng.getrandbits(64):016x}",
                    bank_ref=f"U{i}",
                )
            )
        else:
            events.append(
                Event(
                    id=f"e{i}",
                    ts=T0 + dt.timedelta(seconds=t),
                    credential=cred,
                    api="payout.status",
                    asn=64496 + rng.randrange(4),
                    status=rng.choice([200, 200, 200, 401]),
                )
            )
    policy = Policy(
        timezone="America/New_York",
        thresholds={"USD": Thresholds(Decimal("5"), Decimal("1000"), Decimal("25000"), Decimal("200000"))},
    )
    t0 = time.perf_counter()
    res = scan(events, policy)
    dt_scan = time.perf_counter() - t0
    recs = records_from_events(events)
    stmt = [StatementLine(r.bank_ref or r.id, r.ts, r.amount, r.currency, r.beneficiary) for r in recs]
    t0 = time.perf_counter()
    rec = reconcile(recs, stmt)
    dt_rec = time.perf_counter() - t0
    print(
        f"scan: {len(events)} events, {len(res.decisions)} debits, {len(res.findings)} findings in "
        f"{dt_scan:.2f} s ({dt_scan / len(events) * 1e6:.1f} us/event)"
    )
    print(f"reconcile: {len(recs)} records vs {len(stmt)} lines, matched {rec.matched} in {dt_rec:.2f} s")


if __name__ == "__main__":
    main()
