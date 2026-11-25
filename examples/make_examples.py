#!/usr/bin/env python3
"""Write the synthetic example data in this directory.

A small lender runs a disbursement API. Its loan service validates, sanctions
and then debits each approved loan from known infrastructure, with signed
requests. A merchant settlement service needs a separate checker.

Planted on Thanksgiving evening (US Eastern), following CIAD-2026-0046/0058:

- a partner-bank key that sits on an IP allowlist is used from a shared fetcher
  pool and a hosting ASN, unsigned, at machine speed;
- a run of failed calls, then success;
- 1.00 USD test payouts to six new beneficiaries at four banks with reference
  IDs that match no approved loan, then 9,800.00 USD to each of them about
  twenty minutes later, skipping the validate and sanction stages;
- a rotated loan-service key used again the next morning from a UAT network;
- two debits made straight through the partner bank, which only show up on the
  bank statement.

Addresses come from the documentation ranges (RFC 5737), ASNs from the
documentation range (RFC 5398). Everything here is made up.

Usage: python3 examples/make_examples.py [--seed N] [--out DIR]
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import random
from pathlib import Path
from zoneinfo import ZoneInfo

ET = ZoneInfo("America/New_York")
BANKS = [f"BANK-{c}" for c in "ABCDEFGH"]
LMS_IPS = [f"198.51.100.{i}" for i in (10, 11, 12)]
LMS_ASN = 64496
FETCHER_IPS = [f"192.0.2.{i}" for i in (40, 41, 77, 78, 90)]
HOSTING_ASN = 64511
UAT_IP = "203.0.113.20"


def _ts(t: dt.datetime) -> str:
    return t.astimezone(dt.UTC).isoformat().replace("+00:00", "Z")


class Gen:
    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        self.n = 0
        self.events: list[dict[str, object]] = []
        self.baseline: list[dict[str, object]] = []
        self.approved: list[dict[str, str]] = []
        self.benefs: list[dict[str, str]] = []
        self.statement: list[dict[str, str]] = []
        self.nonce = 0

    def ev(self, sink: list[dict[str, object]], t: dt.datetime, **kw: object) -> dict[str, object]:
        self.n += 1
        self.nonce += 1
        rec: dict[str, object] = {"id": f"e{self.n:06d}", "ts": _ts(t)}
        rec.update(kw)
        if rec.get("signature") == "valid":
            rec.setdefault("nonce", f"n{self.nonce:08d}")
            rec.setdefault("signed_ts", _ts(t - dt.timedelta(milliseconds=self.rng.randint(20, 900))))
        body = json.dumps(
            {k: rec.get(k) for k in ("api", "amount", "beneficiary", "reference")}, sort_keys=True
        )
        if "amount" in rec or rec.get("api") == "beneficiary.lookup":
            rec["body_sha256"] = hashlib.sha256((body + str(self.n)).encode()).hexdigest()
        sink.append(rec)
        return rec

    def loan(self, sink: list[dict[str, object]], t: dt.datetime, k: int, cred: str = "lms-svc") -> None:
        ref = f"LN-{k:06d}"
        ben = f"ben-{k:06d}"
        bank = self.rng.choice(BANKS)
        amount = f"{self.rng.randrange(500, 15000, 50)}.00"
        reg = t - dt.timedelta(days=self.rng.randint(2, 30), hours=self.rng.randint(0, 23))
        self.benefs.append({"beneficiary": ben, "registered": _ts(reg), "validation": "ok", "bank": bank})
        self.approved.append({"reference": ref, "amount": amount, "currency": "USD", "beneficiary": ben})
        ip = self.rng.choice(LMS_IPS)
        common = {"credential": cred, "source_ip": ip, "asn": LMS_ASN, "env": "prod", "signature": "valid"}
        flow = f"F-{k:06d}"
        self.ev(sink, t, api="loan.validate", kind="payout", stage="validate", flow=flow, **common)
        t2 = t + dt.timedelta(seconds=self.rng.randint(20, 300))
        self.ev(sink, t2, api="loan.sanction", kind="payout", stage="sanction", flow=flow, **common)
        t3 = t2 + dt.timedelta(seconds=self.rng.randint(30, 600))
        bref = f"UTR{k:09d}"
        self.ev(
            sink,
            t3,
            api="payout.create",
            kind="payout",
            stage="debit",
            flow=flow,
            amount=amount,
            currency="USD",
            beneficiary=ben,
            beneficiary_bank=bank,
            reference=ref,
            bank_ref=bref,
            **common,
        )
        if sink is self.events:
            st = t3 + dt.timedelta(seconds=self.rng.randint(5, 90))
            self.statement.append(
                {"bank_ref": bref, "ts": _ts(st), "amount": amount, "currency": "USD", "beneficiary": ben}
            )

    def settlement(self, sink: list[dict[str, object]], t: dt.datetime, k: int, checker: str | None) -> None:
        ref = f"ST-{k:05d}"
        ben = f"mer-{k % 40:04d}"
        if not any(b["beneficiary"] == ben for b in self.benefs):
            self.benefs.append(
                {
                    "beneficiary": ben,
                    "registered": "2026-01-15T00:00:00Z",
                    "validation": "ok",
                    "bank": "BANK-A",
                }
            )
        amount = f"{self.rng.randrange(2000, 40000, 10)}.00"
        self.approved.append({"reference": ref, "amount": amount, "currency": "USD", "beneficiary": ben})
        bref = f"STL{k:08d}"
        self.ev(
            sink,
            t,
            api="settlement.submit",
            credential="settle-svc",
            kind="settlement",
            amount=amount,
            currency="USD",
            beneficiary=ben,
            beneficiary_bank="BANK-A",
            reference=ref,
            bank_ref=bref,
            source_ip="198.51.100.30",
            asn=LMS_ASN,
            env="prod",
            signature="valid",
            maker="ops-1",
            checker=checker,
        )
        if sink is self.events:
            self.statement.append(
                {
                    "bank_ref": bref,
                    "ts": _ts(t + dt.timedelta(minutes=3)),
                    "amount": amount,
                    "currency": "USD",
                    "beneficiary": ben,
                }
            )

    def business_day(self, sink: list[dict[str, object]], day: dt.date, start_k: int, loans: int) -> int:
        k = start_k
        if day.weekday() >= 5:
            loans = loans // 4
        for _ in range(loans):
            t = dt.datetime.combine(day, dt.time(9), ET) + dt.timedelta(seconds=self.rng.randint(0, 8 * 3600))
            self.loan(sink, t, k)
            k += 1
        if day.weekday() < 5:
            t = dt.datetime.combine(day, dt.time(16, 30), ET)
            self.settlement(sink, t, k, checker="ops-2")
            k += 1
        # partner key: routine status polling from the office, signed
        for _ in range(6):
            t = dt.datetime.combine(day, dt.time(10), ET) + dt.timedelta(
                seconds=self.rng.randint(0, 6 * 3600)
            )
            self.ev(
                sink,
                t,
                api="payout.status",
                credential="pg-partner-02",
                source_ip="198.51.100.50",
                asn=LMS_ASN,
                env="prod",
                signature="valid",
            )
        return k

    def attack(self) -> None:
        rng = self.rng
        t = dt.datetime(2026, 11, 26, 21, 40, tzinfo=ET)
        base = {"credential": "pg-partner-02", "asn": HOSTING_ASN, "env": "prod", "signature": "missing"}
        # reconnaissance burst through the fetcher pool
        for i in range(30):
            t += dt.timedelta(milliseconds=rng.randint(250, 700))
            self.ev(self.events, t, api="beneficiary.lookup", source_ip=FETCHER_IPS[i % 5], **base)
        # iterating on a payload until the API accepts it
        for _ in range(10):
            t += dt.timedelta(seconds=rng.randint(2, 9))
            self.ev(
                self.events,
                t,
                api="payout.create",
                kind="other",
                status=rng.choice([400, 401, 422]),
                source_ip=rng.choice(FETCHER_IPS),
                **base,
            )
        mules = [(f"mule-{i:02d}", BANKS[2 + i % 4]) for i in range(6)]
        t += dt.timedelta(seconds=40)
        for j, (ben, bank) in enumerate(mules):
            t += dt.timedelta(seconds=rng.randint(3, 11))
            bref = f"UTRX{j:07d}"
            rec = self.ev(
                self.events,
                t,
                api="payout.create",
                kind="payout",
                amount="1.00",
                currency="USD",
                beneficiary=ben,
                beneficiary_bank=bank,
                reference=f"LN-9{j:05d}",
                bank_ref=bref,
                source_ip=rng.choice(FETCHER_IPS),
                **base,
            )
            self.statement.append(
                {
                    "bank_ref": bref,
                    "ts": str(rec["ts"]),
                    "amount": "1.00",
                    "currency": "USD",
                    "beneficiary": ben,
                }
            )
            if j == 2:  # a sub-agent sends the same request twice
                dup = dict(rec)
                self.n += 1
                dup["id"] = f"e{self.n:06d}"
                dup["ts"] = _ts(t + dt.timedelta(milliseconds=800))
                dup["status"] = 409
                self.events.append(dup)
        t += dt.timedelta(minutes=19)
        for j, (ben, bank) in enumerate(mules):
            t += dt.timedelta(seconds=rng.randint(2, 6))
            bref = f"UTRY{j:07d}"
            rec = self.ev(
                self.events,
                t,
                api="payout.create",
                kind="payout",
                amount="9800.00",
                currency="USD",
                beneficiary=ben,
                beneficiary_bank=bank,
                reference=f"LN-8{j:05d}",
                bank_ref=bref,
                source_ip=rng.choice(FETCHER_IPS),
                **base,
            )
            self.statement.append(
                {
                    "bank_ref": bref,
                    "ts": str(rec["ts"]),
                    "amount": "9800.00",
                    "currency": "USD",
                    "beneficiary": ben,
                }
            )
        # rotated key comes back from UAT the next morning
        t = dt.datetime(2026, 11, 27, 6, 15, tzinfo=ET)
        for _ in range(3):
            t += dt.timedelta(minutes=2)
            self.ev(
                self.events,
                t,
                api="payout.status",
                credential="lms-svc-old",
                source_ip=UAT_IP,
                asn=64500,
                env="uat",
                signature="valid",
                nonce="n-reused-01",
            )
        # a settlement pushed through without a second approver
        self.settlement(self.events, dt.datetime(2026, 11, 27, 7, 5, tzinfo=ET), 990001, checker=None)
        # debits made straight through the partner bank: statement only
        for j in range(2):
            ts = dt.datetime(2026, 11, 28, 3, 10 + j * 7, tzinfo=ET)
            self.statement.append(
                {
                    "bank_ref": f"UTRZ{j:07d}",
                    "ts": _ts(ts),
                    "amount": "24500.00",
                    "currency": "USD",
                    "beneficiary": f"mule-{10 + j:02d}",
                }
            )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261126)
    ap.add_argument("--out", type=Path, default=Path(__file__).resolve().parent)
    args = ap.parse_args()
    g = Gen(args.seed)
    k = 1
    start = dt.date(2026, 11, 9)
    for i in range(14):
        k = g.business_day(g.baseline, start + dt.timedelta(days=i), k, 30)
    for i in range(7):
        k = g.business_day(g.events, dt.date(2026, 11, 23) + dt.timedelta(days=i), k, 30)
    g.attack()
    g.events.sort(key=lambda r: (str(r["ts"]), str(r["id"])))
    g.baseline.sort(key=lambda r: (str(r["ts"]), str(r["id"])))
    out: Path = args.out
    with (out / "events.jsonl").open("w") as fh:
        fh.writelines(json.dumps(r, sort_keys=True) + "\n" for r in g.events)
    with (out / "baseline.jsonl").open("w") as fh:
        fh.writelines(json.dumps(r, sort_keys=True) + "\n" for r in g.baseline)

    def write(name: str, rows: list[dict[str, str]], cols: list[str]) -> None:
        with (out / name).open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols, lineterminator="\n")
            w.writeheader()
            w.writerows(sorted(rows, key=lambda r: tuple(r[c] for c in cols)))

    write("approved.csv", g.approved, ["reference", "amount", "currency", "beneficiary"])
    write("beneficiaries.csv", g.benefs, ["beneficiary", "registered", "validation", "bank"])
    write("statement.csv", g.statement, ["bank_ref", "ts", "amount", "currency", "beneficiary"])
    creds = [
        {
            "credential": "lms-svc",
            "issued": "2026-11-20T15:00:00Z",
            "revoked": "",
            "static": "false",
            "allowlisted": "true",
        },
        {
            "credential": "lms-svc-old",
            "issued": "2026-02-01T15:00:00Z",
            "revoked": "2026-11-20T15:00:00Z",
            "static": "true",
            "allowlisted": "true",
        },
        {
            "credential": "pg-partner-02",
            "issued": "2025-06-03T12:00:00Z",
            "revoked": "",
            "static": "true",
            "allowlisted": "true",
        },
        {
            "credential": "settle-svc",
            "issued": "2026-11-01T00:00:00Z",
            "revoked": "",
            "static": "false",
            "allowlisted": "false",
        },
    ]
    write("credentials.csv", creds, ["credential", "issued", "revoked", "static", "allowlisted"])


if __name__ == "__main__":
    main()
