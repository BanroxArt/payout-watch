"""Command line: scan, reconcile, posture, windows, codes."""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from collections.abc import Sequence
from pathlib import Path

from payoutwatch import __version__
from payoutwatch.codes import CODES, SEVERITIES, SOURCES
from payoutwatch.detect import scan
from payoutwatch.model import (
    InputError,
    Policy,
    read_approved,
    read_beneficiaries,
    read_credentials,
    read_events,
    read_policy,
    read_statement,
)
from payoutwatch.posture import assess, read_controls
from payoutwatch.reconcile import Record, reconcile, records_from_events
from payoutwatch.report import (
    posture_json,
    posture_text,
    rec_json,
    rec_text,
    scan_json,
    scan_markdown,
    scan_text,
    sha256_file,
    windows_text,
)
from payoutwatch.windows import upcoming


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="payoutwatch", description=__doc__)
    ap.add_argument("--version", action="version", version=f"payout-watch {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="replay API call logs and decide hold, review or pass per debit")
    s.add_argument("events", type=Path, help="JSONL, one API call per line")
    s.add_argument("--policy", type=Path)
    s.add_argument("--approved", type=Path, help="CSV of approved payouts (reference, amount, ...)")
    s.add_argument("--beneficiaries", type=Path, help="CSV beneficiary register")
    s.add_argument("--credentials", type=Path, help="CSV credential inventory")
    s.add_argument("--baseline", type=Path, help="older JSONL used only to learn history")
    s.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    s.add_argument("--min-severity", choices=SEVERITIES, default="medium")
    s.add_argument("--fail-on", choices=("hold", "review", "never"), default="hold")

    r = sub.add_parser("reconcile", help="compare system payouts with the bank statement")
    r.add_argument("statement", type=Path, help="CSV bank or aggregator statement")
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("--events", type=Path, help="JSONL API calls; successful debits are the records")
    g.add_argument("--ledger", type=Path, help="CSV of system payouts (id, ts, amount, currency, ...)")
    r.add_argument("--tolerance-hours", type=float, default=48.0)
    r.add_argument("--settle-lag-hours", type=float, default=24.0)
    r.add_argument("--format", choices=("text", "json"), default="text")

    p = sub.add_parser("posture", help="check a controls file against the advisories")
    p.add_argument("controls", type=Path)
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="high")

    w = sub.add_parser("windows", help="list upcoming low-coverage windows")
    w.add_argument("--policy", type=Path)
    w.add_argument("--from", dest="start", type=dt.date.fromisoformat, default=None)
    w.add_argument("--days", type=int, default=14)
    w.add_argument("--nights", action="store_true")

    sub.add_parser("codes", help="list every finding code with its source")
    return ap


def _ledger(path: Path) -> list[Record]:
    import csv

    from payoutwatch.model import parse_amount, parse_ts

    out = []
    with path.open(newline="", encoding="utf-8") as fh:
        for n, row in enumerate(csv.DictReader(fh), 2):
            where = f"{path.name}:{n}"
            for col in ("id", "ts", "amount", "currency"):
                if not row.get(col):
                    raise InputError(f"{where}: missing {col}")
            out.append(
                Record(
                    row["id"],
                    parse_ts(row["ts"], where),
                    parse_amount(row["amount"], where),
                    row["currency"].upper(),
                    row.get("beneficiary") or None,
                    row.get("bank_ref") or None,
                )
            )
    return out


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return _run(args)
    except (InputError, ValueError) as exc:
        print(f"payoutwatch: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"payoutwatch: {exc}", file=sys.stderr)
        return 2


def _run(args: argparse.Namespace) -> int:
    if args.cmd == "codes":
        for code, (fam, sev, src, meaning) in CODES.items():
            print(f"{code:<26} {fam} {sev:<8} {src:<10} {meaning}")
        print()
        for key, (cite, url) in SOURCES.items():
            print(f"{key}: {cite}" + (f"\n  {url}" if url else ""))
        return 0
    if args.cmd == "windows":
        policy = read_policy(args.policy) if args.policy else Policy()
        start = args.start or dt.date.today()
        print(windows_text(upcoming(start, args.days, policy, nights=args.nights), policy.timezone), end="")
        return 0
    if args.cmd == "posture":
        gaps = assess(read_controls(args.controls))
        print(posture_text(gaps) if args.format == "text" else posture_json(gaps), end="\n")
        if args.fail_on == "never":
            return 0
        floor = SEVERITIES.index(args.fail_on)
        return 1 if any(SEVERITIES.index(g.severity) >= floor for g in gaps) else 0
    if args.cmd == "reconcile":
        records = records_from_events(read_events(args.events)) if args.events else _ledger(args.ledger)
        res = reconcile(
            records,
            read_statement(args.statement),
            dt.timedelta(hours=args.tolerance_hours),
            dt.timedelta(hours=args.settle_lag_hours),
        )
        print(rec_text(res) if args.format == "text" else rec_json(res), end="")
        return 1 if any(f.severity in ("high", "critical") for f in res.findings) else 0
    # scan
    policy = read_policy(args.policy) if args.policy else Policy()
    inputs: dict[str, Path] = {"events": args.events}
    for name in ("policy", "approved", "beneficiaries", "credentials", "baseline"):
        if getattr(args, name) is not None:
            inputs[name] = getattr(args, name)
    result = scan(
        read_events(args.events),
        policy,
        read_approved(args.approved) if args.approved else None,
        read_beneficiaries(args.beneficiaries) if args.beneficiaries else None,
        read_credentials(args.credentials) if args.credentials else None,
        read_events(args.baseline) if args.baseline else (),
    )
    hashes = {f"{k} ({v.name})": sha256_file(v) for k, v in inputs.items()}
    if args.format == "json":
        print(scan_json(result, hashes))
    elif args.format == "markdown":
        print(scan_markdown(result, hashes), end="")
    else:
        print(scan_text(result, args.min_severity), end="")
    actions = {d.action for d in result.decisions}
    if args.fail_on == "hold" and "hold" in actions:
        return 1
    if args.fail_on == "review" and actions & {"hold", "review"}:
        return 1
    return 0
