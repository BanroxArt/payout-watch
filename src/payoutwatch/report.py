"""Summaries, incident timelines and the three output formats."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from payoutwatch import __version__
from payoutwatch.codes import CODES, SOURCES, severity_rank
from payoutwatch.detect import Decision, Finding, ScanResult
from payoutwatch.posture import Gap
from payoutwatch.reconcile import RecResult
from payoutwatch.windows import Window

SIGNAL_FAMILIES = ("I", "C")


@dataclass(frozen=True, slots=True)
class Incident:
    """Everything one credential did from its first warning sign on."""

    credential: str
    first_signal: Finding
    first_probe: Finding | None
    first_cashout: Finding | None
    held: int
    held_value: Mapping[str, Decimal]
    passed_after_signal: int
    passed_value: Mapping[str, Decimal]
    codes: Mapping[str, int]

    @property
    def signal_to_cashout(self) -> dt.timedelta | None:
        if self.first_cashout is None:
            return None
        return self.first_cashout.ts - self.first_signal.ts


def incidents(result: ScanResult) -> list[Incident]:
    """One incident per credential that has at least one high or critical finding."""
    by_cred: dict[str, list[Finding]] = defaultdict(list)
    for f in result.findings:
        by_cred[f.credential].append(f)
    dec_by_cred: dict[str, list[Decision]] = defaultdict(list)
    for d in result.decisions:
        dec_by_cred[d.credential].append(d)
    out: list[Incident] = []
    high = severity_rank("high")
    for cred, fs in by_cred.items():
        if not any(severity_rank(f.severity) >= high and f.family != "X" for f in fs):
            continue
        fs.sort(key=lambda f: (f.ts, f.event_id, f.code))
        signals = [f for f in fs if f.family in SIGNAL_FAMILIES or f.code in ("PW-PROBE", "PW-REF-ORPHAN")]
        first = signals[0] if signals else next(f for f in fs if f.family != "X")
        probe = next((f for f in fs if f.code == "PW-PROBE"), None)
        cash = next((f for f in fs if f.code == "PW-PROBE-THEN-LARGE"), None)
        held_v: dict[str, Decimal] = defaultdict(Decimal)
        pass_v: dict[str, Decimal] = defaultdict(Decimal)
        held = passed = 0
        for d in dec_by_cred[cred]:
            if d.action == "hold":
                held += 1
                held_v[d.currency] += d.amount
            elif d.action == "pass" and d.ts >= first.ts:
                passed += 1
                pass_v[d.currency] += d.amount
        out.append(
            Incident(
                cred,
                first,
                probe,
                cash,
                held,
                dict(held_v),
                passed,
                dict(pass_v),
                dict(Counter(f.code for f in fs)),
            )
        )
    out.sort(key=lambda i: (i.first_signal.ts, i.credential))
    return out


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _money(m: Mapping[str, Decimal]) -> str:
    return ", ".join(f"{v} {k}" for k, v in sorted(m.items())) or "0"


def _totals(decisions: Iterable[Decision]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for a in ("hold", "review", "pass"):
        ds = [d for d in decisions if d.action == a]
        val: dict[str, Decimal] = defaultdict(Decimal)
        for d in ds:
            val[d.currency] += d.amount
        out[a] = {"count": len(ds), "value": {k: str(v) for k, v in sorted(val.items())}}
    return out


def _finding_json(f: Finding) -> dict[str, Any]:
    return {
        "code": f.code,
        "severity": f.severity,
        "event": f.event_id,
        "credential": f.credential,
        "ts": f.ts.isoformat(),
        "message": f.message,
        "evidence": dict(f.evidence),
        "labels": list(f.labels),
        "source": SOURCES[CODES[f.code][2]][1] or "own",
    }


def scan_json(result: ScanResult, inputs: Mapping[str, str]) -> str:
    doc = {
        "tool": f"payout-watch {__version__}",
        "inputs_sha256": dict(inputs),
        "events": result.events,
        "debits": len(result.decisions),
        "totals": _totals(result.decisions),
        "findings_by_code": dict(sorted(Counter(f.code for f in result.findings).items())),
        "suppressed_repeats": dict(sorted(result.suppressed.items())),
        "incidents": [
            {
                "credential": i.credential,
                "first_signal": _finding_json(i.first_signal),
                "first_probe": _finding_json(i.first_probe) if i.first_probe else None,
                "first_cashout": _finding_json(i.first_cashout) if i.first_cashout else None,
                "signal_to_cashout_s": (
                    int(i.signal_to_cashout.total_seconds()) if i.signal_to_cashout is not None else None
                ),
                "held": i.held,
                "held_value": {k: str(v) for k, v in sorted(i.held_value.items())},
                "passed_after_signal": i.passed_after_signal,
                "passed_value": {k: str(v) for k, v in sorted(i.passed_value.items())},
                "codes": dict(sorted(i.codes.items())),
            }
            for i in incidents(result)
        ],
        "decisions": [
            {
                "event": d.event_id,
                "credential": d.credential,
                "ts": d.ts.isoformat(),
                "amount": str(d.amount),
                "currency": d.currency,
                "beneficiary": d.beneficiary,
                "action": d.action,
                "codes": list(d.codes),
            }
            for d in result.decisions
        ],
        "findings": [_finding_json(f) for f in result.findings],
    }
    return json.dumps(doc, indent=2, sort_keys=False)


def _incident_lines(inc: Incident) -> list[str]:
    lines = [f"credential {inc.credential}"]
    f = inc.first_signal
    lines.append(f"  first sign   {f.ts.isoformat()}  {f.code}  {f.message}")
    if inc.first_probe:
        p = inc.first_probe
        lines.append(f"  first probe  {p.ts.isoformat()}  {p.message}")
    if inc.first_cashout:
        c = inc.first_cashout
        lines.append(f"  cash-out     {c.ts.isoformat()}  {c.message}")
        gap = inc.signal_to_cashout
        assert gap is not None
        lines.append(f"  first sign to cash-out: {int(gap.total_seconds() // 60)} min")
    lines.append(f"  held {inc.held} ({_money(inc.held_value)})")
    if inc.passed_after_signal:
        lines.append(
            f"  passed after first sign: {inc.passed_after_signal} ({_money(inc.passed_value)}); check these"
        )
    top = ", ".join(f"{k} x{v}" for k, v in sorted(inc.codes.items(), key=lambda kv: (-kv[1], kv[0]))[:8])
    lines.append(f"  codes: {top}")
    return lines


def scan_text(result: ScanResult, min_severity: str = "medium") -> str:
    t = _totals(result.decisions)
    out = [
        f"payout-watch {__version__}: {result.events} events, {len(result.decisions)} debits",
        "  ".join(f"{a}: {t[a]['count']} ({_money(t[a]['value'])})" for a in ("hold", "review", "pass")),
        "",
    ]
    incs = incidents(result)
    if incs:
        out.append(f"{len(incs)} incident(s)")
        for inc in incs:
            out += _incident_lines(inc)
        out.append("")
    floor = severity_rank(min_severity)
    shown = [f for f in result.findings if severity_rank(f.severity) >= floor]
    out.append(f"findings at {min_severity} or above: {len(shown)} of {len(result.findings)}")
    for f in shown:
        lab = f"  [{', '.join(f.labels)}]" if f.labels else ""
        out.append(
            f"{f.ts.isoformat()}  {f.severity:<8} {f.code:<22} {f.event_id}  {f.credential}  {f.message}{lab}"
        )
    if result.suppressed:
        rep = ", ".join(f"{k} x{v}" for k, v in sorted(result.suppressed.items()))
        out.append(f"repeats not shown (non-debit calls, same credential and code): {rep}")
    return "\n".join(out) + "\n"


def scan_markdown(result: ScanResult, inputs: Mapping[str, str]) -> str:
    t = _totals(result.decisions)
    out = [
        "# payout-watch evidence pack",
        "",
        f"Tool: payout-watch {__version__}. Engineering checklist, not legal advice.",
        "",
        "## Inputs",
        "",
        "| file | sha256 |",
        "|---|---|",
    ]
    out += [f"| {k} | `{v}` |" for k, v in sorted(inputs.items())]
    out += ["", "## Payout decisions", "", "| action | count | value |", "|---|---:|---|"]
    out += [f"| {a} | {t[a]['count']} | {_money(t[a]['value'])} |" for a in ("hold", "review", "pass")]
    out += ["", "## Incidents", ""]
    incs = incidents(result)
    if not incs:
        out.append("None.")
    for inc in incs:
        out += ["```", *_incident_lines(inc), "```", ""]
    out += ["## Held payouts", "", "| time (UTC) | event | credential | amount | beneficiary | codes |"]
    out.append("|---|---|---|---|---|---|")
    for d in result.decisions:
        if d.action == "hold":
            out.append(
                f"| {d.ts.isoformat()} | {d.event_id} | {d.credential} | {d.amount} {d.currency} "
                f"| {d.beneficiary} | {' '.join(d.codes)} |"
            )
    out += ["", "## Sources", ""]
    used = sorted({CODES[f.code][2] for f in result.findings})
    for key in used:
        cite, url = SOURCES[key]
        out.append(f"- {cite}" + (f": {url}" if url else ""))
    return "\n".join(out) + "\n"


def rec_text(res: RecResult) -> str:
    out = [f"matched {res.matched}; findings {len(res.findings)}"]
    for f in res.findings:
        out.append(
            f"{f.ts.isoformat()}  {f.severity:<8} {f.code:<20} {f.bank_ref or '-'}  {f.system_id or '-'}  "
            f"{f.amount} {f.currency}  {f.message}"
        )
    return "\n".join(out) + "\n"


def rec_json(res: RecResult) -> str:
    return json.dumps(
        {
            "matched": res.matched,
            "findings": [
                {
                    "code": f.code,
                    "severity": f.severity,
                    "system_id": f.system_id,
                    "bank_ref": f.bank_ref,
                    "ts": f.ts.isoformat(),
                    "amount": str(f.amount),
                    "currency": f.currency,
                    "message": f.message,
                }
                for f in res.findings
            ],
        },
        indent=2,
    )


def posture_text(gaps: Sequence[Gap]) -> str:
    if not gaps:
        return "no gaps against the listed recommendations\n"
    names = {"0046": "CIAD-2026-0046", "0058": "CIAD-2026-0058", "fbi": "FBI FLASH-20261113-001"}
    out = [f"{len(gaps)} gap(s)"]
    for g in sorted(gaps, key=lambda g: (-severity_rank(g.severity), g.code)):
        out += [f"{g.severity:<8} {g.code}: {g.message}", f'         {names[g.source]}: "{g.quote}"']
    return "\n".join(out) + "\n"


def posture_json(gaps: Sequence[Gap]) -> str:
    return json.dumps(
        [
            {
                "code": g.code,
                "severity": g.severity,
                "controls": g.control,
                "message": g.message,
                "quote": g.quote,
                "source": g.source,
            }
            for g in gaps
        ],
        indent=2,
    )


def windows_text(ws: Sequence[Window], tz: str) -> str:
    out = [f"low-coverage windows ({tz})"]
    for w in ws:
        out.append(
            f"{w.start:%a %Y-%m-%d %H:%M} -> {w.end:%a %Y-%m-%d %H:%M}  "
            f"{w.hours:5.1f} h  {', '.join(w.labels)}"
        )
    return "\n".join(out) + "\n"
