"""The streaming detector.

``Watch.observe`` takes one API call at a time, in timestamp order, and returns
the findings for that call. Sliding windows (recent calls per credential, nonces,
request bodies, flow stages) are pruned as time moves on; history that the rules
need for good (beneficiaries already paid, references already paid, networks each
credential has used, daily totals) grows with the number of distinct values. The
same object can sit behind a payout API and answer before money moves, or replay
a month of logs. ``scan`` is the batch form: it sorts and feeds a fresh
``Watch``, so the two always agree.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import statistics
from collections import defaultdict, deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from decimal import Decimal
from zoneinfo import ZoneInfo

from payoutwatch.codes import CODES, bump, severity_rank
from payoutwatch.model import Approved, Beneficiary, Credential, Event, Policy
from payoutwatch.windows import labels_at

NONPROD_ENVS = frozenset(
    {"uat", "staging", "stage", "test", "testing", "dev", "development", "sandbox", "qa"}
)


@dataclass(frozen=True, slots=True)
class Finding:
    code: str
    severity: str
    event_id: str
    credential: str
    ts: dt.datetime
    message: str
    evidence: Mapping[str, str] = field(default_factory=dict)
    labels: tuple[str, ...] = ()

    @property
    def family(self) -> str:
        return CODES[self.code][0]


@dataclass(frozen=True, slots=True)
class Decision:
    """What to do with one debit: ``hold``, ``review`` or ``pass``."""

    event_id: str
    credential: str
    ts: dt.datetime
    amount: Decimal
    currency: str
    beneficiary: str
    action: str
    codes: tuple[str, ...]


def origin_key(ev: Event) -> str | None:
    """The network a call came from: its ASN when known, else its /24 or /48."""
    if ev.asn is not None:
        return f"AS{ev.asn}"
    if ev.source_ip is None:
        return None
    ip = ipaddress.ip_address(ev.source_ip)
    prefix = 24 if ip.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def _in(ip: str | None, nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]) -> bool:
    if ip is None or not nets:
        return False
    addr = ipaddress.ip_address(ip)
    return any(addr.version == n.version and addr in n for n in nets)


def _prune(q: deque[tuple[dt.datetime, str]], now: dt.datetime, window: dt.timedelta) -> None:
    while q and now - q[0][0] > window:
        q.popleft()


class Watch:
    """Incremental detector. Feed events with ``observe`` in timestamp order."""

    def __init__(
        self,
        policy: Policy,
        approved: Mapping[str, Approved] | None = None,
        beneficiaries: Mapping[str, Beneficiary] | None = None,
        credentials: Mapping[str, Credential] | None = None,
    ) -> None:
        self.policy = policy
        self.approved = approved
        self.beneficiaries = beneficiaries
        self.credentials = credentials
        self._tz = ZoneInfo(policy.timezone)
        self._last: dt.datetime | None = None
        self._paid: dict[str, dt.datetime] = {}
        self._first_seen_benef: dict[str, dt.datetime] = {}
        self._probes: dict[str, deque[tuple[dt.datetime, str]]] = defaultdict(deque)
        self._probe_amount: dict[str, Decimal] = {}
        self._refs_paid: dict[str, str] = {}
        self._day: dict[tuple[str, dt.date, str], Decimal] = defaultdict(Decimal)
        self._debits: dict[str, deque[tuple[dt.datetime, str]]] = defaultdict(deque)
        self._fanout: dict[str, deque[tuple[dt.datetime, str, str]]] = defaultdict(deque)
        self._stages: dict[str, dict[str, dt.datetime]] = defaultdict(dict)
        self._nonces: dict[str, dict[str, dt.datetime]] = defaultdict(dict)
        self._nonce_q: deque[tuple[dt.datetime, str, str]] = deque()
        self._origins: dict[str, tuple[dt.datetime, set[str]]] = {}
        self._calls: dict[str, deque[dt.datetime]] = defaultdict(deque)
        self._burst: dict[str, bool] = defaultdict(bool)
        self._last_call: dict[str, dt.datetime] = {}
        self._bodies: dict[tuple[str, str], dt.datetime] = {}
        self._fails: dict[str, deque[tuple[dt.datetime, str]]] = defaultdict(deque)
        self._once: set[tuple[str, str]] = set()
        self._no_threshold: set[str] = set()
        self.suppressed: dict[str, int] = defaultdict(int)
        self.decisions: list[Decision] = []

    # ------------------------------------------------------------------ helpers

    def _f(self, code: str, ev: Event, message: str, **evidence: str) -> Finding:
        return Finding(code, CODES[code][1], ev.id, ev.credential, ev.ts, message, dict(evidence))

    def prime(self, events: Iterable[Event]) -> None:
        """Learn history (beneficiaries paid, origins, references paid) without findings."""
        for ev in sorted(events, key=lambda e: (e.ts, e.id)):
            self._learn(ev)
        self.decisions.clear()

    def _learn(self, ev: Event) -> None:
        if self._last is not None and ev.ts < self._last:
            raise ValueError(f"event {ev.id} is older than the previous event; sort the input")
        self._last = ev.ts
        key = origin_key(ev)
        if key is not None:
            _first, seen = self._origins.setdefault(ev.credential, (ev.ts, set()))
            seen.add(key)
        if ev.is_debit and ev.beneficiary is not None:
            self._first_seen_benef.setdefault(ev.beneficiary, ev.ts)
            if ev.ok:
                self._paid.setdefault(ev.beneficiary, ev.ts)
                if ev.reference is not None:
                    self._refs_paid.setdefault(ev.reference, ev.id)

    # ------------------------------------------------------------------ main entry

    def observe(self, ev: Event) -> list[Finding]:
        if self._last is not None and ev.ts < self._last:
            raise ValueError(f"event {ev.id} is older than the previous event; sort the input")
        self._last = ev.ts
        out: list[Finding] = []
        identity = self._identity(ev)
        out += self._dedupe(ev, identity)
        out += self._cadence(ev)
        if ev.is_debit:
            out += self._transaction(ev)
        if ev.kind == "settlement" and (ev.checker is None or ev.checker == ev.maker):
            out.append(
                self._f(
                    "PW-SETTLE-NO-CHECKER",
                    ev,
                    "settlement instruction approved by its maker or by nobody",
                    maker=ev.maker or "-",
                    checker=ev.checker or "-",
                )
            )
        out = self._coverage(ev, out)
        self._record_stage(ev)
        if ev.is_debit:
            self._decide(ev, out)
        return out

    def _dedupe(self, ev: Event, found: list[Finding]) -> list[Finding]:
        """Identity findings repeat on every call; keep all on debits, the first elsewhere."""
        if ev.is_debit:
            return found
        kept: list[Finding] = []
        for f in found:
            key = (ev.credential, f.code)
            if key in self._once:
                self.suppressed[f.code] += 1
                continue
            self._once.add(key)
            kept.append(f)
        return kept

    # ------------------------------------------------------------------ identity

    def _identity(self, ev: Event) -> list[Finding]:
        p = self.policy
        out: list[Finding] = []
        cred = None
        if self.credentials is not None:
            cred = self.credentials.get(ev.credential)
            if cred is None:
                out.append(self._f("PW-CRED-UNKNOWN", ev, "credential is not in the inventory"))
        if cred is not None:
            if cred.revoked is not None and ev.ts >= cred.revoked:
                out.append(
                    self._f(
                        "PW-CRED-REVOKED",
                        ev,
                        "credential used after its revocation time",
                        revoked=cred.revoked.isoformat(),
                    )
                )
            if ev.is_debit and cred.static and ev.ts - cred.issued > p.static_max_age:
                age = (ev.ts - cred.issued).days
                msg = f"static credential {age} days old"
                out.append(self._f("PW-CRED-STATIC", ev, msg, age_days=str(age)))
        if ev.signature in ("missing", "invalid"):
            out.append(self._f("PW-UNSIGNED", ev, f"request signature {ev.signature}"))
        if ev.signed_ts is not None and abs(ev.ts - ev.signed_ts) > p.ts_skew:
            skew = int(abs((ev.ts - ev.signed_ts).total_seconds()))
            out.append(self._f("PW-TS-SKEW", ev, f"signed timestamp off by {skew} s", skew_s=str(skew)))
        if ev.nonce is not None:
            out += self._nonce(ev)
        if ev.attestation in ("fail", "missing"):
            out.append(self._f("PW-ATTEST-FAIL", ev, f"app attestation {ev.attestation}"))
        if _in(ev.source_ip, p.fetcher_nets):
            allow = "allowlisted credential" if cred is not None and cred.allowlisted else "credential"
            out.append(
                self._f(
                    "PW-FETCHER-SOURCE",
                    ev,
                    f"{allow} called from a shared fetcher pool anyone can make fetch a URL",
                    source_ip=ev.source_ip or "",
                )
            )
        if _in(ev.source_ip, p.nonprod_nets) or (ev.env is not None and ev.env.lower() in NONPROD_ENVS):
            out.append(
                self._f(
                    "PW-NONPROD-SOURCE",
                    ev,
                    "production API called from a non-production environment",
                    env=ev.env or "-",
                    source_ip=ev.source_ip or "-",
                )
            )
        if ev.asn is not None and ev.asn in p.hosting_asns:
            out.append(self._f("PW-HOSTING-SOURCE", ev, f"source AS{ev.asn} is hosting", asn=str(ev.asn)))
        out += self._origin(ev)
        return out

    def _nonce(self, ev: Event) -> list[Finding]:
        assert ev.nonce is not None
        ttl = max(self.policy.ts_skew * 2, dt.timedelta(hours=24))
        while self._nonce_q and ev.ts - self._nonce_q[0][0] > ttl:
            t, c, n = self._nonce_q.popleft()
            if self._nonces[c].get(n) == t:
                del self._nonces[c][n]
        seen = self._nonces[ev.credential].get(ev.nonce)
        self._nonces[ev.credential][ev.nonce] = ev.ts
        self._nonce_q.append((ev.ts, ev.credential, ev.nonce))
        if seen is None:
            return []
        msg = "nonce already used on this credential"
        return [self._f("PW-NONCE-REPLAY", ev, msg, first=seen.isoformat())]

    def _origin(self, ev: Event) -> list[Finding]:
        key = origin_key(ev)
        if key is None:
            return []
        state = self._origins.get(ev.credential)
        if state is None:
            self._origins[ev.credential] = (ev.ts, {key})
            return []
        first, seen = state
        if key in seen:
            return []
        seen.add(key)
        if ev.ts - first < self.policy.origin_learning:
            return []
        return [
            self._f(
                "PW-CRED-NEW-ORIGIN",
                ev,
                f"first call from {key} after {(ev.ts - first).days} days of history",
                origin=key,
                known=str(len(seen) - 1),
            )
        ]

    # ------------------------------------------------------------------ cadence

    def _cadence(self, ev: Event) -> list[Finding]:
        p = self.policy
        out: list[Finding] = []
        c = ev.credential
        last = self._last_call.get(c)
        if last is not None and ev.ts - last > p.burst_reset:
            self._burst[c] = False
            self._calls[c].clear()
        self._last_call[c] = ev.ts
        calls = self._calls[c]
        calls.append(ev.ts)
        while len(calls) > p.machine_calls:
            calls.popleft()
        if len(calls) == p.machine_calls:
            gaps = [(b - a).total_seconds() for a, b in zip(calls, list(calls)[1:], strict=False)]
            med = statistics.median(gaps)
            if med < p.machine_median_gap and not self._burst[c]:
                self._burst[c] = True
                mean = statistics.fmean(gaps)
                cv = statistics.pstdev(gaps) / mean if mean > 0 else 0.0
                out.append(
                    self._f(
                        "PW-MACHINE-CADENCE",
                        ev,
                        f"{len(calls)} calls with a median gap of {med:.3f} s",
                        calls=str(len(calls)),
                        median_gap_s=f"{med:.3f}",
                        cv=f"{cv:.2f}",
                    )
                )
            elif self._burst[c] and ev.is_debit:
                out.append(self._f("PW-MACHINE-CADENCE", ev, "debit inside a machine-speed burst"))
        if ev.body_sha256 is not None:
            k = (c, ev.body_sha256)
            prev = self._bodies.get(k)
            self._bodies[k] = ev.ts
            if prev is not None and ev.ts - prev <= p.dup_window:
                gap = (ev.ts - prev).total_seconds()
                out.append(self._f("PW-DUP-REQUEST", ev, f"same request body {gap:.1f} s earlier"))
            if len(self._bodies) > 200_000:
                cutoff = ev.ts - p.dup_window
                self._bodies = {kk: t for kk, t in self._bodies.items() if t >= cutoff}
        fails = self._fails[c]
        _prune(fails, ev.ts, p.fail_window)
        if ev.status >= 400:
            fails.append((ev.ts, ev.id))
        elif ev.ok:
            if len(fails) >= p.fail_run:
                out.append(
                    self._f(
                        "PW-FAIL-ITERATE",
                        ev,
                        f"success after {len(fails)} failed calls in {p.fail_window}",
                        failures=str(len(fails)),
                        first_failure=fails[0][1],
                    )
                )
            fails.clear()
        return out

    # ------------------------------------------------------------------ transaction

    def _transaction(self, ev: Event) -> list[Finding]:
        assert ev.amount is not None and ev.currency is not None and ev.beneficiary is not None
        p = self.policy
        out: list[Finding] = []
        b = ev.beneficiary
        is_new = b not in self._paid
        self._first_seen_benef.setdefault(b, ev.ts)
        reg = None
        if self.beneficiaries is not None:
            reg = self.beneficiaries.get(b)
            if reg is None:
                out.append(self._f("PW-BENEF-UNKNOWN", ev, "beneficiary is not in the register"))
            elif reg.validation == "not_done":
                out.append(self._f("PW-BENEF-UNVALIDATED", ev, "beneficiary was never validated"))
            elif reg.validation == "name_mismatch":
                out.append(self._f("PW-BENEF-NAME-MISMATCH", ev, "name-to-account check failed"))
        registered = reg.registered if reg is not None else self._first_seen_benef[b]
        th = p.thresholds.get(ev.currency)
        if th is None:
            if ev.currency not in self._no_threshold:
                self._no_threshold.add(ev.currency)
                out.append(
                    self._f("PW-NO-THRESHOLDS", ev, f"no thresholds for {ev.currency}; amount rules skipped")
                )
        else:
            age = ev.ts - registered
            probes = self._probes[b]
            _prune(probes, ev.ts, p.probe_window)
            if ev.amount <= th.micro_max and is_new:
                out.append(
                    self._f("PW-PROBE", ev, f"{ev.amount} {ev.currency} to a beneficiary never paid before")
                )
                if ev.ok:
                    probes.append((ev.ts, ev.id))
                    self._probe_amount[ev.id] = ev.amount
            elif ev.amount > th.micro_max and age < p.cooling:
                out.append(
                    self._f(
                        "PW-COOLING",
                        ev,
                        f"beneficiary first seen {_dur(age)} ago; cooling period {_dur(p.cooling)}",
                        age_s=str(int(age.total_seconds())),
                    )
                )
            if ev.amount >= th.large_min and probes:
                pt, pid = probes[0]
                out.append(
                    self._f(
                        "PW-PROBE-THEN-LARGE",
                        ev,
                        f"{ev.amount} {ev.currency} {_dur(ev.ts - pt)} after a "
                        f"{self._probe_amount[pid]} test payout to the same beneficiary",
                        probe=pid,
                        gap_s=str(int((ev.ts - pt).total_seconds())),
                    )
                )
            txn_ceiling, day_ceiling = th.txn_ceiling, th.day_ceiling
            override = p.limits.get((ev.credential, ev.currency))
            if override is not None:
                txn_ceiling = override[0] if override[0] is not None else txn_ceiling
                day_ceiling = override[1] if override[1] is not None else day_ceiling
            if txn_ceiling is not None and ev.amount > txn_ceiling:
                out.append(self._f("PW-LIMIT-TXN", ev, f"over the {txn_ceiling} per-transaction ceiling"))
            if day_ceiling is not None:
                key = (ev.credential, ev.ts.astimezone(self._tz).date(), ev.currency)
                total = self._day[key] + ev.amount
                if total > day_ceiling:
                    out.append(
                        self._f(
                            "PW-LIMIT-DAY",
                            ev,
                            f"{total} {ev.currency} today on this credential; ceiling {day_ceiling}",
                            total=str(total),
                        )
                    )
                if ev.ok:
                    self._day[key] = total
        if self.approved is not None:
            out += self._reference(ev)
        if p.stage_order and ev.kind == "payout":
            out += self._stage(ev)
        if ev.ok:
            q = self._debits[ev.credential]
            _prune(q, ev.ts, p.velocity_window)
            q.append((ev.ts, ev.id))
            if len(q) > p.velocity_count:
                out.append(
                    self._f(
                        "PW-VELOCITY",
                        ev,
                        f"{len(q)} payouts in {p.velocity_window} (limit {p.velocity_count})",
                        count=str(len(q)),
                    )
                )
            if is_new and self._unvetted(reg, registered, ev.ts):
                fq = self._fanout[ev.credential]
                while fq and ev.ts - fq[0][0] > p.fanout_window:
                    fq.popleft()
                fq.append((ev.ts, b, ev.beneficiary_bank or "?"))
                benefs = {x[1] for x in fq}
                banks = {x[2] for x in fq if x[2] != "?"}
                if len(benefs) >= p.fanout_beneficiaries and len(banks) >= p.fanout_banks:
                    out.append(
                        self._f(
                            "PW-MULE-FANOUT",
                            ev,
                            f"{len(benefs)} new beneficiaries at {len(banks)} banks in {p.fanout_window}",
                            beneficiaries=str(len(benefs)),
                            banks=str(len(banks)),
                        )
                    )
            self._paid.setdefault(b, ev.ts)
        return out

    def _unvetted(self, reg: Beneficiary | None, registered: dt.datetime, now: dt.datetime) -> bool:
        """A new beneficiary nobody has vetted: unregistered, unvalidated or still cooling.

        Without a register every new beneficiary counts, which is noisy for lenders
        that pay a new borrower on every loan. Give the tool the register.
        """
        if self.beneficiaries is None:
            return True
        if reg is None or reg.validation != "ok":
            return True
        return now - registered < self.policy.cooling

    def _reference(self, ev: Event) -> list[Finding]:
        assert self.approved is not None and ev.amount is not None
        ref = ev.reference
        rec = self.approved.get(ref) if ref is not None else None
        if rec is None:
            return [self._f("PW-REF-ORPHAN", ev, f"reference {ref or '(none)'} has no approved record")]
        out: list[Finding] = []
        if rec.amount != ev.amount or rec.currency != ev.currency:
            out.append(
                self._f(
                    "PW-REF-AMOUNT",
                    ev,
                    f"approved {rec.amount} {rec.currency}, sent {ev.amount} {ev.currency}",
                    approved=f"{rec.amount} {rec.currency}",
                )
            )
        if rec.beneficiary != ev.beneficiary:
            out.append(self._f("PW-REF-BENEF", ev, "beneficiary differs from the approved record"))
        assert ref is not None
        first = self._refs_paid.get(ref)
        if first is not None:
            out.append(self._f("PW-REF-REUSE", ev, f"reference already paid by event {first}", first=first))
        elif ev.ok:
            self._refs_paid[ref] = ev.id
        return out

    def _stage(self, ev: Event) -> list[Finding]:
        p = self.policy
        required = p.stage_order[:-1]
        if not required:
            return []
        if ev.flow is None:
            return [self._f("PW-STAGE-SKIP", ev, "debit with no flow identifier to bind its stages")]
        seen = self._stages.get(ev.flow, {})
        prev = None
        for st in required:
            t = seen.get(st)
            if t is None or ev.ts - t > p.stage_ttl or (prev is not None and t < prev):
                return [
                    self._f(
                        "PW-STAGE-SKIP",
                        ev,
                        f"no {st} stage for flow {ev.flow} in the {p.stage_ttl} before the debit",
                        missing=st,
                    )
                ]
            prev = t
        return []

    # ------------------------------------------------------------------ context

    def _record_stage(self, ev: Event) -> None:
        if ev.ok and ev.stage is not None and ev.flow is not None and ev.stage != "debit":
            self._stages[ev.flow][ev.stage] = ev.ts
            if len(self._stages) > 500_000:
                cutoff = ev.ts - self.policy.stage_ttl
                self._stages = defaultdict(
                    dict, {k: v for k, v in self._stages.items() if max(v.values()) >= cutoff}
                )

    def _coverage(self, ev: Event, found: list[Finding]) -> list[Finding]:
        medium = severity_rank("medium")
        serious = [f for f in found if f.family != "X" and severity_rank(f.severity) >= medium]
        if not serious:
            return found
        labels = tuple(labels_at(ev.ts, self.policy))
        if not labels:
            return found
        do_bump = self.policy.bump_in_low_coverage
        bumped = [
            replace(f, severity=bump(f.severity) if do_bump else f.severity, labels=labels)
            if f.family != "X"
            else f
            for f in found
        ]
        bumped.append(self._f("PW-LOW-COVERAGE", ev, "inside a low-monitoring window: " + ", ".join(labels)))
        return bumped

    def _decide(self, ev: Event, found: list[Finding]) -> None:
        assert ev.amount is not None and ev.currency is not None and ev.beneficiary is not None
        ranks = [severity_rank(f.severity) for f in found if f.family in ("T", "I", "C")]
        top = max(ranks, default=-1)
        if top >= severity_rank("high"):
            action = "hold"
        elif top >= severity_rank("medium"):
            action = "review"
        else:
            action = "pass"
        self.decisions.append(
            Decision(
                ev.id,
                ev.credential,
                ev.ts,
                ev.amount,
                ev.currency,
                ev.beneficiary,
                action,
                tuple(sorted({f.code for f in found})),
            )
        )


def _dur(td: dt.timedelta) -> str:
    s = int(td.total_seconds())
    if s < 120:
        return f"{s} s"
    if s < 7200:
        return f"{s // 60} min"
    if s < 172800:
        return f"{s // 3600} h"
    return f"{s // 86400} d"


@dataclass(frozen=True, slots=True)
class ScanResult:
    findings: list[Finding]
    decisions: list[Decision]
    suppressed: dict[str, int]
    events: int


def scan(
    events: Iterable[Event],
    policy: Policy,
    approved: Mapping[str, Approved] | None = None,
    beneficiaries: Mapping[str, Beneficiary] | None = None,
    credentials: Mapping[str, Credential] | None = None,
    baseline: Iterable[Event] = (),
) -> ScanResult:
    w = Watch(policy, approved, beneficiaries, credentials)
    w.prime(baseline)
    ordered = sorted(events, key=lambda e: (e.ts, e.id))
    if w._last is not None and ordered and ordered[0].ts < w._last:
        raise ValueError("baseline events must all be older than the events being scanned")
    findings: list[Finding] = []
    for ev in ordered:
        findings += w.observe(ev)
    return ScanResult(findings, list(w.decisions), dict(w.suppressed), len(ordered))
