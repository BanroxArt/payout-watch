from __future__ import annotations

import datetime as dt
import ipaddress
from decimal import Decimal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from payoutwatch.detect import Watch, origin_key, scan
from payoutwatch.model import Approved, Beneficiary, Credential, Event
from tests.conftest import T0, debit, ev, policy


def codes(found: list) -> set[str]:  # type: ignore[type-arg]
    return {f.code for f in found}


def run(events: list[Event], **kw: object) -> list:  # type: ignore[type-arg]
    return scan(events, kw.pop("pol", policy()), **kw).findings  # type: ignore[arg-type]


# ---------------------------------------------------------------- probes


def test_probe_then_large_to_the_same_beneficiary() -> None:
    found = run([debit(0, "1.00", "m1"), debit(1200, "9800.00", "m1")])
    big = [f for f in found if f.event_id.endswith("") and f.code == "PW-PROBE-THEN-LARGE"]
    assert len(big) == 1
    assert big[0].evidence["gap_s"] == "1200"
    assert "PW-PROBE" in codes(found)


def test_large_to_a_different_beneficiary_is_not_a_probe_follow_up() -> None:
    assert "PW-PROBE-THEN-LARGE" not in codes(run([debit(0, "1.00", "m1"), debit(60, "9800.00", "m2")]))


def test_probe_expires_after_the_window() -> None:
    p = policy(probe_window=dt.timedelta(hours=1))
    found = run([debit(0, "1.00", "m1"), debit(3601, "9800.00", "m1")], pol=p)
    assert "PW-PROBE-THEN-LARGE" not in codes(found)


def test_micro_to_a_beneficiary_already_paid_is_not_a_probe() -> None:
    found = run([debit(0, "500.00", "m1"), debit(60, "1.00", "m1")])
    assert [f.code for f in found if f.code == "PW-PROBE"] == []


def test_failed_probe_does_not_arm_the_follow_up() -> None:
    found = run([debit(0, "1.00", "m1", status=500), debit(60, "9800.00", "m1")])
    assert "PW-PROBE-THEN-LARGE" not in codes(found)


def test_baseline_history_makes_a_beneficiary_known() -> None:
    w = scan([debit(10_000, "1.00", "m1")], policy(), baseline=[debit(0, "50.00", "m1")])
    assert "PW-PROBE" not in codes(w.findings)


def test_baseline_must_be_older() -> None:
    with pytest.raises(ValueError):
        scan([debit(0, "1.00")], policy(), baseline=[debit(10, "1.00")])


# ---------------------------------------------------------------- beneficiaries, cooling


def test_register_states() -> None:
    reg = {
        "ok": Beneficiary("ok", T0 - dt.timedelta(days=10), "ok", "A"),
        "nv": Beneficiary("nv", T0 - dt.timedelta(days=10), "not_done", "A"),
        "nm": Beneficiary("nm", T0 - dt.timedelta(days=10), "name_mismatch", "A"),
    }
    found = run(
        [debit(0, "50", "ok"), debit(1, "50", "nv"), debit(2, "50", "nm"), debit(3, "50", "zz")],
        beneficiaries=reg,
    )
    by_ben = {(f.event_id, f.code) for f in found}
    assert len(by_ben) == len(found)
    assert codes(found) >= {"PW-BENEF-UNVALIDATED", "PW-BENEF-NAME-MISMATCH", "PW-BENEF-UNKNOWN"}
    assert not [f for f in found if f.code.startswith("PW-BENEF") and f.message.startswith("ok")]


def test_cooling_uses_registration_time() -> None:
    reg = {"b": Beneficiary("b", T0 - dt.timedelta(hours=2), "ok", "A")}
    found = run([debit(0, "500", "b")], beneficiaries=reg)
    assert "PW-COOLING" in codes(found)
    reg = {"b": Beneficiary("b", T0 - dt.timedelta(hours=30), "ok", "A")}
    assert "PW-COOLING" not in codes(run([debit(0, "500", "b")], beneficiaries=reg))


def test_without_register_cooling_runs_from_first_sight() -> None:
    found = run([debit(0, "1.00", "b"), debit(3600, "500", "b"), debit(90_000, "500", "b")])
    cool = [f for f in found if f.code == "PW-COOLING"]
    assert len(cool) == 1


# ---------------------------------------------------------------- references


def test_reference_rules() -> None:
    appr = {
        "R1": Approved("R1", Decimal("100.00"), "USD", "b1"),
        "R2": Approved("R2", Decimal("100.00"), "USD", "b1"),
        "R3": Approved("R3", Decimal("100.00"), "USD", "b1"),
    }
    found = run(
        [
            debit(0, reference="R1"),
            debit(1, reference="R1"),
            debit(2, "120.00", reference="R2"),
            debit(3, beneficiary="b9", reference="R3"),
            debit(4, reference="NOPE"),
            debit(5),
        ],
        approved=appr,
    )
    c = [f.code for f in found if f.code.startswith("PW-REF")]
    assert c.count("PW-REF-REUSE") == 1
    assert c.count("PW-REF-AMOUNT") == 1
    assert c.count("PW-REF-BENEF") == 1
    assert c.count("PW-REF-ORPHAN") == 2


def test_failed_debit_does_not_consume_a_reference() -> None:
    appr = {"R1": Approved("R1", Decimal("100.00"), "USD", "b1")}
    found = run([debit(0, reference="R1", status=502), debit(5, reference="R1")], approved=appr)
    assert "PW-REF-REUSE" not in codes(found)


# ---------------------------------------------------------------- limits, velocity, fan-out


def test_transaction_and_daily_ceilings_with_override() -> None:
    p = policy(limits={("big", "USD"): (Decimal("50000"), None)})
    found = run(
        [debit(0, "30000", credential="svc"), debit(1, "30000", credential="big", beneficiary="b2")], pol=p
    )
    txn = [f for f in found if f.code == "PW-LIMIT-TXN"]
    assert [f.credential for f in txn] == ["svc"]
    found = run([debit(i, "15000", beneficiary=f"x{i}") for i in range(3)])
    day = [f for f in found if f.code == "PW-LIMIT-DAY"]
    assert len(day) == 1 and day[0].evidence["total"] == "45000"


def test_daily_ceiling_resets_at_local_midnight() -> None:
    # 23:30 and 00:30 New York time on consecutive days
    a = dt.datetime(2026, 11, 18, 4, 30, tzinfo=dt.UTC)
    b = dt.datetime(2026, 11, 18, 5, 30, tzinfo=dt.UTC)
    events = [debit(0, "30000", "x", ts=a), debit(0, "30000", "y", ts=b)]
    assert "PW-LIMIT-DAY" not in codes(run(events))


def test_velocity_counts_successful_debits_in_window() -> None:
    p = policy(velocity_count=3, velocity_window=dt.timedelta(minutes=1))
    events = [debit(i * 10, "50", f"b{i}") for i in range(5)]
    v = [f for f in run(events, pol=p) if f.code == "PW-VELOCITY"]
    assert len(v) == 2
    spaced = [debit(i * 61, "50", f"b{i}") for i in range(5)]
    assert "PW-VELOCITY" not in codes(run(spaced, pol=p))


def test_fanout_needs_distinct_banks() -> None:
    p = policy(fanout_beneficiaries=3, fanout_banks=3)
    same_bank = [debit(i, "50", f"m{i}", beneficiary_bank="A") for i in range(5)]
    assert "PW-MULE-FANOUT" not in codes(run(same_bank, pol=p))
    spread = [debit(i, "50", f"m{i}", beneficiary_bank="ABC"[i % 3]) for i in range(5)]
    assert "PW-MULE-FANOUT" in codes(run(spread, pol=p))


def test_fanout_ignores_vetted_beneficiaries() -> None:
    p = policy(fanout_beneficiaries=3, fanout_banks=3)
    reg = {f"m{i}": Beneficiary(f"m{i}", T0 - dt.timedelta(days=5), "ok", "ABC"[i % 3]) for i in range(5)}
    spread = [debit(i, "50", f"m{i}", beneficiary_bank="ABC"[i % 3]) for i in range(5)]
    assert "PW-MULE-FANOUT" not in codes(run(spread, pol=p, beneficiaries=reg))


# ---------------------------------------------------------------- stages and settlement


def test_stage_binding() -> None:
    p = policy(stage_order=("validate", "sanction", "debit"), stage_ttl=dt.timedelta(minutes=30))
    good = [
        ev(0, kind="payout", stage="validate", flow="F1", api="v"),
        ev(10, kind="payout", stage="sanction", flow="F1", api="s"),
        debit(20, stage="debit", flow="F1"),
    ]
    assert "PW-STAGE-SKIP" not in codes(run(good, pol=p))
    skipped = [
        ev(0, kind="payout", stage="validate", flow="F2", api="v"),
        debit(20, stage="debit", flow="F2"),
    ]
    f = [x for x in run(skipped, pol=p) if x.code == "PW-STAGE-SKIP"]
    assert f and f[0].evidence["missing"] == "sanction"
    stale = [
        ev(0, kind="payout", stage="validate", flow="F3", api="v"),
        ev(10, kind="payout", stage="sanction", flow="F3", api="s"),
        debit(3600, stage="debit", flow="F3"),
    ]
    assert "PW-STAGE-SKIP" in codes(run(stale, pol=p))
    reversed_order = [
        ev(0, kind="payout", stage="sanction", flow="F4", api="s"),
        ev(10, kind="payout", stage="validate", flow="F4", api="v"),
        debit(20, stage="debit", flow="F4"),
    ]
    assert "PW-STAGE-SKIP" in codes(run(reversed_order, pol=p))
    failed_stage = [
        ev(0, kind="payout", stage="validate", flow="F5", api="v"),
        ev(10, kind="payout", stage="sanction", flow="F5", api="s", status=403),
        debit(20, stage="debit", flow="F5"),
    ]
    assert "PW-STAGE-SKIP" in codes(run(failed_stage, pol=p))


def test_settlement_checker_and_no_stage_rule() -> None:
    p = policy(stage_order=("validate", "debit"))
    found = run(
        [
            ev(0, kind="settlement", maker="a", checker="b"),
            ev(1, kind="settlement", maker="a", checker="a", beneficiary="b2"),
            ev(2, kind="settlement", maker="a", beneficiary="b3"),
        ],
        pol=p,
    )
    assert [f.code for f in found].count("PW-SETTLE-NO-CHECKER") == 2
    assert "PW-STAGE-SKIP" not in codes(found)


# ---------------------------------------------------------------- identity


def test_signature_nonce_skew_attestation() -> None:
    found = run(
        [
            ev(0, signature="missing"),
            ev(1, signature="valid", nonce="n1", signed_ts=T0),
            ev(2, signature="valid", nonce="n1", signed_ts=T0 + dt.timedelta(seconds=2)),
            ev(900, signature="valid", nonce="n2", signed_ts=T0),
            ev(901, attestation="fail"),
            ev(902, attestation=None),
        ]
    )
    assert codes(found) >= {"PW-UNSIGNED", "PW-NONCE-REPLAY", "PW-TS-SKEW", "PW-ATTEST-FAIL"}


def test_nonce_forgotten_after_its_window() -> None:
    p = policy(ts_skew=dt.timedelta(seconds=60))
    found = run([ev(0, nonce="n"), ev(90_000, nonce="n")], pol=p)
    assert "PW-NONCE-REPLAY" not in codes(found)


def test_network_sources() -> None:
    p = policy(
        fetcher_nets=(ipaddress.ip_network("192.0.2.0/24"),),
        nonprod_nets=(ipaddress.ip_network("203.0.113.0/26"),),
        hosting_asns=frozenset({64511}),
    )
    found = run(
        [
            ev(0, source_ip="192.0.2.9"),
            ev(1, source_ip="203.0.113.5", credential="c2"),
            ev(2, env="UAT", credential="c3"),
            ev(3, asn=64511, credential="c4"),
            ev(4, source_ip="2001:db8::1", credential="c5"),
        ],
        pol=p,
    )
    by = {(f.credential, f.code) for f in found}
    assert ("svc", "PW-FETCHER-SOURCE") in by
    assert ("c2", "PW-NONPROD-SOURCE") in by
    assert ("c3", "PW-NONPROD-SOURCE") in by
    assert ("c4", "PW-HOSTING-SOURCE") in by
    assert not [x for x in by if x[0] == "c5"]


def test_credential_inventory() -> None:
    inv = {
        "old": Credential("old", T0 - dt.timedelta(days=400), None, True, True),
        "rot": Credential("rot", T0 - dt.timedelta(days=10), T0 + dt.timedelta(seconds=5), False, True),
    }
    found = run(
        [
            debit(0, credential="old"),
            ev(1, credential="rot"),
            ev(10, credential="rot"),
            ev(11, credential="new"),
        ],
        credentials=inv,
    )
    by = {(f.credential, f.code) for f in found}
    assert ("old", "PW-CRED-STATIC") in by
    assert ("rot", "PW-CRED-REVOKED") in by
    assert ("new", "PW-CRED-UNKNOWN") in by
    assert [f.event_id for f in found if f.code == "PW-CRED-REVOKED"] != []


def test_new_origin_only_after_learning() -> None:
    p = policy(origin_learning=dt.timedelta(hours=1))
    found = run([ev(0, asn=1), ev(60, asn=2), ev(7200, asn=3), ev(7300, asn=1)], pol=p)
    new = [f for f in found if f.code == "PW-CRED-NEW-ORIGIN"]
    assert [f.evidence["origin"] for f in new] == ["AS3"]


def test_origin_key_prefixes() -> None:
    assert origin_key(ev(0, source_ip="198.51.100.77")) == "198.51.100.0/24"
    assert origin_key(ev(0, source_ip="2001:db8:1:2::5")) == "2001:db8:1::/48"
    assert origin_key(ev(0, source_ip="198.51.100.77", asn=64500)) == "AS64500"
    assert origin_key(ev(0)) is None


def test_identity_repeats_suppressed_except_on_debits() -> None:
    res = scan([ev(i, signature="missing") for i in range(5)] + [debit(10, signature="missing")], policy())
    uns = [f for f in res.findings if f.code == "PW-UNSIGNED"]
    assert len(uns) == 2
    assert res.suppressed["PW-UNSIGNED"] == 4


# ---------------------------------------------------------------- cadence


def test_machine_cadence_fires_once_per_burst_and_resets() -> None:
    p = policy(machine_calls=5, machine_median_gap=1.0, burst_reset=dt.timedelta(minutes=1))
    burst = [ev(i * 0.2) for i in range(12)]
    later = [ev(600 + i * 0.2) for i in range(6)]
    mc = [f for f in run(burst + later, pol=p) if f.code == "PW-MACHINE-CADENCE"]
    assert len(mc) == 2


def test_human_pace_is_not_machine() -> None:
    p = policy(machine_calls=5, machine_median_gap=1.0)
    assert "PW-MACHINE-CADENCE" not in codes(run([ev(i * 4) for i in range(20)], pol=p))


def test_debits_inside_burst_carry_the_code() -> None:
    p = policy(machine_calls=5, machine_median_gap=1.0)
    events = [ev(i * 0.2) for i in range(6)] + [debit(1.5, "50", "z")]
    found = run(events, pol=p)
    assert any(f.code == "PW-MACHINE-CADENCE" and f.event_id == events[-1].id for f in found)


def test_duplicate_bodies_and_fail_iterate() -> None:
    p = policy(fail_run=3, dup_window=dt.timedelta(seconds=5))
    found = run(
        [
            ev(0, body_sha256="h1"),
            ev(2, body_sha256="h1"),
            ev(20, body_sha256="h1"),
            ev(30, status=401),
            ev(31, status=422),
            ev(32, status=400),
            ev(33),
            ev(34),
        ],
        pol=p,
    )
    assert [f.code for f in found].count("PW-DUP-REQUEST") == 1
    assert [f.code for f in found].count("PW-FAIL-ITERATE") == 1


# ---------------------------------------------------------------- coverage, decisions, ordering


def test_low_coverage_bumps_and_labels() -> None:
    thanksgiving_night = dt.datetime(2026, 11, 27, 2, 30, tzinfo=dt.UTC)  # 21:30 Nov 26 in New York
    p = policy(federal_holidays=True)
    found = run([debit(0, "1.00", "m", ts=thanksgiving_night)], pol=p)
    probe = next(f for f in found if f.code == "PW-PROBE")
    assert probe.severity == "high" and "Thanksgiving Day" in probe.labels
    assert "PW-LOW-COVERAGE" in codes(found)
    p2 = policy(federal_holidays=True, bump_in_low_coverage=False)
    probe2 = next(
        f for f in run([debit(0, "1.00", "m", ts=thanksgiving_night)], pol=p2) if f.code == "PW-PROBE"
    )
    assert probe2.severity == "medium"


def test_quiet_activity_in_window_gets_no_coverage_finding() -> None:
    p = policy(weekends=True)
    sat = dt.datetime(2026, 11, 21, 17, 0, tzinfo=dt.UTC)
    assert run([ev(0, ts=sat)], pol=p) == []


def test_decisions() -> None:
    # a: first payout is inside cooling (hold), the next day it passes;
    # c: test payout (review), then the large follow-up (hold)
    events = [
        debit(0, "500", "a"),
        debit(90_000, "500", "a"),
        debit(90_010, "1.00", "c"),
        debit(90_020, "9800", "c"),
    ]
    acts = [d.action for d in scan(events, policy()).decisions]
    assert acts == ["hold", "pass", "review", "hold"]


def test_out_of_order_rejected_by_watch() -> None:
    w = Watch(policy())
    w.observe(ev(10))
    with pytest.raises(ValueError):
        w.observe(ev(0))


def test_threshold_missing_currency_reported_once() -> None:
    found = run([debit(0, currency="EUR"), debit(1, currency="EUR", beneficiary="b2")])
    assert [f.code for f in found].count("PW-NO-THRESHOLDS") == 1


# ---------------------------------------------------------------- properties

ben = st.sampled_from(["b1", "b2", "b3", "m1", "m2"])
amount = st.sampled_from(["1.00", "3.00", "50.00", "999.99", "1000.00", "9800.00", "26000.00"])


@st.composite
def event_lists(draw: st.DrawFn) -> list[Event]:
    n = draw(st.integers(1, 40))
    out = []
    t = 0.0
    for i in range(n):
        t += draw(st.sampled_from([0.0, 0.3, 2.0, 61.0, 3600.0]))
        if draw(st.booleans()):
            out.append(
                Event(
                    id=f"p{i:03d}",
                    ts=T0 + dt.timedelta(seconds=t),
                    credential=draw(st.sampled_from(["c1", "c2"])),
                    api="payout.create",
                    kind="payout",
                    amount=Decimal(draw(amount)),
                    currency="USD",
                    beneficiary=draw(ben),
                    beneficiary_bank=draw(st.sampled_from(["A", "B", "C"])),
                    status=draw(st.sampled_from([200, 200, 200, 401])),
                    signature=draw(st.sampled_from([None, "valid", "missing"])),
                    nonce=draw(st.sampled_from([None, "x", "y"])),
                )
            )
        else:
            out.append(
                Event(
                    id=f"p{i:03d}",
                    ts=T0 + dt.timedelta(seconds=t),
                    credential=draw(st.sampled_from(["c1", "c2"])),
                    api="payout.status",
                    status=draw(st.sampled_from([200, 401])),
                    asn=draw(st.sampled_from([None, 1, 2])),
                    body_sha256=draw(st.sampled_from([None, "h"])),
                )
            )
    return out


@settings(max_examples=150, deadline=None)
@given(event_lists(), st.randoms(use_true_random=False))
def test_input_order_does_not_matter(events: list[Event], rnd: object) -> None:
    shuffled = list(events)
    rnd.shuffle(shuffled)  # type: ignore[attr-defined]
    a = scan(events, policy())
    b = scan(shuffled, policy())
    assert a.findings == b.findings
    assert a.decisions == b.decisions


@settings(max_examples=150, deadline=None)
@given(event_lists())
def test_streaming_equals_batch(events: list[Event]) -> None:
    w = Watch(policy())
    streamed = []
    for e in sorted(events, key=lambda e: (e.ts, e.id)):
        streamed += w.observe(e)
    assert streamed == scan(events, policy()).findings


@settings(max_examples=150, deadline=None)
@given(event_lists())
def test_every_debit_gets_one_decision_and_holds_have_a_reason(events: list[Event]) -> None:
    res = scan(events, policy())
    debits = [e for e in events if e.is_debit]
    assert sorted(d.event_id for d in res.decisions) == sorted(e.id for e in debits)
    for d in res.decisions:
        mine = [f for f in res.findings if f.event_id == d.event_id and f.family in "TIC"]
        if d.action == "hold":
            assert any(f.severity in ("high", "critical") for f in mine)
        if d.action == "pass":
            assert all(f.severity in ("info", "low") for f in mine)


@settings(max_examples=100, deadline=None)
@given(event_lists())
def test_more_coverage_windows_never_lower_severity(events: list[Event]) -> None:
    quiet = scan(events, policy()).findings
    loud = scan(events, policy(night=(dt.time(0), dt.time(23, 59)), weekends=True)).findings
    order = ["info", "low", "medium", "high", "critical"]
    q = {(f.event_id, f.code): order.index(f.severity) for f in quiet}
    for f in loud:
        if (f.event_id, f.code) in q:
            assert order.index(f.severity) >= q[(f.event_id, f.code)]
