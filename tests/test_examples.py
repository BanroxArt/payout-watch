"""The synthetic example: regenerates byte for byte and shows the planted attack."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from payoutwatch.detect import scan
from payoutwatch.model import (
    read_approved,
    read_beneficiaries,
    read_credentials,
    read_events,
    read_policy,
    read_statement,
)
from payoutwatch.reconcile import reconcile, records_from_events
from payoutwatch.report import incidents

EX = Path(__file__).resolve().parents[1] / "examples"
FILES = [
    "events.jsonl",
    "baseline.jsonl",
    "approved.csv",
    "beneficiaries.csv",
    "credentials.csv",
    "statement.csv",
]


def test_generator_is_deterministic(tmp_path: Path) -> None:
    subprocess.run([sys.executable, str(EX / "make_examples.py"), "--out", str(tmp_path)], check=True)
    for name in FILES:
        assert (tmp_path / name).read_bytes() == (EX / name).read_bytes(), name


def _scan():  # type: ignore[no-untyped-def]
    return scan(
        read_events(EX / "events.jsonl"),
        read_policy(EX / "policy.toml"),
        read_approved(EX / "approved.csv"),
        read_beneficiaries(EX / "beneficiaries.csv"),
        read_credentials(EX / "credentials.csv"),
        read_events(EX / "baseline.jsonl"),
    )


def test_planted_attack_is_held_and_normal_lending_passes() -> None:
    res = _scan()
    by_cred: dict[str, set[str]] = {}
    for d in res.decisions:
        by_cred.setdefault(d.credential, set()).add(d.action)
    assert by_cred["pg-partner-02"] == {"hold"}
    assert by_cred["lms-svc"] == {"pass"}
    incs = {i.credential: i for i in incidents(res)}
    att = incs["pg-partner-02"]
    assert att.first_cashout is not None and att.signal_to_cashout is not None
    assert 15 * 60 <= att.signal_to_cashout.total_seconds() <= 30 * 60
    assert att.passed_after_signal == 0
    assert "lms-svc-old" in incs
    assert "lms-svc" not in incs
    held_codes = {c for d in res.decisions if d.credential == "pg-partner-02" for c in d.codes}
    assert {"PW-PROBE-THEN-LARGE", "PW-FETCHER-SOURCE", "PW-REF-ORPHAN", "PW-STAGE-SKIP"} <= held_codes


def test_reconcile_finds_the_two_direct_bank_debits() -> None:
    res = reconcile(
        records_from_events(read_events(EX / "events.jsonl")), read_statement(EX / "statement.csv")
    )
    assert [f.code for f in res.findings] == ["PW-REC-BANK-ONLY", "PW-REC-BANK-ONLY"]
    assert {f.bank_ref for f in res.findings} == {"UTRZ0000000", "UTRZ0000001"}
