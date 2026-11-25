from __future__ import annotations

import json
from pathlib import Path

import pytest

from payoutwatch.cli import main

EX = Path(__file__).resolve().parents[1] / "examples"
SCAN = [
    "scan",
    str(EX / "events.jsonl"),
    "--policy",
    str(EX / "policy.toml"),
    "--approved",
    str(EX / "approved.csv"),
    "--beneficiaries",
    str(EX / "beneficiaries.csv"),
    "--credentials",
    str(EX / "credentials.csv"),
    "--baseline",
    str(EX / "baseline.jsonl"),
]


def test_scan_text_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(SCAN) == 1
    out = capsys.readouterr().out
    assert "credential pg-partner-02" in out and "cash-out" in out
    assert main([*SCAN, "--fail-on", "never"]) == 0


def test_scan_json(capsys: pytest.CaptureFixture[str]) -> None:
    main([*SCAN, "--format", "json"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["totals"]["hold"]["count"] >= 13
    assert len(doc["inputs_sha256"]) == 6
    assert all(len(v) == 64 for v in doc["inputs_sha256"].values())
    assert doc["incidents"][0]["credential"] == "pg-partner-02"
    assert all(f["source"].startswith("https://") or f["source"] == "own" for f in doc["findings"])


def test_scan_markdown(capsys: pytest.CaptureFixture[str]) -> None:
    main([*SCAN, "--format", "markdown"])
    out = capsys.readouterr().out
    assert out.startswith("# payout-watch evidence pack")
    assert "not legal advice" in out and "cert-in.org.in" in out


def test_reconcile_and_ledger(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert main(["reconcile", str(EX / "statement.csv"), "--events", str(EX / "events.jsonl")]) == 1
    assert "PW-REC-BANK-ONLY" in capsys.readouterr().out
    ledger = tmp_path / "l.csv"
    ledger.write_text(
        "id,ts,amount,currency,beneficiary,bank_ref\nx,2026-11-28T08:10:00Z,24500.00,USD,mule-10,\n"
    )
    st = tmp_path / "s.csv"
    st.write_text("bank_ref,ts,amount,currency,beneficiary\nU,2026-11-28T08:10:30Z,24500.00,USD,mule-10\n")
    assert main(["reconcile", str(st), "--ledger", str(ledger), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["matched"] == 1


def test_posture(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["posture", str(EX / "controls.toml")]) == 1
    assert "PW-CTL-FETCHER-ALLOWLIST" in capsys.readouterr().out
    assert main(["posture", str(EX / "controls.toml"), "--fail-on", "never", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)


def test_windows_and_codes(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["windows", "--policy", str(EX / "policy.toml"), "--from", "2026-11-23", "--days", "7"]) == 0
    assert "Thanksgiving Day" in capsys.readouterr().out
    assert main(["codes"]) == 0
    assert "PW-PROBE-THEN-LARGE" in capsys.readouterr().out


def test_input_errors_exit_2(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    bad = tmp_path / "e.jsonl"
    bad.write_text('{"id": "a"}\n')
    assert main(["scan", str(bad)]) == 2
    assert "missing ts" in capsys.readouterr().err
    assert main(["scan", str(tmp_path / "nope.jsonl")]) == 2
