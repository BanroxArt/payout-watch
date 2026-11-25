from __future__ import annotations

from pathlib import Path

import pytest

from payoutwatch.model import InputError
from payoutwatch.posture import CHECKS, KNOWN_CONTROLS, Q, assess, read_controls

ROOT = Path(__file__).resolve().parents[1]

GOOD = {
    "mfa_payment_and_bank_apis": True,
    "api_inventory_reviewed_days": 30,
    "deprecated_apis_live": False,
    "static_token_max_age_days": 30,
    "stage_binding": "cryptographic",
    "maker_checker_all_fund_movement": True,
    "reject_unknown_references": True,
    "txn_ceiling_at_api": True,
    "day_ceiling_at_api": True,
    "beneficiary_validation": "penny_drop_and_name",
    "velocity_limits": True,
    "new_beneficiary_cooling_hours": 24,
    "micro_probe_rule": True,
    "request_signing_nonce_timestamp": True,
    "server_side_validation": True,
    "app_attestation": True,
    "certificate_pinning": True,
    "fetcher_pools_on_allowlist": False,
    "nonprod_shares_credentials": False,
    "nonprod_network_path_to_prod": False,
    "reconciliation_interval_minutes": 15,
    "log_retention_days": 365,
    "egress_allowlisted": True,
    "holiday_monitoring_plan": True,
    "llm_egress_monitoring": True,
    "canary_credentials": True,
    "settlement_maker_checker_and_recon": True,
}


def test_good_controls_have_no_gaps() -> None:
    assert set(GOOD) == KNOWN_CONTROLS
    assert assess(GOOD) == []


def test_empty_controls_flag_everything() -> None:
    assert {g.code for g in assess({})} == {c[0] for c in CHECKS}


@pytest.mark.parametrize(
    ("key", "bad", "code"),
    [
        ("fetcher_pools_on_allowlist", True, "PW-CTL-FETCHER-ALLOWLIST"),
        ("log_retention_days", 179, "PW-CTL-LOG-RETENTION"),
        ("reconciliation_interval_minutes", 61, "PW-CTL-RECON"),
        ("stage_binding", "order_only", "PW-CTL-STAGE-BINDING"),
        ("beneficiary_validation", "none", "PW-CTL-BENEF-VALIDATION"),
        ("new_beneficiary_cooling_hours", 0, "PW-CTL-COOLING"),
        ("deprecated_apis_live", True, "PW-CTL-INVENTORY"),
        ("certificate_pinning", False, "PW-CTL-ATTESTATION"),
    ],
)
def test_single_gap(key: str, bad: object, code: str) -> None:
    c = dict(GOOD)
    c[key] = bad
    assert [g.code for g in assess(c)] == [code]


def test_180_days_is_enough() -> None:
    assert assess({**GOOD, "log_retention_days": 180}) == []


def test_unknown_key_rejected() -> None:
    with pytest.raises(InputError):
        assess({**GOOD, "mfa": True})


def test_quotes_are_in_the_sources_doc() -> None:
    doc = " ".join((ROOT / "docs" / "sources.md").read_text().split())
    for key, quote in Q.items():
        assert quote in doc, key


def test_example_controls_file(tmp_path: Path) -> None:
    gaps = assess(read_controls(ROOT / "examples" / "controls.toml"))
    assert "PW-CTL-FETCHER-ALLOWLIST" in {g.code for g in gaps}
    bad = tmp_path / "c.toml"
    bad.write_text("x = 1\n")
    with pytest.raises(InputError):
        read_controls(bad)
