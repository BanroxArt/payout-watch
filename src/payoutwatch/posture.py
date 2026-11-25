"""Control posture against the CERT-In and FBI recommendations.

A small TOML file says what is in place; each missing control becomes a gap
with the sentence from the advisory it comes from. The quotes are exact. The
few numeric cut-offs that the advisories do not give (what counts as near real
time, how old a static token may be) are marked as this tool's.
"""

from __future__ import annotations

import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from payoutwatch.codes import CODES
from payoutwatch.model import InputError


@dataclass(frozen=True, slots=True)
class Gap:
    code: str
    severity: str
    control: str
    message: str
    quote: str
    source: str


# Exact sentences from CIAD-2026-0046 (0046), CIAD-2026-0058 (0058) and the FBI FLASH (fbi).
Q = {
    "mfa": (
        "Enforce MFA for payment platforms, administrative portals, payment/bank APIs and remote access "
        "services."
    ),
    "inventory": "Maintain a complete API inventory; formally decommission deprecated and unused APIs.",
    "static": "Enforce per-session authentication on all APIs; eliminate long-lived static tokens.",
    "binding": (
        "Bind multi-stage transaction flows cryptographically so debit-stage APIs cannot be invoked "
        "without preceding validation stages."
    ),
    "maker": "Implement maker-checker or second-level verification for all fund movement.",
    "refs": (
        "Validate every payout against sanctioned/approved records; reject reference identifiers with no "
        "corresponding records."
    ),
    "ceilings": "Enforce per-transaction and per-day cumulative ceilings at the API/payment stage.",
    "benef": (
        "Apply beneficiary validation (penny-drop, name-to-account matching) and velocity limits on all "
        "disbursement paths."
    ),
    "recon": "Enable near-real-time reconciliation of system records with bank/aggregator statements.",
    "logs": "Maintain centralized logging and log retention of at least 180 days.",
    "egress": "Restrict outbound (egress) traffic from production servers through allow-listing.",
    "cooling": (
        "Implement transaction velocity rules, new-beneficiary cooling periods and amount-band anomaly "
        "detection across all payment and disbursement paths."
    ),
    "micro": (
        "Extend real-time transaction monitoring to flag micro-value test transactions to new beneficiaries "
        "followed by high-value transactions; treat this pattern as a strong precursor of unauthorized fund "
        "transfer and hold or review such flows."
    ),
    "signing": (
        "Treat client applications and packages as untrusted: enforce server-side validation of every "
        "transaction and business rule; implement API request signing with nonce and timestamp; adopt app "
        "attestation services and certificate pinning to detect altered or repackaged applications."
    ),
    "fetcher": (
        "Replace IP allow-listing of shared third-party fetcher pools with identity-based controls such as "
        "mutual TLS, cryptographically signed requests or scoped API keys on dedicated vendor endpoints."
    ),
    "nonprod": (
        "Isolate UAT/staging/testing environments from production - no shared credentials, tokens, API "
        "keys, databases or direct network paths and apply production-grade hardening and monitoring to "
        "internet-facing non-production environments."
    ),
    "holiday": (
        "Treat this campaign as active and escalating: maintain heightened 24x7 security monitoring, with "
        "increased staffing and lowered alert thresholds during holidays, weekends and other low-coverage "
        "windows."
    ),
    "llm": (
        "Monitor and govern LLM API usage and keys; LLM API traffic originating from servers or other "
        "non-development hosts may indicate an attack rig or planted operator console."
    ),
    "deception": (
        "Deploy deception measures such as honeypots, decoy administrative panels and canary credentials; "
        "autonomous attack agents enumerate targets exhaustively and are likely to touch decoy assets, "
        "generating high-confidence early alerts."
    ),
    "settlement": (
        "Enforce server-side validation, maker-checker approval and reconciliation for all merchant "
        "settlement instructions submitted through payment aggregator APIs."
    ),
    "fbi_api": (
        "Put guardrails around high-impact business APIs: rate limits, recipient limits, transaction "
        "thresholds, abuse controls appropriate to function; alert when application operates materially "
        "outside normal volume."
    ),
}

# Defaults that are this tool's own choice, not numbers from the advisories.
RECON_MAX_MINUTES = 60
STATIC_MAX_DAYS = 90
INVENTORY_MAX_DAYS = 90

Check = Callable[[Mapping[str, Any]], str | None]


def _flag(key: str, msg: str) -> Check:
    def run(c: Mapping[str, Any]) -> str | None:
        return None if c.get(key) is True else msg

    return run


def _num_max(key: str, limit: int, msg: str) -> Check:
    def run(c: Mapping[str, Any]) -> str | None:
        v = c.get(key)
        if not isinstance(v, int) or isinstance(v, bool):
            return f"{key} not set; {msg}"
        return f"{key} = {v}; {msg}" if v > limit else None

    return run


def _num_min(key: str, limit: int, msg: str) -> Check:
    def run(c: Mapping[str, Any]) -> str | None:
        v = c.get(key)
        if not isinstance(v, int) or isinstance(v, bool):
            return f"{key} not set; {msg}"
        return f"{key} = {v}; {msg}" if v < limit else None

    return run


def _choice(key: str, good: tuple[str, ...], msg: str) -> Check:
    def run(c: Mapping[str, Any]) -> str | None:
        v = c.get(key)
        return None if v in good else f"{key} = {v!r}; {msg}"

    return run


def _false(key: str, msg: str) -> Check:
    def run(c: Mapping[str, Any]) -> str | None:
        v = c.get(key)
        return None if v is False else msg if v is True else f"{key} not set; {msg}"

    return run


def _both(a: Check, b: Check) -> Check:
    def run(c: Mapping[str, Any]) -> str | None:
        msgs = [m for m in (a(c), b(c)) if m]
        return "; ".join(msgs) or None

    return run


# code, controls it reads, check, quote key, source
CHECKS: tuple[tuple[str, str, Check, str, str], ...] = (
    (
        "PW-CTL-MFA",
        "mfa_payment_and_bank_apis",
        _flag("mfa_payment_and_bank_apis", "MFA missing"),
        "mfa",
        "0046",
    ),
    (
        "PW-CTL-INVENTORY",
        "api_inventory_reviewed_days, deprecated_apis_live",
        _both(
            _num_max(
                "api_inventory_reviewed_days",
                INVENTORY_MAX_DAYS,
                f"inventory older than {INVENTORY_MAX_DAYS} days (this tool's cut-off)",
            ),
            _false("deprecated_apis_live", "deprecated or unused APIs still reachable"),
        ),
        "inventory",
        "0046",
    ),
    (
        "PW-CTL-STATIC-TOKENS",
        "static_token_max_age_days",
        _num_max(
            "static_token_max_age_days",
            STATIC_MAX_DAYS,
            f"long-lived tokens allowed (this tool flags over {STATIC_MAX_DAYS} days)",
        ),
        "static",
        "0046",
    ),
    (
        "PW-CTL-STAGE-BINDING",
        "stage_binding",
        _choice("stage_binding", ("cryptographic",), "debit can be called without bound validation stages"),
        "binding",
        "0046",
    ),
    (
        "PW-CTL-MAKER-CHECKER",
        "maker_checker_all_fund_movement",
        _flag("maker_checker_all_fund_movement", "some fund movement has no second approval"),
        "maker",
        "0046",
    ),
    (
        "PW-CTL-REFERENCES",
        "reject_unknown_references",
        _flag("reject_unknown_references", "payouts with unknown reference IDs are not rejected"),
        "refs",
        "0046",
    ),
    (
        "PW-CTL-CEILINGS",
        "txn_ceiling_at_api, day_ceiling_at_api",
        _both(
            _flag("txn_ceiling_at_api", "no per-transaction ceiling at the API"),
            _flag("day_ceiling_at_api", "no per-day cumulative ceiling at the API"),
        ),
        "ceilings",
        "0046",
    ),
    (
        "PW-CTL-BENEF-VALIDATION",
        "beneficiary_validation",
        _choice(
            "beneficiary_validation",
            ("penny_drop_and_name", "penny_drop", "name_match"),
            "beneficiaries are not validated",
        ),
        "benef",
        "0046",
    ),
    ("PW-CTL-VELOCITY", "velocity_limits", _flag("velocity_limits", "no velocity limits"), "fbi_api", "fbi"),
    (
        "PW-CTL-COOLING",
        "new_beneficiary_cooling_hours",
        _num_min("new_beneficiary_cooling_hours", 1, "new beneficiaries can receive full amounts at once"),
        "cooling",
        "0058",
    ),
    (
        "PW-CTL-MICRO-PROBE",
        "micro_probe_rule",
        _flag("micro_probe_rule", "no rule for test payouts followed by large ones"),
        "micro",
        "0058",
    ),
    (
        "PW-CTL-SIGNING",
        "request_signing_nonce_timestamp, server_side_validation",
        _both(
            _flag("request_signing_nonce_timestamp", "requests are not signed with nonce and timestamp"),
            _flag("server_side_validation", "business rules are enforced in the client"),
        ),
        "signing",
        "0058",
    ),
    (
        "PW-CTL-ATTESTATION",
        "app_attestation, certificate_pinning",
        _both(
            _flag("app_attestation", "no app attestation"),
            _flag("certificate_pinning", "no certificate pinning"),
        ),
        "signing",
        "0058",
    ),
    (
        "PW-CTL-FETCHER-ALLOWLIST",
        "fetcher_pools_on_allowlist",
        _false("fetcher_pools_on_allowlist", "shared fetcher pools sit on an IP allowlist"),
        "fetcher",
        "0058",
    ),
    (
        "PW-CTL-NONPROD",
        "nonprod_shares_credentials, nonprod_network_path_to_prod",
        _both(
            _false("nonprod_shares_credentials", "non-production shares credentials with production"),
            _false("nonprod_network_path_to_prod", "non-production has a network path to production"),
        ),
        "nonprod",
        "0058",
    ),
    (
        "PW-CTL-RECON",
        "reconciliation_interval_minutes",
        _num_max(
            "reconciliation_interval_minutes",
            RECON_MAX_MINUTES,
            f"not near real time (this tool's cut-off is {RECON_MAX_MINUTES} minutes)",
        ),
        "recon",
        "0046",
    ),
    (
        "PW-CTL-LOG-RETENTION",
        "log_retention_days",
        _num_min("log_retention_days", 180, "under the 180 days in the advisory"),
        "logs",
        "0046",
    ),
    (
        "PW-CTL-EGRESS",
        "egress_allowlisted",
        _flag("egress_allowlisted", "egress not allow-listed"),
        "egress",
        "0046",
    ),
    (
        "PW-CTL-HOLIDAY",
        "holiday_monitoring_plan",
        _flag("holiday_monitoring_plan", "no staffing or threshold plan for holidays and weekends"),
        "holiday",
        "0058",
    ),
    (
        "PW-CTL-LLM-EGRESS",
        "llm_egress_monitoring",
        _flag("llm_egress_monitoring", "LLM API calls from servers are not watched"),
        "llm",
        "0058",
    ),
    (
        "PW-CTL-DECEPTION",
        "canary_credentials",
        _flag("canary_credentials", "no canary credentials or decoys"),
        "deception",
        "0058",
    ),
    (
        "PW-CTL-SETTLEMENT",
        "settlement_maker_checker_and_recon",
        _flag(
            "settlement_maker_checker_and_recon", "merchant settlement lacks maker-checker or reconciliation"
        ),
        "settlement",
        "0058",
    ),
)

KNOWN_CONTROLS = frozenset(k.strip() for _c, keys, _f, _q, _s in CHECKS for k in keys.split(","))


def assess(controls: Mapping[str, Any]) -> list[Gap]:
    unknown = sorted(set(controls) - KNOWN_CONTROLS)
    if unknown:
        raise InputError(f"controls: unknown keys {unknown}")
    out: list[Gap] = []
    for code, keys, check, qkey, src in CHECKS:
        msg = check(controls)
        if msg:
            out.append(Gap(code, CODES[code][1], keys, msg, Q[qkey], src))
    return out


def read_controls(path: Path) -> dict[str, Any]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise InputError(f"{path.name}: {exc}") from exc
    c = data.get("controls")
    if not isinstance(c, dict):
        raise InputError(f"{path.name}: needs a [controls] table")
    return c
