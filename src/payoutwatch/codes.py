"""Every finding code, with its family, default severity and source.

Families: T transaction, I identity and request integrity, C cadence,
R reconciliation, P control posture, X context.
"""

from __future__ import annotations

from typing import Final

CIAD_0046: Final = "ciad-0046"
CIAD_0058: Final = "ciad-0058"
FBI_FLASH: Final = "fbi-flash"
OWN: Final = "own"

SOURCES: Final[dict[str, tuple[str, str]]] = {
    CIAD_0046: (
        "CERT-In CIAD-2026-0046, Threat Actors Exploiting Payment and Disbursement APIs for "
        "Unauthorized Fund Transfers in BFSI Entities (Oct 9, 2026)",
        "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0046",
    ),
    CIAD_0058: (
        'CERT-In CIAD-2026-0058, Escalation of AI-Driven Attacks on BFSI Entities by Threat Actor "CRAFTY '
        'FALCON" (Nov 4, 2026)',
        "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0058",
    ),
    FBI_FLASH: (
        "FBI FLASH-20261113-001, Threat Overview of ARTEX Autonomous Penetration Testing Framework "
        "(Nov 13, 2026)",
        "https://www.ic3.gov/CSA/2026/261113.pdf",
    ),
    OWN: ("this tool's own heuristic or threshold", ""),
}

SEVERITIES: Final = ("info", "low", "medium", "high", "critical")

# code: (family, default severity, source key, one-line meaning)
CODES: Final[dict[str, tuple[str, str, str, str]]] = {
    "PW-PROBE-THEN-LARGE": (
        "T",
        "critical",
        CIAD_0058,
        "large payout to a beneficiary that first received a micro-value test payout",
    ),
    "PW-PROBE": ("T", "medium", CIAD_0058, "micro-value payout to a beneficiary new to the system"),
    "PW-COOLING": ("T", "high", CIAD_0058, "payout to a beneficiary still inside the cooling period"),
    "PW-BENEF-UNVALIDATED": ("T", "medium", CIAD_0046, "beneficiary never validated (penny drop, name)"),
    "PW-BENEF-NAME-MISMATCH": ("T", "high", CIAD_0046, "beneficiary name-to-account check failed"),
    "PW-BENEF-UNKNOWN": ("T", "high", CIAD_0046, "beneficiary missing from the beneficiary register"),
    "PW-REF-ORPHAN": ("T", "critical", CIAD_0046, "reference identifier with no approved record"),
    "PW-REF-AMOUNT": ("T", "high", CIAD_0046, "amount differs from the approved record"),
    "PW-REF-BENEF": ("T", "critical", CIAD_0046, "beneficiary differs from the approved record"),
    "PW-REF-REUSE": ("T", "critical", CIAD_0046, "approved record paid more than once"),
    "PW-LIMIT-TXN": ("T", "high", CIAD_0046, "over the per-transaction ceiling"),
    "PW-LIMIT-DAY": ("T", "high", CIAD_0046, "over the per-credential daily cumulative ceiling"),
    "PW-VELOCITY": ("T", "high", CIAD_0058, "too many payouts on one credential inside the window"),
    "PW-MULE-FANOUT": (
        "T",
        "high",
        CIAD_0046,
        "payouts to many new beneficiaries across several banks in a short window",
    ),
    "PW-STAGE-SKIP": ("T", "critical", CIAD_0046, "debit stage called without the preceding stages"),
    "PW-SETTLE-NO-CHECKER": ("T", "high", CIAD_0058, "settlement instruction without an independent checker"),
    "PW-UNSIGNED": ("I", "high", CIAD_0058, "request signature missing or invalid"),
    "PW-NONCE-REPLAY": ("I", "high", CIAD_0058, "request nonce reused on the same credential"),
    "PW-TS-SKEW": ("I", "medium", CIAD_0058, "signed timestamp outside the allowed skew"),
    "PW-ATTEST-FAIL": ("I", "high", CIAD_0058, "client call without a passing app attestation"),
    "PW-FETCHER-SOURCE": ("I", "critical", CIAD_0058, "call from a shared third-party fetcher pool"),
    "PW-HOSTING-SOURCE": ("I", "medium", CIAD_0046, "call from hosting infrastructure"),
    "PW-NONPROD-SOURCE": ("I", "critical", CIAD_0058, "production call from a non-production network"),
    "PW-CRED-NEW-ORIGIN": ("I", "high", FBI_FLASH, "credential used from previously unseen infrastructure"),
    "PW-CRED-REVOKED": ("I", "critical", CIAD_0058, "credential used after it was revoked or rotated"),
    "PW-CRED-STATIC": ("I", "medium", CIAD_0046, "long-lived static credential calling a payout API"),
    "PW-CRED-UNKNOWN": ("I", "high", CIAD_0046, "credential missing from the credential inventory"),
    "PW-MACHINE-CADENCE": ("C", "high", CIAD_0058, "calls arriving faster than a person can work"),
    "PW-DUP-REQUEST": ("C", "medium", FBI_FLASH, "identical request bodies repeated within seconds"),
    "PW-FAIL-ITERATE": ("C", "high", FBI_FLASH, "run of failed calls followed by a success"),
    "PW-LOW-COVERAGE": ("X", "info", CIAD_0058, "flagged activity inside a low-monitoring window"),
    "PW-NO-THRESHOLDS": ("X", "info", OWN, "no amount thresholds configured for this currency"),
    "PW-REC-BANK-ONLY": ("R", "critical", CIAD_0046, "bank debit with no payout in the system records"),
    "PW-REC-SYSTEM-ONLY": ("R", "medium", CIAD_0046, "system payout with no bank debit"),
    "PW-REC-AMOUNT": ("R", "high", CIAD_0046, "matched pair with different amounts"),
    "PW-REC-BENEF": ("R", "critical", CIAD_0046, "matched pair with different beneficiaries"),
    "PW-REC-DUP": ("R", "high", CIAD_0046, "bank reference appears more than once"),
    "PW-CTL-MFA": ("P", "high", CIAD_0046, "MFA not enforced on payment platforms and bank APIs"),
    "PW-CTL-INVENTORY": ("P", "medium", CIAD_0046, "API inventory stale or deprecated APIs still live"),
    "PW-CTL-STATIC-TOKENS": ("P", "high", CIAD_0046, "long-lived static tokens allowed"),
    "PW-CTL-STAGE-BINDING": ("P", "high", CIAD_0046, "multi-stage flows not cryptographically bound"),
    "PW-CTL-MAKER-CHECKER": ("P", "high", CIAD_0046, "fund movement without maker-checker"),
    "PW-CTL-REFERENCES": ("P", "high", CIAD_0046, "payouts not validated against approved records"),
    "PW-CTL-CEILINGS": ("P", "high", CIAD_0046, "per-transaction or daily ceilings missing at the API"),
    "PW-CTL-BENEF-VALIDATION": ("P", "high", CIAD_0046, "no penny drop or name-to-account matching"),
    "PW-CTL-VELOCITY": ("P", "medium", FBI_FLASH, "no rate, recipient or velocity limits on payout APIs"),
    "PW-CTL-COOLING": ("P", "high", CIAD_0058, "no new-beneficiary cooling period"),
    "PW-CTL-MICRO-PROBE": ("P", "high", CIAD_0058, "no rule for micro-value tests followed by large"),
    "PW-CTL-SIGNING": ("P", "high", CIAD_0058, "no request signing with nonce and timestamp"),
    "PW-CTL-ATTESTATION": ("P", "medium", CIAD_0058, "no app attestation or certificate pinning"),
    "PW-CTL-FETCHER-ALLOWLIST": ("P", "critical", CIAD_0058, "shared fetcher pools on an IP allowlist"),
    "PW-CTL-NONPROD": ("P", "critical", CIAD_0058, "non-production shares credentials or paths"),
    "PW-CTL-RECON": ("P", "medium", CIAD_0046, "reconciliation not near real time"),
    "PW-CTL-LOG-RETENTION": ("P", "medium", CIAD_0046, "log retention under 180 days"),
    "PW-CTL-EGRESS": ("P", "medium", CIAD_0046, "production egress not allow-listed"),
    "PW-CTL-HOLIDAY": ("P", "medium", CIAD_0058, "no heightened monitoring plan for holidays"),
    "PW-CTL-LLM-EGRESS": ("P", "low", CIAD_0058, "LLM API traffic from servers not monitored"),
    "PW-CTL-DECEPTION": ("P", "low", CIAD_0058, "no canary credentials or decoy endpoints"),
    "PW-CTL-SETTLEMENT": ("P", "high", CIAD_0058, "merchant settlement instructions lack checks"),
}


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


def bump(sev: str) -> str:
    """One step up for medium and high. Info and low stay where they are."""
    if sev in ("medium", "high"):
        return SEVERITIES[severity_rank(sev) + 1]
    return sev
