# Sources

Primary sources only. Each finding code names one of them in `src/payoutwatch/codes.py`;
codes marked "own" are this tool's choices.

## CERT-In CIAD-2026-0046 (October 9, 2026)

"Threat Actors Exploiting Payment and Disbursement APIs for Unauthorized Fund Transfers in BFSI
Entities". Severity Critical.
https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0046

The advisory names NBFCs, digital lenders, fintechs, PSPs and wallets. It gives no loss totals.

What it describes: attackers "steal payment aggregator/gateway and partner-bank API credentials,
and invoke disbursal/fund-transfer APIs directly from within the entities' own whitelisted
infrastructure, completely bypassing application-level controls such as loan creation, KYC,
sanction, beneficiary verification, balance sufficiency and per-transaction limits." In that
sentence, "sanction" means loan sanction and approved records, not sanctions screening. The
fraudulent transactions "carry dummy reference identifiers, exceed per-transaction limits, and
credit funds to attacker-controlled mule accounts across multiple banks." "Attacker IPs are
predominantly associated with hosting infrastructure." The interval between initial compromise and
fraudulent transfer was "reducing significantly in recent incidents".

Recommendations used here, verbatim:

- "Enforce MFA for payment platforms, administrative portals, payment/bank APIs and remote access
  services." (PW-CTL-MFA)
- "Maintain a complete API inventory; formally decommission deprecated and unused APIs."
  (PW-CTL-INVENTORY)
- "Enforce per-session authentication on all APIs; eliminate long-lived static tokens."
  (PW-CRED-STATIC, PW-CTL-STATIC-TOKENS)
- "Bind multi-stage transaction flows cryptographically so debit-stage APIs cannot be invoked
  without preceding validation stages." (PW-STAGE-SKIP, PW-CTL-STAGE-BINDING)
- "Implement maker-checker or second-level verification for all fund movement."
  (PW-CTL-MAKER-CHECKER)
- "Validate every payout against sanctioned/approved records; reject reference identifiers with no
  corresponding records." (PW-REF-*, PW-CTL-REFERENCES)
- "Enforce per-transaction and per-day cumulative ceilings at the API/payment stage."
  (PW-LIMIT-TXN, PW-LIMIT-DAY, PW-CTL-CEILINGS)
- "Apply beneficiary validation (penny-drop, name-to-account matching) and velocity limits on all
  disbursement paths." (PW-BENEF-*, PW-CTL-BENEF-VALIDATION)
- "Enable near-real-time reconciliation of system records with bank/aggregator statements."
  (PW-REC-*, PW-CTL-RECON)
- "Maintain centralized logging and log retention of at least 180 days." (PW-CTL-LOG-RETENTION)
- "Restrict outbound (egress) traffic from production servers through allow-listing."
  (PW-CTL-EGRESS)

## CERT-In CIAD-2026-0058 (November 4, 2026)

"Escalation of AI-Driven Attacks on BFSI Entities by Threat Actor "CRAFTY FALCON"". Severity
Critical. Update to CIAD-2026-0046.
https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0058

This update also names payment aggregators and crypto exchanges. UAT/staging access, the Rs. 1
test payouts, and holiday timing come from this advisory, not from CIAD-2026-0046.

What it describes: an actor that "operates at machine speed and strikes by invoking the victim's
own payment and disbursement APIs"; entities "deliberately re-targeted, including after incomplete
remediation"; attacks "timed to coincide with holidays, weekends and other low-monitoring windows";
"IP allow-listing bypassed by originating traffic from whitelisted third-party fetcher IP pools";
"Micro-value test transactions (such as Rs. 1) performed to validate unauthorized fund flows before
executing large-value transfers"; "Merchant settlement APIs of payment aggregators exploited";
entry through "Internet-exposed non-production environments (UAT/staging/testing)"; unauthorized
calls made "using altered/modified application packages". Public text contains no indicators; the
advisory says those went out in a restricted version.

Recommendations used here, verbatim:

- "Treat this campaign as active and escalating: maintain heightened 24x7 security monitoring, with
  increased staffing and lowered alert thresholds during holidays, weekends and other low-coverage
  windows." (PW-LOW-COVERAGE, the `windows` command, PW-CTL-HOLIDAY)
- "Isolate UAT/staging/testing environments from production - no shared credentials, tokens, API
  keys, databases or direct network paths and apply production-grade hardening and monitoring to
  internet-facing non-production environments." (PW-NONPROD-SOURCE, PW-CTL-NONPROD)
- "Treat client applications and packages as untrusted: enforce server-side validation of every
  transaction and business rule; implement API request signing with nonce and timestamp; adopt app
  attestation services and certificate pinning to detect altered or repackaged applications."
  (PW-UNSIGNED, PW-NONCE-REPLAY, PW-TS-SKEW, PW-ATTEST-FAIL, PW-CTL-SIGNING, PW-CTL-ATTESTATION)
- "Replace IP allow-listing of shared third-party fetcher pools with identity-based controls such as
  mutual TLS, cryptographically signed requests or scoped API keys on dedicated vendor endpoints."
  (PW-FETCHER-SOURCE, PW-CTL-FETCHER-ALLOWLIST)
- "Extend real-time transaction monitoring to flag micro-value test transactions to new
  beneficiaries followed by high-value transactions; treat this pattern as a strong precursor of
  unauthorized fund transfer and hold or review such flows." (PW-PROBE, PW-PROBE-THEN-LARGE,
  PW-CTL-MICRO-PROBE, and the hold/review mapping)
- "Implement transaction velocity rules, new-beneficiary cooling periods and amount-band anomaly
  detection across all payment and disbursement paths." (PW-VELOCITY, PW-COOLING, PW-CTL-COOLING)
- "Enforce server-side validation, maker-checker approval and reconciliation for all merchant
  settlement instructions submitted through payment aggregator APIs." (PW-SETTLE-NO-CHECKER,
  PW-CTL-SETTLEMENT)
- "Monitor and govern LLM API usage and keys; LLM API traffic originating from servers or other
  non-development hosts may indicate an attack rig or planted operator console." (PW-CTL-LLM-EGRESS)
- "Deploy deception measures such as honeypots, decoy administrative panels and canary credentials;
  autonomous attack agents enumerate targets exhaustively and are likely to touch decoy assets,
  generating high-confidence early alerts." (PW-CTL-DECEPTION)

## FBI FLASH-20261113-001 (November 13, 2026), TLP:CLEAR

"Threat Overview of ARTEX Autonomous Penetration Testing Framework".
https://www.ic3.gov/CSA/2026/261113.pdf

This FLASH is a general overview of the ARTEX framework. It does not mention the CERT-In
incidents. It is included here as related guidance on machine-speed attacks.

Used for: "evidence of authentication from previously unseen infrastructure" (PW-CRED-NEW-ORIGIN);
"Compressed bursts of activity; high volumes of failed attempts with iterative, incremental
changes; evidence of multiple sub-agents overwriting each other or generating duplicate requests"
(PW-MACHINE-CADENCE, PW-FAIL-ITERATE, PW-DUP-REQUEST); and, verbatim, "Put guardrails around
high-impact business APIs: rate limits, recipient limits, transaction thresholds, abuse controls
appropriate to function; alert when application operates materially outside normal volume."
(PW-VELOCITY, PW-MULE-FANOUT, PW-CTL-VELOCITY)

## Calendar

Holidays are the Federal Reserve Banks' schedule (Board of Governors, K.8 "Holidays Observed by the
Federal Reserve System"): a Sunday holiday moves to Monday, a Saturday holiday stays on Saturday.
Teams outside the US list their own dates in `extra_low_coverage_dates`.

## Documentation ranges in the examples

IP addresses in `examples/` come from RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and
ASNs from RFC 5398 (64496-64511). They are not real networks.

## What is this tool's own

The thresholds in docs/codes.md, the origin key (ASN, else /24 or /48), the burst definition
(median gap over the last N calls), the unvetted-beneficiary rule for fan-out, the reconciliation
matching order, and the severity defaults. The advisories give the patterns, not the numbers.
