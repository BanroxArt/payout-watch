# Finding codes

Families: **T** transaction, **I** identity and request integrity, **C** cadence,
**R** reconciliation, **P** control posture, **X** context.

Severities are defaults. Inside a low-coverage window (a holiday, a weekend, the
night hours or a date you list) medium becomes high and high becomes critical,
unless `bump_in_low_coverage = false`. Info and low never move.

A debit is **held** when any T, I or C finding on it is high or critical, put up
for **review** when the worst is medium, and **passed** otherwise. That mapping
follows CIAD-2026-0058, which asks to "hold or review such flows".

Identity findings (I) on calls that do not move money are reported the first
time per credential and code; later repeats are counted under
`suppressed_repeats`. On debits they are always reported, because they decide
the hold.

| code | family | default severity | source | meaning |
|---|---|---|---|---|
| `PW-PROBE-THEN-LARGE` | T | critical | CIAD-0058 | large payout to a beneficiary that first received a micro-value test payout |
| `PW-PROBE` | T | medium | CIAD-0058 | micro-value payout to a beneficiary new to the system |
| `PW-COOLING` | T | high | CIAD-0058 | payout to a beneficiary still inside the cooling period |
| `PW-BENEF-UNVALIDATED` | T | medium | CIAD-0046 | beneficiary never validated (penny drop, name) |
| `PW-BENEF-NAME-MISMATCH` | T | high | CIAD-0046 | beneficiary name-to-account check failed |
| `PW-BENEF-UNKNOWN` | T | high | CIAD-0046 | beneficiary missing from the beneficiary register |
| `PW-REF-ORPHAN` | T | critical | CIAD-0046 | reference identifier with no approved record |
| `PW-REF-AMOUNT` | T | high | CIAD-0046 | amount differs from the approved record |
| `PW-REF-BENEF` | T | critical | CIAD-0046 | beneficiary differs from the approved record |
| `PW-REF-REUSE` | T | critical | CIAD-0046 | approved record paid more than once |
| `PW-LIMIT-TXN` | T | high | CIAD-0046 | over the per-transaction ceiling |
| `PW-LIMIT-DAY` | T | high | CIAD-0046 | over the per-credential daily cumulative ceiling |
| `PW-VELOCITY` | T | high | CIAD-0058 | too many payouts on one credential inside the window |
| `PW-MULE-FANOUT` | T | high | CIAD-0046 | payouts to many new beneficiaries across several banks in a short window |
| `PW-STAGE-SKIP` | T | critical | CIAD-0046 | debit stage called without the preceding stages |
| `PW-SETTLE-NO-CHECKER` | T | high | CIAD-0058 | settlement instruction without an independent checker |
| `PW-UNSIGNED` | I | high | CIAD-0058 | request signature missing or invalid |
| `PW-NONCE-REPLAY` | I | high | CIAD-0058 | request nonce reused on the same credential |
| `PW-TS-SKEW` | I | medium | CIAD-0058 | signed timestamp outside the allowed skew |
| `PW-ATTEST-FAIL` | I | high | CIAD-0058 | client call without a passing app attestation |
| `PW-FETCHER-SOURCE` | I | critical | CIAD-0058 | call from a third-party fetcher IP pool |
| `PW-HOSTING-SOURCE` | I | medium | CIAD-0046 | call from hosting infrastructure |
| `PW-NONPROD-SOURCE` | I | critical | CIAD-0058 | production call from a non-production network |
| `PW-CRED-NEW-ORIGIN` | I | high | FBI FLASH | credential used from previously unseen infrastructure |
| `PW-CRED-REVOKED` | I | critical | CIAD-0058 | credential used after it was revoked or rotated |
| `PW-CRED-STATIC` | I | medium | CIAD-0046 | long-lived static credential calling a payout API |
| `PW-CRED-UNKNOWN` | I | high | CIAD-0046 | credential missing from the credential inventory |
| `PW-MACHINE-CADENCE` | C | high | CIAD-0058 | calls arriving faster than a person can work |
| `PW-DUP-REQUEST` | C | medium | FBI FLASH | identical request bodies repeated within seconds |
| `PW-FAIL-ITERATE` | C | high | FBI FLASH | run of failed calls followed by a success |
| `PW-LOW-COVERAGE` | X | info | CIAD-0058 | flagged activity inside a low-monitoring window |
| `PW-NO-THRESHOLDS` | X | info | own | no amount thresholds configured for this currency |
| `PW-REC-BANK-ONLY` | R | critical | CIAD-0046 | bank debit with no payout in the system records |
| `PW-REC-SYSTEM-ONLY` | R | medium | CIAD-0046 | system payout with no bank debit |
| `PW-REC-AMOUNT` | R | high | CIAD-0046 | matched pair with different amounts |
| `PW-REC-BENEF` | R | critical | CIAD-0046 | matched pair with different beneficiaries |
| `PW-REC-DUP` | R | high | CIAD-0046 | bank reference appears more than once |
| `PW-CTL-MFA` | P | high | CIAD-0046 | MFA not enforced on payment platforms and bank APIs |
| `PW-CTL-INVENTORY` | P | medium | CIAD-0046 | API inventory stale or deprecated APIs still live |
| `PW-CTL-STATIC-TOKENS` | P | high | CIAD-0046 | long-lived static tokens allowed |
| `PW-CTL-STAGE-BINDING` | P | high | CIAD-0046 | multi-stage flows not cryptographically bound |
| `PW-CTL-MAKER-CHECKER` | P | high | CIAD-0046 | fund movement without maker-checker |
| `PW-CTL-REFERENCES` | P | high | CIAD-0046 | payouts not validated against approved records |
| `PW-CTL-CEILINGS` | P | high | CIAD-0046 | per-transaction or daily ceilings missing at the API |
| `PW-CTL-BENEF-VALIDATION` | P | high | CIAD-0046 | no penny drop or name-to-account matching |
| `PW-CTL-VELOCITY` | P | medium | FBI FLASH | no rate, recipient or velocity limits on payout APIs |
| `PW-CTL-COOLING` | P | high | CIAD-0058 | no new-beneficiary cooling period |
| `PW-CTL-MICRO-PROBE` | P | high | CIAD-0058 | no rule for micro-value tests followed by large |
| `PW-CTL-SIGNING` | P | high | CIAD-0058 | no request signing with nonce and timestamp |
| `PW-CTL-ATTESTATION` | P | medium | CIAD-0058 | no app attestation or certificate pinning |
| `PW-CTL-FETCHER-ALLOWLIST` | P | critical | CIAD-0058 | third-party fetcher IP pools on an IP allowlist |
| `PW-CTL-NONPROD` | P | critical | CIAD-0058 | non-production shares credentials or paths |
| `PW-CTL-RECON` | P | medium | CIAD-0046 | reconciliation not near real time |
| `PW-CTL-LOG-RETENTION` | P | medium | CIAD-0046 | log retention under 180 days |
| `PW-CTL-EGRESS` | P | medium | CIAD-0046 | production egress not allow-listed |
| `PW-CTL-HOLIDAY` | P | medium | CIAD-0058 | no heightened monitoring plan for holidays |
| `PW-CTL-LLM-EGRESS` | P | low | CIAD-0058 | LLM API traffic from servers not monitored |
| `PW-CTL-DECEPTION` | P | low | CIAD-0058 | no canary credentials or decoy endpoints |
| `PW-CTL-SETTLEMENT` | P | high | CIAD-0058 | merchant settlement instructions lack checks |

## Default thresholds

Every number below is this tool's starting point, not a figure from the
advisories, except the 180-day log retention in `PW-CTL-LOG-RETENTION`, which is
CIAD-2026-0046's.

| setting | default | used by |
|---|---|---|
| `probe_window_hours` | 72 | PW-PROBE-THEN-LARGE |
| `cooling_hours` | 24 | PW-COOLING, PW-MULE-FANOUT (what counts as unvetted) |
| `velocity_count` / `velocity_window_minutes` | 10 / 10 | PW-VELOCITY |
| `fanout_beneficiaries` / `fanout_banks` / `fanout_window_minutes` | 5 / 3 / 60 | PW-MULE-FANOUT |
| `stage_ttl_minutes` | 30 | PW-STAGE-SKIP |
| `ts_skew_seconds` | 300 | PW-TS-SKEW; nonces are kept for max(2 x skew, 24 h) |
| `machine_calls` / `machine_median_gap_seconds` | 20 / 1.5 | PW-MACHINE-CADENCE |
| `burst_reset_minutes` | 5 | end of a machine-speed burst |
| `dup_window_seconds` | 5 | PW-DUP-REQUEST |
| `fail_run` / `fail_window_minutes` | 8 / 15 | PW-FAIL-ITERATE |
| `origin_learning_hours` | 72 | PW-CRED-NEW-ORIGIN stays quiet while a credential is new |
| `static_max_age_days` | 90 | PW-CRED-STATIC |
| `night` | 22:00 to 06:00 local | low-coverage windows |
| posture: reconciliation | 60 minutes | PW-CTL-RECON ("near-real-time" is not defined in the advisory) |
| posture: static token age | 90 days | PW-CTL-STATIC-TOKENS |
| posture: inventory age | 90 days | PW-CTL-INVENTORY |
