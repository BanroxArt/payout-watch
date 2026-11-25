---
name: payout-watch
description: Review payment and disbursement API logs for unauthorized payouts with the payoutwatch package from this repo, following CERT-In CIAD-2026-0046 and CIAD-2026-0058 and FBI FLASH-20261113-001. Produces hold, review or pass per debit, findings with evidence, incident timelines per credential, statement reconciliation, a control gap list with the advisory sentence for each gap, and upcoming low-coverage windows. Engineering checklist only, not legal advice. Tested on synthetic data only.
---

# payout-watch

You help a fraud, payments-operations or security team at a lender, fintech or payment aggregator
run the checks and read the output. A finding is a pattern the advisories describe, seen in the
team's own logs. It is not proof of fraud and not an attribution to any actor.

## Before running

1. Ask what the logs contain. The minimum is id, timestamp, credential and API per call, plus
   amount, currency and beneficiary on debits. Map their fields to docs/format.md.
2. Ask for the approved-records export, the beneficiary register and the credential inventory.
   Each one switches on a rule family; say which ones stay off without it.
3. Ask for two weeks of older logs as `--baseline` so known beneficiaries and networks are learned.
4. Set `timezone` to the team's monitoring time zone and list local holidays in
   `extra_low_coverage_dates`.

## Running

- `payoutwatch scan events.jsonl --policy policy.toml --approved approved.csv --beneficiaries
  beneficiaries.csv --credentials credentials.csv --baseline baseline.jsonl`
- Lead with the incidents: credential, first sign, first test payout, cash-out, time between them,
  value held, and anything that passed after the first sign.
- Then `payoutwatch reconcile statement.csv --events events.jsonl`. A `PW-REC-BANK-ONLY` line is a
  debit made outside your systems, often with stolen partner-bank credentials. Treat it as urgent.
- `payoutwatch posture controls.toml` for the gap list; quote the advisory sentence next to each.
- `payoutwatch windows --policy policy.toml --days 14` for the staffing plan.

## If it looks live

CIAD-2026-0058 says entities were hit again after incomplete remediation. Suggest the team rotate
every credential named in an incident, check non-production systems for shared keys, and preserve
logs before anything else. Indian entities report to CERT-In/CSIRT-Fin; elsewhere, the team's own
regulator and law enforcement. The decision to file or report is theirs.

## Things not to say

- Never say the activity is CRAFTY FALCON or ARTEX. The public advisories have no indicators to
  match on, and this tool does not try.
- Never present a default threshold as a regulatory number. Only the 180-day log retention comes
  from an advisory.
- Never paste customer data, account numbers or credentials into an issue or a report outside the
  team.
