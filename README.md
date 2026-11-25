# payout-watch

Find unauthorized payouts made through your own payment and disbursement APIs: the test payout
before the big one, the reference ID that matches no loan, the debit that skipped its validation
stages, API credentials used from third-party fetcher IP pools, and the bank debit that never
touched your systems at all.

Built and maintained by Art Akopian, CEO of [Banrox](https://banrox.com).

Engineering checklist, not legal advice.

## Why

India's CERT-In has published two Critical advisories on one campaign against NBFCs, digital
lenders, fintechs, PSPs and wallets, and, in the later update, payment aggregators and crypto
exchanges. The public advisories give no loss totals.

- [CIAD-2026-0046](https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0046)
  (October 9, 2026). Attackers steal payment-gateway and partner-bank API credentials and call the
  disbursal API directly "from within the entities' own whitelisted infrastructure", which skips
  loan creation, KYC, loan sanction (approved records, not sanctions screening), beneficiary
  verification and per-transaction limits. The payouts carry dummy reference IDs and land in mule
  accounts at several banks.
- [CIAD-2026-0058](https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0058)
  (November 4, 2026). The actor, now named CRAFTY FALCON, uses AI offensive frameworks (ARTEX,
  PentAGI, Cairn, CyberStrikeAI) and "operates at machine speed". This update, not the October
  advisory, is the source for entry through internet-exposed UAT/staging, "Micro-value test
  transactions (such as Rs. 1)" before large transfers, and attacks timed "to coincide with
  holidays, weekends and other low-monitoring windows". It also describes IP allowlists bypassed
  through "whitelisted third-party fetcher IP pools", and entities re-targeted after incomplete
  remediation.

The FBI's [FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf) (November 13, 2026) is
related guidance on machine-speed attacks. It is a general overview of the ARTEX framework and
does not mention these incidents. It asks for "rate limits, recipient limits, transaction
thresholds" on high-impact business APIs.

The public advisories carry no indicators; those went out under restricted TLP. What they do give
is a precise list of behaviours and controls. Behaviours outlast IP addresses, so this tool checks
for the behaviours.

## What it does

Five commands, standard library only, no network calls.

| command | input | output |
|---|---|---|
| `scan` | API call logs (JSONL) plus optional approved records, beneficiary register, credential inventory, baseline history | per-debit `hold` / `review` / `pass`, findings with evidence, an incident timeline per credential |
| `reconcile` | your payouts (from the logs or a ledger CSV) and the bank or aggregator statement | bank debits with no system record, mismatched amounts or beneficiaries, duplicate bank references |
| `posture` | a TOML list of controls in place | each missing control with the advisory sentence it comes from |
| `windows` | the policy | upcoming low-coverage windows in your time zone |
| `codes` | | every finding code and its source |

`scan` is a replay of `Watch.observe`, a streaming detector that takes one call at a time. Its
sliding windows are pruned as time moves; only the history the rules need (beneficiaries and
references already paid, networks per credential, daily totals) grows. The same rules can sit in
front of the payout API and answer before money moves.

### Rules

Transaction (T):

- **Test payout, then large payout** to the same beneficiary inside `probe_window_hours`
  (`PW-PROBE-THEN-LARGE`, critical). A micro payout to a beneficiary never paid before is
  `PW-PROBE` on its own.
- **Reference IDs** with no approved record, a different amount or beneficiary, or already paid
  (`PW-REF-*`).
- **Skipped stages**: a debit whose flow has no successful `validate` and `sanction` (loan
  sanction / approved records, or whatever `stage_order` says) inside `stage_ttl_minutes`, in
  order (`PW-STAGE-SKIP`).
- **Beneficiary** missing from the register, never validated, failed name match, or still inside
  the cooling period (`PW-BENEF-*`, `PW-COOLING`).
- **Ceilings** per transaction and per credential per local day, with per-credential overrides
  (`PW-LIMIT-*`), **velocity** per credential, and **fan-out** to unvetted beneficiaries across
  several banks (`PW-MULE-FANOUT`).
- **Settlement** instructions without an independent checker (`PW-SETTLE-NO-CHECKER`).

Identity and request integrity (I): missing or invalid signatures, nonce replay, signed-timestamp
skew, failed app attestation, calls from third-party fetcher IP pools, from hosting ASNs, from
non-production networks, from infrastructure a credential has never used, with a revoked or rotated
credential, or with a static credential older than `static_max_age_days`.

Cadence (C): machine-speed bursts (median gap over the last N calls), identical request bodies
seconds apart, and a run of failed calls followed by a success.

Context (X): findings inside a low-coverage window are labelled with the reason (holiday name,
`weekend`, `night`, `listed date`) and bumped one severity step.

The full table with sources is in [docs/codes.md](docs/codes.md).

## Worked example

`examples/` holds a synthetic lender: a loan service that validates, records a loan sanction and debits about 30
loans a day from known networks with signed requests, a merchant settlement service, and two weeks
of baseline history. Planted on the evening of Thursday, November 26, 2026 (US Eastern) is the
pattern from the advisories. Regenerate it with `python3 examples/make_examples.py`.

```
$ payoutwatch scan examples/events.jsonl --policy examples/policy.toml \
    --approved examples/approved.csv --beneficiaries examples/beneficiaries.csv \
    --credentials examples/credentials.csv --baseline examples/baseline.jsonl
payout-watch 0.1.0: 596 events, 183 debits
hold: 14 (83377.00 USD)  review: 0 (0)  pass: 169 (1379430.00 USD)

3 incident(s)
credential pg-partner-02
  first sign   2026-11-27T02:40:00.367000+00:00  PW-CRED-NEW-ORIGIN  first call from AS64511 after 17 days of history
  first probe  2026-11-27T02:41:50.440000+00:00  1.00 USD to a beneficiary never paid before
  cash-out     2026-11-27T03:01:37.440000+00:00  9800.00 USD 19 min after a 1.00 test payout to the same beneficiary
  first sign to cash-out: 21 min
  held 13 (58807.00 USD)
  ...
credential lms-svc-old
  first sign   2026-11-27T11:17:00+00:00  PW-CRED-REVOKED  credential used after its revocation time
  ...
```

Every one of the 169 ordinary loan disbursements passes. All 13 attack debits are held, each with
several independent reasons (third-party fetcher IP pool, unsigned, orphan reference, skipped
stages, unknown beneficiary, machine-speed burst, Thanksgiving Day). The rotated API credentials
coming back from a UAT network the next morning is its own incident.

The two payouts the attacker made straight through the partner bank never appear in the logs. Only
the statement shows them:

```
$ payoutwatch reconcile examples/statement.csv --events examples/events.jsonl
matched 182; findings 2
2026-11-28T08:10:00+00:00  critical PW-REC-BANK-ONLY     UTRZ0000000  -  24500.00 USD  bank debit UTRZ0000000 has no payout in system records
2026-11-28T08:17:00+00:00  critical PW-REC-BANK-ONLY     UTRZ0000001  -  24500.00 USD  bank debit UTRZ0000001 has no payout in system records
```

And the staffing question for this week:

```
$ payoutwatch windows --policy examples/policy.toml --from 2026-11-23 --days 14
low-coverage windows (America/New_York)
Thu 2026-11-26 00:00 -> Mon 2026-11-30 00:00   96.0 h  Thanksgiving Day, listed date, weekend
Sat 2026-12-05 00:00 -> Mon 2026-12-07 00:00   48.0 h  weekend
```

`--format markdown` writes an evidence pack with the SHA-256 of every input file, the decisions,
the incident timelines and the sources. `--format json` has everything, for a SIEM or a case file.

## Using it

```
pip install -e '.[dev]'
payoutwatch codes
payoutwatch posture examples/controls.toml
```

Exit codes: `scan` returns 1 when anything is held (`--fail-on review` or `never` to change), 2 on
bad input. `reconcile` returns 1 on any high or critical finding. `posture` returns 1 on gaps at or
above `--fail-on` (default high).

From Python:

```python
from payoutwatch.detect import Watch
from payoutwatch.model import event_from_dict, read_policy

watch = Watch(read_policy(path), approved, beneficiaries, credentials)
watch.prime(last_two_weeks)  # learn history without findings
for record in gateway_stream:
    findings = watch.observe(event_from_dict(record, "gateway"))
    if watch.decisions and watch.decisions[-1].event_id == record["id"]:
        act_on(watch.decisions[-1])  # hold, review or pass
```

## Tuning and limits

- The patterns come from the advisories; the numbers do not. Start from `examples/policy.toml`,
  replay a quiet month with `--baseline`, and adjust until normal traffic passes. A lender pays a
  new borrower on every loan, so give the tool the beneficiary register; without it every new
  beneficiary looks unvetted to the fan-out rule.
- Without a credential inventory there is no revoked, static or unknown-credential check. Without
  approved records there is no reference check. The tool does not invent either.
- Origin novelty needs history. A credential first seen inside the scan is learned for
  `origin_learning_hours` before a new network can raise a finding.
- `reconcile` matches on bank reference first, then on amount, currency and beneficiary inside a
  time tolerance. Two identical payouts to the same beneficiary inside the tolerance can pair
  either way; the counts are still right.
- No rule here reads request bodies, credentials or account numbers. Feed it tokens.
- Tested on synthetic data only. The example shows mechanics, not real-world detection rates.

## Development

```
make check     # ruff, format, content lint, mypy --strict, pytest (with hypothesis)
make bench
```

`bench/run.py` on one core, Python 3.13: 200,000 synthetic calls (about 80,000 debits) scan in
about 4 s, 20 us per call; reconciling 80,000 payouts against 80,000 statement lines takes 0.3 s.

## License

MIT. See [LICENSE](LICENSE).
