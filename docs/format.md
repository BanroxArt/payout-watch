# Input formats

All timestamps are ISO 8601 with an offset (`Z` or `-05:00`). Amounts are decimal strings
(`"9800.00"`) or integers; JSON floats are rejected because a float amount has usually lost cents
before it reaches you.

## API calls (JSONL, one object per line)

Normalise whatever your gateway, WAF or application logs to this shape. Only the first four fields
are required for every call; a debit also needs `amount`, `currency` and `beneficiary`.

| field | type | meaning |
|---|---|---|
| `id` | string | unique per call |
| `ts` | timestamp | when the gateway received it |
| `credential` | string | API key, client ID or service account that authenticated the call |
| `api` | string | route or operation name |
| `kind` | `payout`, `settlement` or anything else | `payout`/`settlement` calls at stage `debit` (or with no stage) move money |
| `stage` | string | for multi-stage flows: `validate`, `sanction` (loan sanction / approved records, not sanctions screening), ..., `debit` |
| `flow` | string | identifier shared by every stage of one disbursement |
| `status` | integer | HTTP status; 2xx counts as executed |
| `source_ip` | IPv4 or IPv6 | client address as the gateway saw it |
| `asn` | integer | origin AS of `source_ip`, if you enrich it |
| `user_agent` | string | kept for your own pivots; no rule reads it |
| `env` | string | the caller's environment as your network or mTLS identity says (`prod`, `uat`, ...) |
| `signature` | `valid`, `invalid`, `missing` | result of your request-signature check |
| `nonce` | string | request nonce |
| `signed_ts` | timestamp | timestamp inside the signed payload |
| `attestation` | `pass`, `fail`, `missing` | app attestation verdict; leave out for server-to-server calls |
| `amount`, `currency` | decimal string, ISO code | debit amount |
| `beneficiary` | string | a stable token for the destination account (hash it; never log the number) |
| `beneficiary_bank` | string | bank or IFSC/routing prefix of the destination |
| `reference` | string | loan, invoice or settlement identifier the payout claims to pay |
| `bank_ref` | string | the bank's reference (UTR, IMAD, trace number) once known |
| `body_sha256` | hex | hash of the request body, for duplicate detection |
| `maker`, `checker` | string | who entered and who approved a settlement |

Unknown fields are ignored. Events can arrive in any order in the file; `scan` sorts them by
timestamp, then id. `Watch.observe` (the streaming API) needs them in order.

## Approved records (CSV)

`reference,amount,currency,beneficiary`: what your loan or settlement system actually sanctioned (loan sanction / approved records, not sanctions screening).

## Beneficiary register (CSV)

`beneficiary,registered,validation[,bank]` where `validation` is `ok`, `name_mismatch` or
`not_done`. `registered` starts the cooling period.

## Credential inventory (CSV)

`credential,issued[,revoked,static,allowlisted]`. `revoked` is when the credential was revoked or
rotated out; any later use is `PW-CRED-REVOKED`. `static` marks long-lived tokens. `allowlisted`
marks credentials whose callers get in on source IP alone.

## Statement (CSV)

`bank_ref,ts,amount,currency[,beneficiary,direction]`. Rows with `direction` other than debit are
skipped. For `reconcile --ledger`, the system side uses `id,ts,amount,currency[,beneficiary,bank_ref]`.

## Policy (TOML)

See `examples/policy.toml` and the defaults table in docs/codes.md. `[thresholds.<CUR>]` sets
`micro_max` and `large_min` (required) and `txn_ceiling`, `day_ceiling` (optional) per currency.
`[limits.<credential>.<CUR>]` overrides the ceilings for one credential. Currencies without
thresholds skip the amount rules and say so once (`PW-NO-THRESHOLDS`).

## Controls (TOML)

A `[controls]` table; see `examples/controls.toml` for every key. Unknown keys are an error so a
typo cannot hide a gap.
