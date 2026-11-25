# Security

Report a vulnerability privately through GitHub's "Report a vulnerability" button on this repository
(Security tab). Please do not open a public issue for it.

In scope: the payoutwatch package, its CLI and the example generator.

Worth a private report:

- An input that makes a reader, the detector or the reconciler hang or use unbounded memory.
- A crafted log line that changes the decision for a different call.
- A way to get a debit passed that a documented rule should have held.

Never attach real logs, account numbers, credentials or customer records to a report. Reproduce
with synthetic data.
