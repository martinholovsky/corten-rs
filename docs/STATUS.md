# Current status

Status checked: 2026-12-26 at 4ab961b

The one page that says what works, what is next and what waits on the owner. Details and history stay in the linked records.

## What works

- **Latest release: v0.2.1** (2026-12-22), a security release; upgrade from v0.1.0 and v0.2.0 ([`CHANGELOG.md`](../CHANGELOG.md)).
- Phases 0 to 5 are implemented and Phase 6 is in progress. The gates of Phases 1 to 3 are only partly passed; each report in [`docs/gates/`](gates) lists its gaps.
- 185 of the 944 CWEs are claimed as eliminated (E). 154 of those are marked verified by the compile-fail corpus, and 31 wait for an independent review (`cargo run -p corten-ledger -- totals`, from [`ledger/cwe-ledger.csv`](../ledger/cwe-ledger.csv)).
- Corten is a research project, not a finished product: it has no clock, TCP listener or database access for programs yet.

## What is next

The full list, with the event that starts each item, is the remaining-work table of [`docs/gates/phase-6.md`](gates/phase-6.md). Due now:

- The pre-approved crate list for the dependency policy, needed before any outside trial (due since 2026-11-26).
- A design for the migration report, which tells an author how far a crate is from passing (due since 2026-12-22).

## What waits on the owner

- Three questions on labels for errors and logs ([`docs/gates/labels-proposal.md`](gates/labels-proposal.md), Q1 to Q3).
- Whether to leave Cedar out of `corten-std`, as recommended ([`docs/gates/authz-proposal.md`](gates/authz-proposal.md)).
- Whether to build a warn-only starter tier (due since 2026-11-26).
- Engaging the external audit that the 31 unreviewed rows need (decided 2026-11-03).

## What waits on others

- Kanidm: support for stating a phishing-resistant sign-in, asked in [kanidm/kanidm#4720](https://github.com/kanidm/kanidm/issues/4720).
