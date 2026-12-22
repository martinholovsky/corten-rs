# Labels on errors, logs and debug output (strategy 9): design proposal

Status: **proposed 2026-12-22, nothing built; Q1 to Q3 are open for the owner.** Phase 6 batch 2b ([`phase-6.md`](phase-6.md)); the strategy is section 9 of [`../residual-mitigation.md`](../residual-mitigation.md). It covers 21 CWEs, all C today, and the goal is a stronger C, not E.

## What the prelude refuses today (measured 2026-12-22, rustc 1.99.1)

Each row is a small program built against `corten-std`:

| Program | Result |
| --- | --- |
| A `Labeled<_, Secret>` passed to `Response::ok` | Refused (E0277) |
| A `Labeled<_, Secret>` as a `log_record!` field | Refused (E0277) |
| A `Labeled<_, Secret>` formatted with `{:?}` into a response | Builds; the client sees `Labeled<Secret>(..)`, not the value |
| An error's text, `format!("{e:?}")`, passed to `Response::ok` | **Builds**: the detail reaches the client (CWE-209) |
| The same text as a `log_record!` field | **Builds**: the detail reaches the log (CWE-532) |
| A `fn` given to `Labeled::map` that calls `println!` | **Builds**: the secret is printed |

So a labelled value is already safe at both sinks. The gap is data nobody labelled, and error text is the common case: an error becomes a `String`, and a `String` carries no label. `Labeled` has no `Display` at any level, so an `Internal` value cannot be logged either, which pushes authors towards leaving values unlabelled.

## Proposed shape

1. **`Fault`, an error with two parts:** a public message that is a `&'static str`, and a detail held as `Labeled<String, L>`. `Display` and `Debug` print only the public message, so `to_string()` is safe wherever it ends up. A literal cannot carry run-time data, the same reasoning as `declassify`'s `reason`.
2. **`Response::failure(status, &fault, log)`:** the only way to build a 4xx or 5xx response. The body is the public message and a random correlation id. The detail goes to the log under the same id, if its level allows, before the response is returned (principle 3).
3. **A level on the log sink:** `log_record!` accepts `Labeled` values up to `Internal`, and still refuses `Confidential` and `Secret`.

What it would not do: `Response::ok(e.to_string())` still builds for an error type that is not a `Fault`, and so does an unlabelled `String` in a log field. Those stay C, and so do panics and standard output.

## Questions for the owner

**Q1. How are 4xx and 5xx responses restricted?**
- **A. `Response::new` refuses 400 to 599, which go through `failure` (recommended).** The generic body becomes the default (principle 5) and the wrong call fails visibly. Cost: a breaking change to `corten_std::listen`, and a run-time error rather than a compile error, because the status is a number.
- B. Add `failure` and leave `new` alone. Nothing breaks, but the leaking call stays the shorter one.
- C. Separate status types for success and failure. A compile error instead of a run-time one, at the price of a larger API for every handler (principle 1).

**Q2. May `Internal` values be logged without declassification?**
- **A. Yes (recommended).** A log is an internal sink, and refusing `Internal` teaches authors not to label. Cost: a deployment that ships its logs to a third party sends `Internal` data there.
- B. The manifest states the log's level. More exact, and one more thing for operators to get right (principle 10).

**Q3. Should a lint cover error types that are not `Fault`s?**
- **A. Measure it first (recommended):** prototype a `corten-driver` lint that flags formatting a `std::error::Error` value inside an argument to `Response`, run it on the corpus, and adopt it only at 0 false rejections, as question 14 did for strategy 2.
- B. No lint. The rest of the design still helps programs that use `Fault`.

## Plan after the answers

1. `Fault`, `Response::failure` and the log level, with a mutation for each control (a `Display` that prints the detail, a failure body built from it, the log bound removed) shown to fail a test.
2. Corpus cases for CWE-209, 532 and 550: a matched good program and every leak in the table above, detected or not.
3. Detection and false rejection with totals on the full corpus (AGENTS.md rule 2). The rows stay C.
