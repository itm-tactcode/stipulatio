# Stipulatio: check-program specification, v0.8

**Status:** exploratory draft. This is a prototype specification, not a standard, and it carries no stability promise. Field names and rules may change.

**Scope:** a hash-pinned, deterministic check program that a buyer commits to before funds lock, and that a verifier runs against a delivered artifact. This document covers the program format, its declared limits, and the pinned evaluation semantics for the `tactcode-rules/1` library over CSV input. The signed verdict it produces is specified in [verdict-format.md](verdict-format.md).

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as in RFC 2119.

## 1. Overview

A check program is a JSON document listing checks drawn from a fixed, versioned library of deterministic check types. Both parties commit to the program by hash before the work is delivered. After delivery, a verifier runs the program on the delivered bytes and signs a verdict: PASS, FAIL or INDETERMINATE.

The library is declarative. The interpreter has no author-controlled loops, no I/O, no clock and no randomness, so the result depends only on the program and the input bytes. The cost is limited expressiveness: custom parsing, cross-file joins and executing delivered code are out of scope for this library.

JSONL input is out of scope for this pin.

## 2. Program document

```json
{
  "program_format": "tactcode-rules/1",
  "input": { "kind": "file", "media_type": "text/csv", "filename": "ohlcv.csv" },
  "limits": { "input_bytes": 1048576, "wall_ms": 5000 },
  "checks": [
    { "id": "c0", "type": "bytes.sha256_equals", "params": { "expected": "<64 lowercase hex>" } },
    { "id": "c1", "type": "dataset.schema", "params": { "format": "csv", "schema": { "type": "object" } } },
    { "id": "c2", "type": "dataset.row_count", "params": { "min_rows": 250 } },
    { "id": "c3", "type": "dataset.null_rate", "params": { "max_null_rate": 0 } },
    { "id": "c4", "type": "dataset.row_rules", "params": { "rules": ["high >= max(open, close)"] } },
    { "id": "c5", "type": "dataset.sequence_rules", "params": { "rules": [{ "column": "date", "order": "strictly_increasing" }] } }
  ],
  "combine": "all"
}
```

| Field | Meaning |
| --- | --- |
| `program_format` | MUST be `"tactcode-rules/1"`. |
| `runtime` | Optional in the program file. The runtime that evaluated the program (`name`, `version`, `library_sha256`) is recorded and bound in the verdict; see [verdict-format.md](verdict-format.md). |
| `input` | `kind` (`"file"`), `media_type` (`"text/csv"`), and optionally `filename`. |
| `limits` | Declared limits (section 4). |
| `checks` | Ordered list of checks. Each has `id`, `type` and `params`. The position in this list is the check's index, which is its bit position in `passMask`. |
| `combine` | `"all"`: the program passes only if every check passes. |

### 2.1 Check types

| Type | Parameters | Verdict name | Passes when |
| --- | --- | --- | --- |
| (implicit) | none | `parse` | The input exists, is within `input_bytes`, is valid UTF-8, and is well-formed CSV with a valid header (section 5). |
| `bytes.sha256_equals` | `expected`: 64 lowercase hex characters | `sha256` | The SHA-256 of the delivered bytes exactly as stored equals `expected`. |
| `dataset.schema` | `format`: `"csv"`; `schema`: a JSON Schema (draft 2020-12) applied to each row as an object | `schema` | Every row satisfies the schema. |
| `dataset.row_count` | `min_rows`, `max_rows` | `row_count` | The number of data rows is within the bounds. |
| `dataset.null_rate` | `max_null_rate`; optional `null_columns` | `null_rate` | The null rate is within the limit (section 5.5). |
| `dataset.row_rules` | `rules`: list of rule expressions (section 5.8) | `row_rules` | Every rule holds for every row. |
| `dataset.sequence_rules` | `rules`: list of `{ "column", "order": "strictly_increasing" }` | `sequence` | Each named column is strictly increasing down the rows. |

A check named `spot_check` appears in the fixed evaluation order (section 6) but has no conformance cases in this release.

### 2.2 Invalid programs

A program is invalid when it contains an unknown `type`, an unknown or malformed parameter, a numeric literal that fails the number grammar (section 5.4), a row rule outside the grammar (section 5.8), a pattern the regex engine cannot compile (section 5.9), a `$ref` that does not resolve to a schema inside the same document (section 5.10), a declared `wall_ms` or `cpu_ms` above 600000, or JSON that the loader rejects (section 5.11).

An invalid program is not run, and the failure is never charged to the seller as a failed delivery. In the conformance results an invalid program is reported as `SPEC_INVALID`. In the signed verdict it is `INDETERMINATE` with the extension reason `PROGRAM_INVALID`, because #1195 lists `SPEC_INVALID` as a FAIL code. The same applies to a runtime version the verifier does not have: a seller MUST NOT lose funds because the verifier lacks a runtime.

## 3. Hash pinning

- `program_hash = "sha256:" + hex(SHA-256(JCS(checks)))`, where `checks` is the `checks` array of the program and JCS is RFC 8785 (see [verdict-format.md](verdict-format.md) for the canonicalization rules). Whitespace in the program file does not affect the hash.
- The contract that both parties sign carries `program_hash`. `contract_hash` is `"sha256:"` plus the SHA-256 of the contract document text. Changing the program changes `program_hash` and the contract hash, which voids the earlier signatures.
- The runtime name, version and `library_sha256` are bound separately, inside the verdict's `task_id_hash` preimage, so a verdict names the runtime that produced it.
- Mapping to x402 #4324: `criteria.sha256` plays the same role as `program_hash` (the SHA-256 of the committed criteria document), and `requiredChecks` corresponds to the number of checks. `termsHash` is #4324's own keccak256 hash over its terms object and is not recomputed here.

## 4. Declared limits and enforcement

Limits are part of the committed program, so neither side can tighten or loosen them later.

| Limit | Declared on | Equal to the limit | Outcome when crossed |
| --- | --- | --- | --- |
| `input_bytes` | `limits.input_bytes` | allowed | FAIL, `parse`, `OUTPUT_MALFORMED`. Nothing else runs. Checked against the stored file length, BOM included, before reading, and again if the file grows while being read. |
| `rows` | `limits.rows` | allowed | INDETERMINATE, `EVALUATOR_TIMEOUT`. One more data row than the cap stops the run. |
| `wall_ms` | `limits.wall_ms` | allowed | INDETERMINATE, `EVALUATOR_TIMEOUT`. |
| `cpu_ms` | `limits.cpu_ms` | allowed | INDETERMINATE, `EVALUATOR_TIMEOUT`. |
| `memory_bytes` | `limits.memory_bytes` | allowed | INDETERMINATE, `EVALUATOR_TIMEOUT`. |

- If `wall_ms` is omitted, the wall budget is 30000 ms. A declared `wall_ms`, including 0, is the budget instead. A budget of 0 is already crossed, so the input is not read.
- `cpu_ms` has no default.
- A declared `wall_ms` or `cpu_ms` above 600000 ms (ten minutes) makes the program invalid. `rows`, `memory_bytes` and `input_bytes` are not capped by this number.
- `row_count`'s `max_rows` is a check, not a limit: a file over `max_rows` fails `row_count`, and every other check still runs.
- Crossing a verifier budget stops the run with no partial check list. `input_bytes` is applied before `wall_ms`. A missing delivery is `parse` / `OUTPUT_ABSENT` and is not a resource limit.
- If the program declares none of these limits, the program itself imposes none.

Determinism: the program cannot read a wall clock or randomness. Numbers are compared as exact decimals. The verdict's timestamp is written by the verifier, outside the program.

An implementation MAY stream the input: read it once, check each record, and drop it. On an input that crosses no declared limit, a streaming evaluation MUST give the same result as an in-memory one.

## 5. Pinned evaluation semantics

Goal: every conforming engine gives the same verdict and the same list of failed checks for the same program and input bytes.

### 5.1 Input bytes and encoding

- The input MUST be valid UTF-8. One leading UTF-8 BOM (EF BB BF) is allowed and removed before parsing; a BOM anywhere else is an ordinary character.
- Any invalid UTF-8 byte makes the input malformed: FAIL, `parse`, `OUTPUT_MALFORMED`.
- A missing delivery is a `parse` failure with reason `OUTPUT_ABSENT`, not `OUTPUT_MALFORMED`.

### 5.2 CSV syntax

- The delimiter is a comma only. Records end with LF or CRLF; a lone CR inside an unquoted field is an ordinary character.
- RFC 4180 quoting: a field may be wrapped in double quotes; inside quotes, `""` is one literal quote, and commas and line breaks are literal. A quote that opens and never closes before the end of input makes the file malformed (`parse`). A quote in the middle of an unquoted field is an ordinary character.
- The first record is the header and is required. Header names have leading and trailing ASCII spaces and tabs removed. After trimming, a blank or duplicate name makes the file malformed (`parse`). Column order does not matter; columns are matched by name.
- A record whose field count differs from the header's, too few or too many, makes the file malformed (`parse`), except a blank line as defined next.
- A line that is completely empty (zero characters between line breaks) is a blank line and is ignored wherever it appears, including at the end. A record of empty fields such as `,,,,,` is not blank; it is a row of nulls.
- A missing final newline is allowed. A trailing newline never creates an extra row.

### 5.3 Null, empty and whitespace

- A cell is null if, after removing leading and trailing ASCII spaces and tabs, it is empty. The strings `null`, `NULL`, `NA`, `N/A` and `NaN` are not null; they are ordinary text and fail a numeric type check.
- Trimming for null detection, number parsing and header names removes only U+0020 SPACE and U+0009 TAB, from both ends.
- Text values are kept exactly as written. Any other whitespace character, including U+00A0 NO-BREAK SPACE, U+2028, U+3000 and U+000A inside a quoted field, is an ordinary character: a cell containing only such characters is not null, and a number surrounded by them is not numeric.

### 5.4 Numbers

- A cell is numeric only if, after trimming ASCII spaces and tabs, it matches:

  ```text
  ^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$
  ```

  So `-0` and `1e3` are numeric; `.5`, `1.`, `+1`, `NaN`, `Infinity` and `1,000` are not.
- Any other non-null text in a numeric context is **text**, for the schema, for row rules and for sequence rules alike. There is no second parser that accepts `.5` as 0.5 inside a row rule. So `.5` fails `schema` and, when a row rule or sequence rule uses that cell in an ordered comparison or in `max`/`min`, fails that check too.
- An `integer` column accepts only values whose exact value is a whole number (`1e3` is 1000 and is allowed; `1.5` is not).
- Every numeric value is an exact decimal: sign × digits × 10^exponent. Engines MUST NOT convert to binary floating point for any check. Comparisons, `min` and `max` are exact. `-0` equals `0`, and `1e3` equals `1000`.
- A numeric literal inside a row rule uses the same grammar, checked against the literal's source text, including a leading minus. A literal such as `.5`, `1.` or `+1` makes the program invalid. The literal's value is the exact decimal of that source text, so `9007199254740993.0` stays different from `9007199254740992`.

### 5.5 Null rate and rounding

- Checks never round data values. The only rounded quantity is `max_null_rate`.
- The limit is `floor(max_null_rate × 1,000,000 + 0.5)` (round half up), computed on the decimal value of `max_null_rate` exactly as written in the program JSON, not on a binary float. A null count `n` out of `cells` passes when `n × 1,000,000 <= limit × cells`, in integer arithmetic.
- The overall rate uses all counted cells, and each counted column is also checked against its own row count. Counted columns are `null_columns` if given, else the schema's `properties`, else every column seen.

### 5.6 Dates and times

- There is no date type. A date column is a `string` with a `pattern`. Strings compare by Unicode code point, exactly as written.
- `sequence_rules` with `order: strictly_increasing` compare numbers exactly when both values are numbers, and strings by code point when both are strings. Mixed types fail. For `YYYY-MM-DD` dates, code-point order equals calendar order.
- A timestamp, if used, SHOULD be written as `YYYY-MM-DDTHH:MM:SSZ` (UTC, `Z` suffix, no offset, no fractional seconds), so code-point order equals time order. No timezone conversion is performed. This is a convention, not an enforced type.

### 5.7 Row index

Data rows are numbered from 0. The header is not a row, and blank lines are not counted. Every `row` field in a result uses this index.

### 5.8 Row rules

- Grammar: column names, numeric literals, the comparisons `>`, `>=`, `<`, `<=`, `==` and `!=`, chained comparisons, `and`, `or`, parentheses, and `max` and `min`. No other calls and no attributes.
- The top-level expression MUST be a comparison, or `and`/`or` of comparisons. A bare column, a bare literal, or `True`/`False` is outside the grammar, and the program is invalid. `flag == True` is invalid for the same reason.
- A rule fails for a row if any column it names is null or missing, if a comparison mixes types as below, or if it evaluates to false.
- In any comparison or in `max`/`min`: two numbers compare as exact decimals; two text values compare by Unicode code point for every operator; a number and a text value **fail the rule**. The result is neither true nor false, so `date != 5` on a date string does not pass. `and` and `or` evaluate every clause, so `volume >= 0 or date != 5` fails as well.
- A boolean cell (only in a column declared `boolean`) is neither a number nor text. Any comparison that uses a boolean fails the rule; it does not make the program invalid.

### 5.9 JSON Schema

- **Exact decimals.** Schema numbers are the decimals written in the JSON literals. `multipleOf`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `enum` and `const` compare those decimals. A cell `11.3` matches `multipleOf: 0.1` and `enum: [11.3, 12.3]`.
- **`multipleOf`** scales both decimals to integers and compares the remainder. It does not divide in a fixed-precision decimal context and does not build a power of ten for a huge exponent. `1000000000000000000000000000.15` is not a multiple of `0.1`; `1000000000000000000000000000.1` is; `1e999999` is. A huge exponent gives that result, not an error. A `multipleOf` of 0 or a negative number makes the program invalid.
- **Patterns.** A schema `pattern` is compiled with RE2 and applied with full-match semantics: the pattern must cover the whole cell. `$` is the end of the text, not the position before a trailing newline, so `"2026-01-01\n"` fails `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`. RE2 does not backtrack, so `^(a+)+$` on forty `a`s followed by `!` finishes immediately.
- **Pattern dialect.** A pattern is accepted only if both Python's `re` and RE2 accept it. `.` does not cross a newline, `\w` and `\d` are ASCII-only, and `.` matches one code point. A pattern either engine rejects, including lookaheads and backreferences, makes the program invalid. A pattern is at most 1000 characters.
- **`patternProperties`** keys follow the same rules as `pattern`: RE2, full match, at most 1000 characters. `"x"` does not match the column `xyz`. `additionalProperties` and `unevaluatedProperties` treat a column as covered by `patternProperties` only when one of those keys full-matches the name.
- **Where `pattern` is a regex.** `pattern` is compiled only when the current object is a schema and `pattern` is its keyword. A property named `pattern` is a column name, and a `pattern` key inside `default`, `const`, `enum` or `examples` is data. Neither is a regex.
- **Typing columns.** A cell is typed by the number grammar when a numeric subschema touches its column. This applies to columns declared in `properties` and to columns reached through `additionalProperties`, `patternProperties`, `unevaluatedProperties`, `allOf`, `anyOf`, `oneOf`, `if`, `then`, `else`, `dependentSchemas` and a local `$ref`. A subschema is numeric when it has type `number` or `integer`; a `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum` or `multipleOf`; or an `enum` or `const` containing a number. A `patternProperties` entry touches only a column its key full-matches. `additionalProperties` or `unevaluatedProperties` touches a column only when it is a schema and neither `properties` nor a matching `patternProperties` key covers that name. `not` does not request the type it negates. A column that no numeric subschema touches keeps its characters as text.

### 5.10 `$ref`

- `$ref` and `$dynamicRef` are schema keywords. Each MUST name a node in the same schema: a JSON pointer (`#` or `#/...`) or an anchor fragment (`#name`). A remote URI is never fetched. A `$ref` inside `const`, `enum`, `default` or `examples` is data.
- The target MUST be a schema node: an object or a boolean. A pointer that lands on an array, string or number, such as `#/required`, makes the program invalid.
- RFC 6901 unescapes only `~0` (tilde) and `~1` (slash). `~2`, a trailing `~`, and any other character after `~` do not resolve.
- A cycle that stays on one instance makes the program invalid, including a schema that references itself and a mutual cycle. Applicators that validate the same instance count as the same chain: `allOf`, `anyOf`, `oneOf`, `if`, `then`, `else`, `not` and `dependentSchemas`. A reference that applies to a child value starts a new chain, so a recursive `properties` or `items` schema is allowed.
- A same-instance `$ref` chain is at most 32 long. Hop 33 makes the program invalid.
- A missing pointer or any other unresolvable reference makes the program invalid (`SPEC_INVALID` in conformance results), not a verifier fault.

### 5.11 JSON shape

- Programs, contracts and verdicts reject duplicate keys (RFC 7493) and nesting deeper than 32 containers. Either fault is invalid input. A schema past that depth is an invalid program.
- An integer literal of 4301 digits or more is rejected by the JSON loader with the error `invalid JSON number`. A 4300-digit integer is accepted.
- An unexpected exception inside a checker gives `INDETERMINATE` / `INTERNAL_ERROR` and does not settle anything by itself.

### 5.12 `bytes.sha256_equals`

- Parameter shape: `{ "expected": "<64 lowercase hex characters>" }`. `expected` is required; there is no null form. A missing, uppercase or non-hex `expected` makes the program invalid.
- The check passes when the lowercase hex SHA-256 of the delivered bytes exactly as stored, including any BOM and the original line endings, equals `expected`.
- It runs after `parse` succeeds and before `schema`. A failed hash does not stop later checks. Its result has no row.

## 6. Order of checks and results

- Checks run in this fixed order: `parse` (input size, encoding, CSV syntax, header), then `sha256` if present, then `schema`, `row_count`, `null_rate`, `row_rules`, `sequence`, `spot_check`. Only checks in the program appear, in this order.
- If `parse` fails, no other check runs, and the result lists only `parse`. Otherwise every listed check runs, with no short-circuit, so the result always reports every failed check.
- The program passes only if every check passes.
- `failed_checks` lists the failed check names in the fixed order.
- `first_failure` is the first failed check in that order. Within it: for `schema`, the lowest row index (the order among schema errors on one row is not pinned); for `row_rules`, the lowest row index, then the earliest rule in the program's list; for `sequence`, the first failing rule in program order and its row.
- Reason codes: a parse failure is `OUTPUT_MALFORMED`; a missing delivery is `OUTPUT_ABSENT`; any other failed check is `SPEC_MISMATCH`; all passed is `SPEC_MATCH`.

The conformance result format is:

```json
{ "passed": false, "reason_code": "SPEC_MISMATCH", "failed_checks": ["schema"], "first_failure": { "check": "schema", "row": 0 } }
```

## 7. Version history of the pinned semantics

| Pin | Main changes |
| --- | --- |
| v0 | Encoding, CSV syntax, nulls, numbers, rounding, dates, row index, row rules, check order, result format. |
| v0.1 | One number grammar everywhere; cross-type comparisons fail the rule; trim only ASCII space and tab; `bytes.sha256_equals`; `input_bytes` counting; null-rate rounding on the written decimal; declared resource limits. |
| v0.2 | Exact schema decimals; RE2 full-match patterns; verifier budgets end INDETERMINATE; row rules must be comparisons; duplicate keys and nesting depth. |
| v0.3 | `patternProperties` keys full-match; default `wall_ms` 30000; exact `multipleOf` at any magnitude; `pattern` is a regex only as a schema keyword; 4300-digit integer cap. |
| v0.4 | Numeric subschemas type their columns through applicators; local `$ref` only; `wall_ms`/`cpu_ms` ceiling of 600000. |
| v0.5 | `$ref` target must be a schema, cycles rejected, chain depth 32, strict RFC 6901 escapes; unsettled contracts refund at the deadline. |
| v0.6 | The deadline is passed at the deadline instant. |
| v0.7 | Crypto agility in the verdict format (`sig_suite`, optional dual signing). No change to check semantics. |
| v0.8 | x402 binding in the verdict format (`termsHash`, `paymentInfoHash`, `salt-commit-v1`). No change to check semantics. |

## 8. Conformance

The vectors in [`conformance/v0/`](../conformance/) lock these semantics. See the README there for the file format and case kinds.

## 9. Deals paid through x402 (v0.8)

When the deal is an x402 `auth-capture` payment under the #4324 `outside-verdict` extension, the evaluator also receives the offer's terms, the client's `saltNonce`, the `paymentInfo` struct, the chain id and the escrow address. Those inputs do not change how any check is evaluated. Before signing, the evaluator runs the binding checks in [verdict-format.md, section 11.3](verdict-format.md#113-evaluator-checks). Two of them tie the payment to this program:

- `terms.criteriaHash` must equal the contract hash, so the client's signature commits to the contract that pins this program.
- `terms.requiredTotal` must equal the number of checks in the program (its `checks` array), whatever rows the verdict has. A verdict with no rows, such as no delivery or a deadline refund, is compared the same way. Rows that are not one per program check, such as per-assertion rows, do not change `requiredTotal`; for payout they count as no program check passed (verdict-format.md, section 11.4).

A binding failure gives INDETERMINATE with an `X402_*` reason code, whatever the check results were.
