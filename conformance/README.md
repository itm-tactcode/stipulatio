# Conformance vectors, v0

This set has 59 cases (01–53 and 60–65). These vectors lock the pinned evaluation semantics described in [`spec/check-program.md`](../spec/check-program.md) and the signed verdict format in [`spec/verdict-format.md`](../spec/verdict-format.md). They are data only; no runner is included.

## Layout

```text
conformance/v0/cases/<NN_name>/
  rules.json       check program, or a case descriptor (see case kinds)
  <input>.csv      delivered input bytes: ohlcv.csv, or cell.csv for case 39
  expected.json    expected result
  NOTE.txt         what the case tests (some cases)
  expected.v0.json case 18 only: its superseded v0 expectation
conformance/v0/verdicts/
  pass.json        signed verdict for case 01_pass
  fail.json        signed verdict for case 02_null_close
```

Input files are compared byte for byte, so BOMs, CRLF line endings and invalid UTF-8 bytes are significant.

## Case kinds

`rules.json` has no `case_kind` for ordinary checker cases. The others carry one:

| `case_kind` | Cases | What it checks |
| --- | --- | --- |
| (none) | 01–53, 62–65 | Run the program on the input, if any, and compare the result. Cases with no input file test that the program is rejected as invalid; cases 40, 41, 43, 51–53 and 62–65 have no input. |
| `json_number` | 60, 61 | The JSON integer digit cap. `digits` is the length of an integer literal to load; the literal is not stored in the file. |

## Expected result

For checker cases:

```json
{ "passed": false, "reason_code": "SPEC_MISMATCH", "failed_checks": ["schema"], "first_failure": { "check": "schema", "row": 0 } }
```

- `failed_checks` uses the pinned check names: `parse`, `sha256`, `schema`, `row_count`, `null_rate`, `row_rules`, `sequence`, `spot_check`.
- An invalid program gives `reason_code` `SPEC_INVALID` with no failed checks.
- Row indexes start at 0.

## Case 33

Case 33 (`33_half_up_boundary`) uses a 400,000-row CSV: the header `date,open,high,low,close,volume`, then one row per day from 2000-01-01, each `10,12,9,11,100`, except data row 5 (0-based), whose `close` is empty. Line endings are LF, with a trailing newline. The file is included here as `ohlcv.csv`.

## Signed verdict vectors

`verdicts/pass.json` and `verdicts/fail.json` use the timestamp `2026-12-15T20:00:00.000000Z`, and their `_perf` time and memory values are 0 so the bytes do not depend on the host.

Both are signed with the Ed25519 test key from RFC 8032, section 7.1, TEST 1 (a published test key, not a production key). Its public key is `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`, which is also the `verifier_pubkey` in each file. The committed program is the `checks` array of the matching case's `rules.json`, and `result_digest` is the SHA-256 of that case's `ohlcv.csv`.

These vectors predate v0.7 and do not carry `sig_suite`.
