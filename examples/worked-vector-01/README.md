# Worked vector 01

A small, complete example of a Stipulatio signed verdict, meant to be reproduced independently in any language. It has one delivery, one pinned check program, the expected values, the signed verdict, and a standalone verifier.

The delivery is five rows of daily price data. Four checks pass and one fails: in data row 2 (counted from 0), `low` is 103.00, which is above `min(open, close)` = 102.20, so the row rule `low <= min(open, close)` fails. The verdict is **FAIL / `SPEC_MISMATCH`**, with `passMask` 23 (`0b10111`: bits 0, 1, 2 and 4 set, bit 3 clear) and `payoutBps` 0.

## Files

| File | Contents |
| --- | --- |
| `delivery.csv` | The delivered bytes, 257 bytes, LF line endings, trailing newline. |
| `program.json` | The pinned check program (`tactcode-rules/1`), five checks `c1`–`c5`. |
| `expected.json` | The expected values listed below. |
| `verdict.json` | The signed verdict: a SAR-style receipt (#1195) plus the `_ext.tactcode` extension and the `outside_verdict` block (#4324). |
| `contract.txt` | The contract document both parties sign, 2655 bytes. Its SHA-256 is `contract_hash`, and its terms pin the same checks as `program.json`. |
| `verify.py` | Standalone verifier: Python 3.9+ standard library plus `cryptography`. It imports nothing else. It checks this one vector only, against the files here; it is not a general verifier for other verdicts. |

**Changed after first publication:** the first version of this vector did not include the contract document. It is now included as `contract.txt`, and its first line is `stipulatio ricardian contract`. That line is part of the hashed bytes, so `contract_hash`, `task_id_hash`, `receipt_id` and `sig` changed. `result_digest`, `program_hash`, `passMask`, `reasonHash` and the verdict did not. The earlier values were `contract_hash` sha256:0ba38aa425adc9545bf4cfca096c728286c5298fecd3af58b1f474015fccfd42, `task_id_hash` sha256:49b92fe35f3142a86133aba462c1e04216d4c7eed1f3cc0a376629dddbf39072 and `receipt_id` sha256:8b03ad07e12342cb8512993e5d25bed06d313d29d9062a634defe0db1e8442a8.

## Expected values

| Value | Expected |
| --- | --- |
| `verdict` / `reason_code` | `FAIL` / `SPEC_MISMATCH` |
| `result_digest` | `sha256:092abdfaf24cf07c50ee7e2abbdf8424316e3c559ca3dafd49d63a33f3d40b63` |
| `program_hash` | `sha256:3a1ceb5082bf5d1ae396ac5f7bfc580c6481b273fc9086fd1d465553cc608bf7` |
| `contract_hash` | `sha256:f9695ada689f86690bca215ed2abbadf268f87352d72a07faaf55ee1a193d030` |
| `passMask` | `23` (`0b10111`) |
| `reasonHash` | `0x0655f56908d282ecf13282acaa88266b58e91a5aeffa1006807707e041d6e7cd` |
| `payoutBps` | `0` |
| `task_id_hash` | `sha256:c850bc7c3d34ef9686944f0cd74fdcc0f5f4051a834826fd7e72fe6276645068` |
| `receipt_id` | `sha256:d1882732cc9a803c349d47fefc5af53630b19afba61ee1f91294eaa34daca647` |
| `verifier_pubkey` | `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` |

## Canonical JSON (JCS)

Every hash below except `result_digest` and `contract_hash` is taken over RFC 8785 JSON Canonicalization Scheme output:

- UTF-8, no insignificant whitespace.
- Object keys sorted by UTF-16 code units. All keys in this vector are ASCII, so this is ordinary code-point order.
- Integers written in full; `null`, `true` and `false` as literals.
- The preimages below are single lines with no trailing newline. Each is shown in a code block for readability.

## Step by step

### 1. `result_digest`: the delivered bytes

`result_digest = "sha256:" + hex(SHA-256(bytes of delivery.csv))`, over the file exactly as stored.

```text
result_digest = sha256:092abdfaf24cf07c50ee7e2abbdf8424316e3c559ca3dafd49d63a33f3d40b63
```

In `outside_verdict`, `resultDigest` and `deliverableHash` are `"0x"` followed by the same 64 hex characters.

### 2. `program_hash`: the pinned checks

`program_hash = "sha256:" + hex(SHA-256(JCS(program.json's "checks" array)))`. It covers **only the `checks` array**, not the whole program document. Hashing the whole file gives a different value.

Preimage, JCS of the `checks` array:

```text
[{"id":"c1","params":{"format":"csv","schema":{"additionalProperties":false,"properties":{"close":{"type":"number"},"date":{"pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}$","type":"string"},"high":{"type":"number"},"low":{"type":"number"},"open":{"type":"number"},"volume":{"minimum":0,"type":"integer"}},"required":["date","open","high","low","close","volume"],"type":"object"}},"type":"dataset.schema"},{"id":"c2","params":{"min_rows":5},"type":"dataset.row_count"},{"id":"c3","params":{"max_null_rate":0},"type":"dataset.null_rate"},{"id":"c4","params":{"rules":["high >= max(open, close)","low <= min(open, close)","volume >= 0"]},"type":"dataset.row_rules"},{"id":"c5","params":{"rules":[{"column":"date","order":"strictly_increasing"}]},"type":"dataset.sequence_rules"}]
```

```text
program_hash = sha256:3a1ceb5082bf5d1ae396ac5f7bfc580c6481b273fc9086fd1d465553cc608bf7
```

### 3. `contract_hash`

`contract_hash = "sha256:" + hex(SHA-256(contract document text))`. This is a plain byte hash of `contract.txt` exactly as stored (UTF-8, LF line endings, trailing newline), not a JCS hash. The document has three parts separated by `\n---\n`: a two-line header, the prose both parties read, and the terms as one line of JCS. The terms' `checks` array is the same as `program.json`'s, so it hashes to the same `program_hash`.

```text
contract_hash = sha256:f9695ada689f86690bca215ed2abbadf268f87352d72a07faaf55ee1a193d030
```

### 4. Check rows, `passMask`, `reasonHash` and `payoutBps`

The program runs its checks in a fixed order. `_ext.tactcode.checks` has one row per program check, in program order, with `index` 0..4:

| index | id | type | passed | detail |
| --- | --- | --- | --- | --- |
| 0 | `c1` | `dataset.schema` | true | |
| 1 | `c2` | `dataset.row_count` | true | |
| 2 | `c3` | `dataset.null_rate` | true | |
| 3 | `c4` | `dataset.row_rules` | **false** | `row 2 failed rule low <= min(open, close)` |
| 4 | `c5` | `dataset.sequence_rules` | true | |

`passMask` sets bit k when check k passed; the low bit is index 0:

```text
passMask = 1<<0 | 1<<1 | 1<<2 | 1<<4 = 1 + 2 + 4 + 16 = 23 = 0b10111
```

`reasonHash = "0x" + hex(SHA-256(JCS(check rows)))`. Preimage, JCS of `_ext.tactcode.checks`:

```text
[{"id":"c1","index":0,"passed":true,"type":"dataset.schema"},{"id":"c2","index":1,"passed":true,"type":"dataset.row_count"},{"id":"c3","index":2,"passed":true,"type":"dataset.null_rate"},{"detail":"row 2 failed rule low <= min(open, close)","id":"c4","index":3,"passed":false,"type":"dataset.row_rules"},{"id":"c5","index":4,"passed":true,"type":"dataset.sequence_rules"}]
```

```text
reasonHash = 0x0655f56908d282ecf13282acaa88266b58e91a5aeffa1006807707e041d6e7cd
```

Because one check failed, `verdict` is `FAIL`, `reason_code` is `SPEC_MISMATCH`, and `payoutBps` is `0`. (`payoutBps` is 10000 only on PASS.) `paymentInfoHash` and `termsHash` are `null`: this vector is not an x402 payment.

### 5. `task_id_hash`: binding the extension

The SAR signed core has only six fields, and `_ext` is outside it. The extension is bound by putting it in the preimage of `task_id_hash`, which is signed:

```text
task_id_hash = "sha256:" + hex(SHA-256(JCS({
  checks, contract_hash, limits_declared, outside_verdict,
  program_hash, result_digest, runtime, tier
})))
```

Each value is the one stored in `_ext.tactcode`, with its prefix. Preimage:

```text
{"checks":[{"id":"c1","index":0,"passed":true,"type":"dataset.schema"},{"id":"c2","index":1,"passed":true,"type":"dataset.row_count"},{"id":"c3","index":2,"passed":true,"type":"dataset.null_rate"},{"detail":"row 2 failed rule low <= min(open, close)","id":"c4","index":3,"passed":false,"type":"dataset.row_rules"},{"id":"c5","index":4,"passed":true,"type":"dataset.sequence_rules"}],"contract_hash":"sha256:f9695ada689f86690bca215ed2abbadf268f87352d72a07faaf55ee1a193d030","limits_declared":{"cpu_ms":null,"input_bytes":20971520,"memory_bytes":null},"outside_verdict":{"deliverableHash":"0x092abdfaf24cf07c50ee7e2abbdf8424316e3c559ca3dafd49d63a33f3d40b63","passMask":23,"paymentInfoHash":null,"payoutBps":0,"reasonHash":"0x0655f56908d282ecf13282acaa88266b58e91a5aeffa1006807707e041d6e7cd","resultDigest":"0x092abdfaf24cf07c50ee7e2abbdf8424316e3c559ca3dafd49d63a33f3d40b63","termsHash":null},"program_hash":"sha256:3a1ceb5082bf5d1ae396ac5f7bfc580c6481b273fc9086fd1d465553cc608bf7","result_digest":"sha256:092abdfaf24cf07c50ee7e2abbdf8424316e3c559ca3dafd49d63a33f3d40b63","runtime":{"library_sha256":"sha256:c277b628cb6e1daed699134f785d16cf9f85fd95e2eb20c9621e75580e63bf39","name":"tactcode-rules","version":"1.0.0"},"tier":"cheap"}
```

```text
task_id_hash = sha256:c850bc7c3d34ef9686944f0cd74fdcc0f5f4051a834826fd7e72fe6276645068
```

This verdict predates v0.7 `sig_suite`, so the preimage has these eight fields. `_perf` is advisory and is not in the preimage.

### 6. `receipt_id` and the signature

The signed core is exactly these six fields: `task_id_hash`, `verdict`, `confidence`, `reason_code`, `ts`, `verifier_kid`. Preimage, JCS of the core:

```text
{"confidence":1,"reason_code":"SPEC_MISMATCH","task_id_hash":"sha256:c850bc7c3d34ef9686944f0cd74fdcc0f5f4051a834826fd7e72fe6276645068","ts":"2026-12-16T20:00:00.000000Z","verdict":"FAIL","verifier_kid":"stipulatio-worked-vector-ed25519-01"}
```

```text
receipt_id = sha256:d1882732cc9a803c349d47fefc5af53630b19afba61ee1f91294eaa34daca647
```

`sig` is the unpadded base64url Ed25519 signature over the **raw 32-byte** SHA-256 digest of that preimage (not over the hex text):

```text
sig = jHSG0fhUtrI8A1m7rwjjvfhCUcHyxldXG-T6ixwQBnZ7xoGTrL5uOfx3j3zaf9tRi8gWg1TwCiB1ZmPYm_nLCQ
```

The signing key is the Ed25519 test key from RFC 8032, section 7.1, TEST 1, a published test key. Its public key is `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`, stored as `_ext.tactcode.verifier_pubkey`.

## Verify

```sh
python3 -m pip install cryptography
python3 verify.py
```

The script recomputes `program_hash`, `result_digest`, `contract_hash` from `contract.txt` (and checks that the contract pins the same checks), `passMask`, `reasonHash`, the verdict and reason code, `payoutBps`, `task_id_hash` and `receipt_id`, compares them with `verdict.json` and `expected.json`, and verifies the signature. It prints one line per check and exits with 0 only if all pass. It checks the binding of the signed verdict; it does not re-run the check program. To check the evaluation itself, run `program.json` on `delivery.csv` under the rules in [`spec/check-program.md`](../../spec/check-program.md) and compare the check rows.
