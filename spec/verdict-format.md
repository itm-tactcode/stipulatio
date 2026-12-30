# Stipulatio: signed verdict format, v0.9

**Status:** exploratory draft. Prototype specification, not a standard, with no stability promise.

A finished check produces one JSON record with three views:

1. a **SAR receipt** (x402 #1195): portable, signed with Ed25519, verifiable offline;
2. an **`outside_verdict` projection** (x402 #4324): the #4324 field names, not an EIP-712 signature;
3. a **TactCode extension** `_ext.tactcode`, with the per-check detail.

Fields marked **EXT** are not part of either x402 proposal. Verification needs no network and no chain: there is no secp256k1 key, no `.well-known/sar-keys.json` fetch and no `BuyerAcceptance` record.

## 1. Canonicalization

The signed core, `task_id_hash`, `program_hash` and `reasonHash` use RFC 8785 JCS:

- UTF-8, with no insignificant whitespace.
- Object keys sorted by UTF-16 code units.
- Strings keep non-ASCII characters. Control characters use the short JSON escapes or `\u00XX` with uppercase hex. U+2028 and U+2029 are escaped. The solidus is not escaped.
- Integers are written in full, not rounded to an IEEE double. This is stricter than RFC 8785 for integers outside the safe range, so a large integer does not change its hash when it round-trips through JSON.
- Floats use the shortest round-trip form, then the ECMAScript window: decimal form when the exponent is from -6 through 20, otherwise scientific form. Integral floats, including `-0`, become integers. NaN and Infinity are rejected.
- Duplicate keys and nesting deeper than 32 containers are rejected.

## 2. Hashes

| Hash | Definition |
| --- | --- |
| `program_hash` | `"sha256:"` + SHA-256 of the JCS of the program's `checks` array only, not the whole program document. Declared limits are bound separately via `limits_declared` in `task_id_hash`. Hashing the full program file will not match. |
| `contract_hash` | `"sha256:"` + SHA-256 of the contract document text, the same digest both parties sign. This is not a JCS hash. |
| `result_digest` | `"sha256:"` + the delivery hash. For a single file, the SHA-256 of its bytes exactly as stored, BOM included. For a directory, the tree hash (section 2.1). A missing delivery uses JSON `null`, not the hash of empty bytes. See section 2.2. |
| `reasonHash` | `"0x"` + SHA-256 of the JCS of `checks` (the per-check rows). |

### 2.1 Directory tree hash

The tree hash is the SHA-256 of a preimage built from the regular files of a directory, as follows.

**Entries.** The tree is walked from its root. Every entry is examined, including hidden ones, before any entry is skipped:

- A symbolic link is rejected, whether it points inside or outside the root, and whether or not its name would be skipped. The root itself MUST NOT be a symbolic link.
- Any other entry that is not a regular file or a directory, such as a FIFO, socket or device, is rejected.
- An entry whose name is not valid UTF-8 is rejected. A name that contains a backslash (`\`, U+005C), NUL, or another control character (U+0000 to U+001F, or U+007F) is rejected.
- A hidden entry, meaning a file or directory whose name starts with a dot, and any entry named `__pycache__` or `__MACOSX`, is then skipped, together with everything below a skipped directory. A skipped directory is still examined, at every depth, to reject symbolic links and other entries that are not regular files or directories.

**Exclusions.** Hidden entries, `__pycache__` and `__MACOSX`, and everything below them, are **not covered** by the tree hash: adding, changing or removing regular files there does not change `result_digest`. The parties MUST NOT put deliverable content in those entries. If such content must be committed to, it MUST be delivered under another name, or the whole directory MUST be delivered as a single archive file hashed as stored.
- A directory that is not skipped is walked in the same way. Directories are not listed themselves, so an empty directory adds nothing.

**Paths.** The path of a file is its path relative to the root, with `/` as the separator between components, encoded as UTF-8. It MUST NOT be absolute, and no component may be empty, `.` or `..`. Each path is normalized to Unicode Normalization Form C (NFC) before it is used.

**Collisions.** If two included files have the same path after NFC normalization, the tree is rejected. If two included files have paths that are equal after NFC normalization and full Unicode case folding (`casefold`), the tree is rejected.

**Preimage.** Each included file gives one line:

```text
<NFC relative path><TAB><lowercase hex SHA-256 of the file's bytes as stored>
```

where `<TAB>` is one tab byte (0x09). The lines are sorted bytewise by the UTF-8 encoding of the NFC path, and joined with one line feed (0x0A) between lines. There is no line feed after the last line, and no carriage return anywhere. The tree hash is the SHA-256 of this preimage, written `"sha256:"` + 64 lowercase hex digits in `result_digest`.

**Empty tree.** A directory with no included files, including an empty directory, is an allowed empty tree. Its preimage is empty (zero bytes), and its tree hash is the SHA-256 of the empty byte string, `sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.

**Byte length.** For `representation` `"tree"`, the `byte_length` of an observation statement (section 12.1) is the length in bytes of this preimage. For an empty tree it is 0.

**Example.** A directory with `a.txt` containing the three bytes `abc`, and `dir/b.txt` containing the six bytes `hello` followed by a line feed, has this preimage, 145 bytes, with no trailing line feed:

```text
a.txt	ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
dir/b.txt	5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
```

Its tree hash is `sha256:b04e0c7e1c9d3f0a4c076fed2fb24ab1fc398250b299f183c9251384041a99d0`.

Conformance cases for these rules are in [`conformance/tree-hash/`](../conformance/tree-hash/).

*Note (non-normative).* Rejecting every symbolic link, rather than only links that leave the root, avoids resolving links at all, so the result does not depend on where the tree is unpacked or on link targets that change. Rejecting other special files avoids reading from devices or blocking on FIFOs. NFC normalization makes the same folder hash identically on macOS, which may store decomposed names, and on Linux, which stores names as given; rejecting collisions after normalization keeps two different files from sharing one path in the preimage. Case-fold collisions are rejected because case-insensitive file systems, common on macOS and Windows, cannot hold both names, so a tree with such a pair could not be reproduced there; full case folding also catches pairs such as `straße` and `STRASSE`. Empty directories are left out because they carry no delivered content, and because file systems and archive tools do not always preserve them. Sorting bytewise on UTF-8 gives one order on every platform. The preimage has no trailing line feed, so the empty tree and a tree with files are both defined without a special case for the end of the text. File digests and tree hashes are not domain separated (section 12.1).

### 2.2 Delivery hash, missing delivery and observation (v0.9)

- `result_digest`, and `deliverableHash` and `resultDigest` in `outside_verdict`, are SHA-256 over the delivered bytes exactly as stored, including a leading BOM and the original line endings. They are not a hash of a canonicalized or re-encoded form. For a directory, they are the tree hash (section 2.1). The representation is fixed by this rule, so the verdict does not name it.
- A delivery is **missing** only when the party running the check declares that no delivered input was provided at all. A missing delivery is never inferred from a path that does not exist or cannot be read: such a path is an error, and no verdict is signed for it. When a delivery is declared missing, `result_digest` is JSON `null`, and `deliverableHash` and `resultDigest` are `null`.
- An input that was provided with zero bytes is a delivery, not a missing one. Its `result_digest` is the SHA-256 of the empty byte string, `sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`. Whether an empty input passes is decided by the evaluation rules: for CSV, an empty file has no header and is malformed (`OUTPUT_MALFORMED`); for JSON input, an empty input is malformed (`OUTPUT_MALFORMED`).
- The verifier that signs a verdict MUST compute `result_digest` from delivered bytes it read itself. It MUST NOT sign a `result_digest` that it only received from another party, such as a hash declared by the seller or copied from another record.
- The signed verdict does not carry the byte length of the delivery or a statement of who observed the bytes. `_perf.input_bytes`, when present, is advisory and unsigned (section 3.1). From v0.9, the byte length, the representation and the provenance can be stated in an optional signed observation statement kept next to the verdict (section 12). The verdict itself is unchanged.

## 3. What is signed

The core is exactly these six fields, and no others:

`task_id_hash`, `verdict`, `confidence`, `reason_code`, `ts`, `verifier_kid`.

- `receipt_id` is `"sha256:"` + the hex SHA-256 of the JCS core.
- `sig` is the unpadded base64url Ed25519 signature over the raw 32-byte digest, not over the hex text.
- `sig_alg` is `"Ed25519"`.
- `ts` is UTC with microseconds and a `Z`, for example `2026-12-15T20:00:00.000000Z`.
- `confidence` is the integer `1` for PASS or FAIL and `0` for INDETERMINATE.

### 3.1 `task_id_hash` preimage

```text
task_id_hash = "sha256:" + SHA256(JCS({
  checks, contract_hash, limits_declared, outside_verdict,
  program_hash, result_digest, runtime, tier
}))
```

This eight-field object is the preimage the reference implementation and every vector in this repository use. `sig_suite` (section 7) is a v0.7 specification-only extension that is not implemented. If it is ever emitted, it is added as a ninth member, `"sig_suite": [...]`, in the same way the v0.8 `x402` member is added, and a verdict without it keeps the eight-field preimage.

From v0.8, a verdict for an x402 deal also has an `x402` member in the preimage (section 11.5). For any other deal the key is absent, so the preimage is unchanged.

The values are those stored in `_ext.tactcode`, prefixes included; `checks` and `outside_verdict` are those objects as stored.

`_ext` and `_perf` are outside the six-field signature, but `checks` and `outside_verdict` are still covered, because they are inside the `task_id_hash` preimage and `task_id_hash` is signed. Editing `checks`, `passMask`, `payoutBps` or `reasonHash` changes the preimage, and repairing `passMask` and `reasonHash` after editing `checks` does not help. `tier`, `limits_declared` and `runtime` are in the preimage too. Adding a seventh core field would change `receipt_id` and the bytes SAR signs, so a verifier that implements the six-field core would reject the receipt; folding the extension into the preimage keeps the core at six fields.

`_perf` is not in the preimage. It is the only advisory (unsigned) field, and changing it does not change `receipt_id` or `sig`.

A generic SAR verifier treats `task_id_hash` as opaque. It verifies the receipt's authenticity, but it only detects tampering with `_ext` if it also recomputes this preimage.

## 4. Extension fields (EXT)

| Field | Meaning |
| --- | --- |
| `_ext.tactcode.schema_id` | `"tactcode.verdict.v0"`. |
| `_ext.tactcode.tier` | `"cheap"` for the deterministic library. |
| `_ext.tactcode.contract_hash` | Contract document hash. |
| `_ext.tactcode.program_hash` | JCS hash of the `checks` array. |
| `_ext.tactcode.result_digest` | Delivery hash, using #4324's name. |
| `_ext.tactcode.checks` | One row per check: `index`, `id`, `type`, `passed`, and optionally `detail`. Indexes are the integers `0..n-1`. |
| `_ext.tactcode.runtime` | `{ "name": "tactcode-rules", "version": "1.0.0", "library_sha256": ... }`. `library_sha256` is the SHA-256 of the UTF-8 string `name/version`, not a hash of source code. |
| `_ext.tactcode.limits_declared` | The limits in force for the run, for example `{ "cpu_ms": null, "memory_bytes": null, "input_bytes": 20971520 }`. |
| `_ext.tactcode.verifier_pubkey` | The Ed25519 public key, hex, so a check does not need `.well-known/sar-keys.json`. |
| `_ext.tactcode.outside_verdict` | The #4324 projection (section 6). |
| `_ext.tactcode.sig_suite` | v0.7: the signature algorithms used (section 7). |
| `_ext.tactcode.sigs` | v0.7: optional additional signatures (section 7). |
| `_ext.tactcode.x402` | v0.8: the x402 binding inputs, present only for an x402 deal (section 11). |
| `_perf` | Measurements: `verify_ms`, `total_ms`, `spec_bytes`, `output_bytes`, `cpu_ms`, `peak_memory_bytes`, `input_bytes`, `fuel` (null for the JSON checker). Informational only. |

## 5. Example

The FAIL vector in [`conformance/v0/verdicts/fail.json`](../conformance/v0/verdicts/fail.json), abbreviated:

```json
{
  "receipt_version": "0.1",
  "receipt_id": "sha256:516a1167dfae5896b5a85a6f6be6b7fe8016a8c1dc1e07a164a1ec24324ce4cc",
  "task_id_hash": "sha256:4b2928dc59f2b435c98691e461442f0e046f5f00ad9ca8fe2e7d6fd66c644942",
  "verdict": "FAIL",
  "confidence": 1,
  "reason_code": "SPEC_MISMATCH",
  "ts": "2026-12-15T20:00:00.000000Z",
  "verifier_kid": "tactcode-verifier-ed25519-01",
  "sig_alg": "Ed25519",
  "sig": "<unpadded base64url Ed25519 signature>",
  "_perf": { "verify_ms": 0, "total_ms": 0, "...": "..." },
  "_ext": {
    "tactcode": {
      "schema_id": "tactcode.verdict.v0",
      "tier": "cheap",
      "contract_hash": "sha256:1ef19663a986f74d30653cfd28597c4a0068a510bef4514a9c01363ecad4a0ab",
      "program_hash": "sha256:5126358912430b6206b5ac8f55d23b184f1431fb5483cb18ef0f167a665147a1",
      "runtime": { "name": "tactcode-rules", "version": "1.0.0", "library_sha256": "sha256:c277b628cb6e1daed699134f785d16cf9f85fd95e2eb20c9621e75580e63bf39" },
      "result_digest": "sha256:c6e84382196be6755d67566930e32242b5daa4b55a11f0f6fe33753184000068",
      "checks": [
        { "index": 0, "id": "c1", "type": "dataset.schema", "passed": false, "detail": "row 1: None is not of type 'number'" },
        { "index": 1, "id": "c2", "type": "dataset.row_count", "passed": true }
      ],
      "limits_declared": { "cpu_ms": null, "memory_bytes": null, "input_bytes": 20971520 },
      "verifier_pubkey": "<Ed25519 public key hex>",
      "outside_verdict": {
        "paymentInfoHash": null,
        "termsHash": null,
        "deliverableHash": "0xc6e84382196be6755d67566930e32242b5daa4b55a11f0f6fe33753184000068",
        "resultDigest": "0xc6e84382196be6755d67566930e32242b5daa4b55a11f0f6fe33753184000068",
        "passMask": 18,
        "payoutBps": 0,
        "reasonHash": "0xb83206293bfaeccebd7c4857200a94a9eb0c42e09f83c3553f6a068d8a6864dc"
      }
    }
  }
}
```

`passMask` 18 = 0b10010: bits 1 and 4 are set, so checks at index 1 and 4 passed.

## 6. Mapping to x402 #1195 and #4324

| Needed | SAR (#1195) | outside-verdict (#4324) | This format |
| --- | --- | --- | --- |
| Result | `verdict`: PASS / FAIL / INDETERMINATE | `passMask` + `payoutBps` | SAR `verdict`, plus `passMask` and `payoutBps` in `outside_verdict`. |
| Task binding | `task_id_hash` (preimage left open) | `paymentInfoHash` | `task_id_hash` defined as in section 3.1. |
| Contract | not defined | `termsHash` (keccak256 over x402 terms) | `contract_hash` (EXT). For an x402 deal, `termsHash` is recomputed and checked, and the terms' `criteriaHash` must equal `contract_hash` (section 11). It is `null` otherwise. |
| Program | not defined | `criteria.sha256` | `program_hash` (EXT). Note: #4324's `criteria.sha256` hashes the full criteria document, while `program_hash` covers only the `checks` array (see section 2), so the two values differ. |
| Delivery bytes | not defined | `resultDigest`, `deliverableHash` | `result_digest` (EXT); `resultDigest` and `deliverableHash` are `"0x"` + the same 32 bytes. |
| Per-check results | not defined | `passMask`, `reasonHash` | `checks` (EXT). Bit k of `passMask` is set when check k passed; the low bit is index 0. The #4324 on-chain type is uint16; the integer here is not truncated. |
| Payout | none | `payoutBps` | Without x402, `payoutBps` is 10000 on PASS and 0 otherwise. This is all-or-nothing, which is a valid non-decreasing `payoutBps[]` table. For an x402 deal it is `payoutBps[popcount(passMask)]` from the terms (section 11.4). |
| Payment binding | none | `paymentInfoHash` | `AuthCaptureEscrow.getHash(paymentInfo)` for an x402 deal (section 11); `null` otherwise. |
| Verifier key | `verifier_kid`, resolved through `.well-known/sar-keys.json` | evaluator address (secp256k1 / ERC-1271) | `verifier_kid`, plus `verifier_pubkey` (EXT). |
| Signature | Ed25519 over SHA-256 of the JCS core | EIP-712 | SAR's rule. The `outside_verdict` block is a projection, not an EIP-712 signature. |
| Resources | `_perf` | none | `_perf`, with extra measurement keys. |

For a deal that is not an x402 payment, `paymentInfoHash` and `termsHash` are `null`, so the `outside_verdict` block is a field-compatible projection rather than a drop-in #4324 verdict. For an x402 deal (section 11) every #4324 field is populated, but the block is still signed with Ed25519 over JCS, not EIP-712.

## 7. Crypto agility (v0.7, specification only)

The signature algorithm is declared inside the signed verdict rather than fixed, so the format can move to another algorithm without a format break. The current implementation signs with Ed25519 only; the post-quantum option is specified but not implemented.

### 7.1 `sig_suite`

- `_ext.tactcode.sig_suite` (EXT) is an ordered, non-empty list of the algorithm ids the signer used, for example `["Ed25519"]` or `["Ed25519", "ML-DSA-65"]`. From v0.7 it is part of the `task_id_hash` preimage, so it is covered by the SAR core signature. SAR's own `sig_alg` sits outside the signed core, which is why the commitment goes here.
- Registry: `Ed25519` (RFC 8032), the default and the only one implemented. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` (FIPS 204) are reserved; `ML-DSA-65` is the planned default for the post-quantum option.
- An unknown algorithm id leaves the verdict unverifiable (INDETERMINATE), never PASS.
- SAR's top-level `sig_alg` and `sig` stay the Ed25519 signature, so plain SAR verifiers keep working.
- Verdicts issued before v0.7, including the vectors in this repository, do not carry `sig_suite`.

### 7.2 Dual signing (optional)

- Additional signatures go in `_ext.tactcode.sigs`: a list of `{ "alg", "kid", "sig" }`, each signing the same bytes as SAR (the SHA-256 of the JCS core).
- Because `task_id_hash` commits to `sig_suite`, removing a signature, or listing fewer algorithms than were used, breaks verification (downgrade protection).
- Every algorithm listed in `sig_suite` MUST verify. A relying party MAY require a policy such as "require ML-DSA" and reject verdicts whose `sig_suite` lacks it.
- Key discovery: entries in `.well-known/sar-keys.json` gain an `alg` field, and a `kid` is bound to exactly one algorithm.

## 8. Reason codes

| Outcome | `verdict` | `reason_code` |
| --- | --- | --- |
| Every check passed | PASS | `SPEC_MATCH` |
| Any check failed, for a reason not listed below | FAIL | `SPEC_MISMATCH` |
| No delivery, and the checks did not run | FAIL | `OUTPUT_ABSENT` |
| The input is unparseable, or over `input_bytes` | FAIL | `OUTPUT_MALFORMED` |
| Buyer tests timed out | FAIL | `TIMEOUT` |
| A delivery exists and is refunded at the deadline while still unsettled | FAIL | `TIMEOUT` |
| The program is invalid, or the run produced no checks | INDETERMINATE | `PROGRAM_INVALID` (EXT) |
| The checker threw | INDETERMINATE | `INTERNAL_ERROR` (EXT) |
| The program is ambiguous | INDETERMINATE | `SPEC_AMBIGUOUS` |
| The verifier ran out of its own time or memory | INDETERMINATE | `EVALUATOR_TIMEOUT` |
| A re-run disagrees | INDETERMINATE | `CONFLICT` |
| x402 terms malformed, unknown profile, or a check count or payout table that does not fit | INDETERMINATE | `X402_TERMS_INVALID` (EXT, v0.8) |
| x402 `termsHash` does not recompute from the terms | INDETERMINATE | `X402_TERMS_HASH_MISMATCH` (EXT, v0.8) |
| x402 `criteriaHash` is not the contract hash | INDETERMINATE | `X402_CRITERIA_MISMATCH` (EXT, v0.8) |
| `termsHash` and `saltNonce` do not reproduce `paymentInfo.salt` | INDETERMINATE | `X402_SALT_MISMATCH` (EXT, v0.8) |
| A `paymentInfo` field is out of range | INDETERMINATE | `X402_PAYMENT_INFO_INVALID` (EXT, v0.8) |
| JSON input: evidence the program names is absent, and no check failed (draft, check-program.md section 10.8) | INDETERMINATE | `MISSING_EVIDENCE` (EXT) |
| A stated `paymentInfoHash` is not `getHash(paymentInfo)` | INDETERMINATE | `X402_PAYMENT_INFO_MISMATCH` (EXT, v0.8) |

- #1195 lists `SPEC_INVALID` as a FAIL code. Pairing it with INDETERMINATE would contradict that table, so an invalid program uses the EXT reason `PROGRAM_INVALID` under INDETERMINATE.
- `SPEC_MATCH_PARTIAL` is a legal PASS code in #1195 and is not emitted. Without x402, payout is all-or-nothing; with x402, a partial result is FAIL / `SPEC_MISMATCH` with the table's `payoutBps` (section 11.4).
- The `X402_*` codes are INDETERMINATE whatever the check rows say, because the payment binding, not the delivery, failed (section 11.3).
- #1195 lists no code for a fault inside the verifier, so an unexpected exception is the EXT reason `INTERNAL_ERROR` under INDETERMINATE. It never causes a refund by itself.
- #1195 asks consumers to treat unknown reason codes as non-fatal.
- `TIMEOUT` (FAIL: the delivery did not arrive or settle in time) and `EVALUATOR_TIMEOUT` (INDETERMINATE: the verifier ran out of its own budget) are distinct.

## 9. Settlement rules reflected in verdicts

The SAR verdict reports what the checks found. Settlement is recorded separately.

- An INDETERMINATE verdict does not move funds before the deadline. The funds stay locked, and either party may run verification again on the same delivery until the deadline. A passing re-run releases the funds.
- The deadline has passed when the clock is greater than or equal to the deadline. One microsecond earlier, it has not passed.
- At or after the deadline, an unsettled contract is refunded to the buyer, and a signed verdict is emitted. With no delivery, the verdict is FAIL / `OUTPUT_ABSENT`. With a delivery that was never settled, including after INDETERMINATE, it is FAIL / `TIMEOUT`.
- A verification that starts at or after the deadline is refused. A verification that started before the deadline and finishes after it can still sign PASS / `SPEC_MATCH` while the funds are refunded because the deadline passed.
- A second settlement after the contract is released or refunded is refused and returns the stored verdict.
- Replaying an earlier request returns the original response, plus the contract's current state.

## 10. Verification steps

A third party checks a verdict as follows:

1. `receipt_version` is `"0.1"`, `sig_alg` is `"Ed25519"`, and `verdict` is PASS, FAIL or INDETERMINATE.
2. Recompute the JCS core and `receipt_id`, and verify `sig` against the verifier's public key. `verifier_pubkey`, if present, must match that key.
3. Recompute `task_id_hash` from the preimage in section 3.1 and reject the verdict if it differs. If `sig_suite` is present, it is part of the preimage, and every algorithm in `sig_suite` must verify.
4. Check `schema_id`, that `library_sha256` matches `name/version`, the `ts` format, that `verifier_kid` is non-empty, and that the (`verdict`, `reason_code`) pair is in the table in section 8.
5. Check that the check indexes are `0..n-1`, that `passMask` and `reasonHash` match `checks`, and that `payoutBps` is 10000 on PASS and 0 otherwise (for an x402 deal, see section 11.4). PASS requires every check to pass and at least one check. A PASS with a failed row, or a FAIL whose rows all passed, is rejected. A FAIL with no rows is accepted for `OUTPUT_ABSENT` and `TIMEOUT`. INDETERMINATE may have any rows, including rows that all passed, when its reason is `EVALUATOR_TIMEOUT`, `CONFLICT`, `SPEC_AMBIGUOUS`, `NOT_EVALUATED` or an `X402_*` code (section 11.3), because those reasons describe the evaluator or the payment binding, not the delivery. Unknown top-level fields and unknown `_ext.tactcode` fields are rejected; from v0.7, `sig_suite` and `sigs` are known `_ext.tactcode` fields. `_perf` is not checked.
6. Optionally, if the program is given, check that its `checks` array hashes to `program_hash`. If the contract is given, check that its text hashes to `contract_hash` and that its checks hash to `program_hash`. If the delivered input is given, check that it hashes to `result_digest`. For a single file this is the SHA-256 of its bytes as stored; a missing delivery matches only `null` (section 2.2).
7. Optionally, re-run the program on the bytes named by `result_digest` and compare `checks`. This step makes a deterministic verdict checkable rather than merely signed.
8. From v0.8, if `_ext.tactcode.x402` is present, run the binding checks in section 11.6. If it is absent, `termsHash` and `paymentInfoHash` must be `null`; an `x402` value of `null` is rejected. `x402` is a known `_ext.tactcode` field.
9. From v0.9, optionally, if an observation statement is given, check it against the verdict as in section 12.5. A verdict without a statement is verified exactly as before.

## 11. x402 binding (v0.8)

This section applies when the deal is paid through an x402 `auth-capture` hold that uses the #4324 `outside-verdict` extension with `"binding": "salt-commit-v1"`. For any other deal nothing changes from v0.7. The reference implementation implements this section; the worked vector [`examples/worked-vector-02`](../examples/worked-vector-02/) exercises it.

### 11.1 The `x402` member

An x402 verdict carries `_ext.tactcode.x402` (EXT), an object with exactly these keys:

| Key | Value |
| --- | --- |
| `binding` | `"salt-commit-v1"`. |
| `terms_profile` | Which terms struct and typehashes are used (section 11.2). The only defined profile is `"agentkoin-arbiter-0.3"`. |
| `terms` | The terms struct of that profile, one key per field. |
| `saltNonce` | The client's 32 random bytes, `"0x"` + 64 lowercase hex digits. |
| `paymentInfo` | The 12 fields of the escrow's `PaymentInfo` struct, by their Solidity names. |
| `chainId` | The EIP-155 chain id, an integer. |
| `escrow` | The `AuthCaptureEscrow` contract address whose `getHash` defines `paymentInfoHash`. |

Value encoding: an `address` is `"0x"` + 40 hex digits in any case (the ABI word is the 20 bytes, left-padded with zeros). A `bytes32` is `"0x"` + 64 lowercase hex digits. An unsigned integer is a JSON integer, a decimal string, or `"0x"` + lowercase hex, and must fit its declared width. Values that can exceed 2^53 (`maxAmount`, `salt`) should be decimal strings, and the packed `bpsTable` is a hex string, as in the 2026-12-03 bundle. The object is signed as stored, so a verifier hashes it exactly as it appears.

With the member present, `outside_verdict.termsHash` and `outside_verdict.paymentInfoHash` are the recomputed values, as `"0x"` + 64 lowercase hex digits.

### 11.2 Definitions

`keccak256` is Keccak-256 with the original Keccak padding, as in Solidity. It is not NIST SHA3-256. Every field below is a static ABI type, so `abi.encode(...)` is the concatenation of one 32-byte word per value.

**Terms profile `agentkoin-arbiter-0.3`** (the deployed AgentKoin arbiter v0.3, from the 2026-12-03 bundle on #4324 and AgentKoin's `examples/authcapture/terms.base-sepolia.json` at commit `ff23957`):

```text
TERMS_TYPEHASH = keccak256("AgentKoinTerms(address evaluator,bytes32 criteriaHash,bytes32 scheduleHash,uint8 requiredTotal,uint256 bpsTable,uint48 submitBy,uint32 evalWindow,address submitter)")
termsHash      = keccak256(abi.encode(TERMS_TYPEHASH, evaluator, criteriaHash, scheduleHash,
                                      requiredTotal, bpsTable, submitBy, evalWindow, submitter))
SALT_TYPEHASH  = keccak256("AgentKoinTermsSalt(bytes32 termsHash,uint256 saltNonce)")
```

`bpsTable` packs the payout table into one `uint256`: entry k, the payout in basis points when k checks pass, is bits 16k to 16k+15. The bundle's `0x27101d4c138809c40000` is `[0, 2500, 5000, 7500, 10000]`.

**`salt-commit-v1`** (#4324, section 3 of the proposal):

```text
PaymentInfo.salt = uint256(keccak256(abi.encode(SALT_TYPEHASH, termsHash, saltNonce)))
```

**`paymentInfoHash`** is `AuthCaptureEscrow.getHash(paymentInfo)` (base/commerce-payments, `src/AuthCaptureEscrow.sol` at commit `b748fdd`):

```text
PAYMENT_INFO_TYPEHASH = keccak256("PaymentInfo(address operator,address payer,address receiver,address token,uint120 maxAmount,uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,uint16 maxFeeBps,address feeReceiver,uint256 salt)")
inner           = keccak256(abi.encode(PAYMENT_INFO_TYPEHASH, operator, payer, receiver, token, maxAmount,
                                       preApprovalExpiry, authorizationExpiry, refundExpiry,
                                       minFeeBps, maxFeeBps, feeReceiver, salt))
paymentInfoHash = keccak256(abi.encode(chainId, escrow, inner))
```

These definitions reproduce all three published values of the 2026-12-03 bundle (`termsHash` `0x3ffc8e05…8afd`, the salt for `saltNonce` = 1, and `paymentInfoHash` `0x6327c7ea…14ee`). The worked vector's verifier checks this as a self-test.

### 11.3 Evaluator checks

Before signing, the evaluator MUST run these checks in order. The first failure decides the reason code.

1. The `x402` object has exactly the keys in section 11.1, `binding` is `salt-commit-v1`, `terms_profile` is known, and every terms field is well formed. Otherwise `X402_TERMS_INVALID`.
2. `termsHash` recomputes from `terms` and equals the `termsHash` the offer stated. Otherwise `X402_TERMS_HASH_MISMATCH`.
3. `terms.criteriaHash` equals `"0x"` + the hex digits of `contract_hash`: the signed contract document is the criteria document. Otherwise `X402_CRITERIA_MISMATCH`.
4. `terms.requiredTotal` equals the number of checks **in the program** (the contract's pinned `checks` array), whatever rows the verdict has, and `bpsTable` has no bits above entry `requiredTotal`, never decreases, and ends at or below 10000. Otherwise `X402_TERMS_INVALID`.
5. `termsHash` and `saltNonce` reproduce `paymentInfo.salt` under `salt-commit-v1`. Otherwise `X402_SALT_MISMATCH`.
6. Every `paymentInfo` field fits its type (otherwise `X402_PAYMENT_INFO_INVALID`). The evaluator MUST compare `getHash(paymentInfo)` with the `paymentInfoHash` of the payment being evaluated, taken from the operator's record of the authorized hold (otherwise `X402_PAYMENT_INFO_MISMATCH`). It MUST also check that `chainId` and `escrow` are the chain and escrow of that hold (otherwise `X402_PAYMENT_INFO_MISMATCH`).

The salt commits to `termsHash` and `saltNonce` only. It does not commit to the payer, receiver, token, amount, fees or expiries in `paymentInfo`. Step 6 is what ties the verdict to one payment; without it, a `paymentInfo` with a different receiver or amount, but the same salt, passes every other check.

If any check fails, the verdict is INDETERMINATE with that reason code and confidence 0, `termsHash` and `paymentInfoHash` are `null`, `payoutBps` is 0, and there is no `x402` member. These checks do not depend on the verdict's check rows. A verdict with no rows, such as FAIL / `OUTPUT_ABSENT` for no delivery or FAIL / `TIMEOUT` for a deadline refund, keeps that outcome and reason when the binding is valid, and carries the `x402` member.

A binding failure never produces PASS or FAIL, matching #4324's rule that the operator must not release funds under terms whose `termsHash` and `saltNonce` do not reproduce the salt.

### 11.4 Payout

With the `x402` member, `payoutBps` follows #4324: `payoutBps = table[popcount(passMask)]`, using the table decoded from `terms.bpsTable`, for PASS and FAIL. It is 0 for INDETERMINATE.

The pass count is counted over the program's checks, because `requiredTotal` is the number of checks in the program. The rows are one per program check, in program order, when their ids equal the program's check ids in order. Otherwise the rows are not the program's checks: there are none (no delivery, or a deadline refund before evaluation), or they are a parse or file failure, or per-assertion rows. In that case no program check passed as a row, the pass count is 0, and `payoutBps` is `table[0]` for PASS and FAIL. PASS still requires every check to pass, so a partial result is a FAIL / `SPEC_MISMATCH` verdict that can carry a non-zero `payoutBps`. Without the member, payout stays all-or-nothing.

### 11.5 Preimage change

With the binding, the `task_id_hash` preimage gains one member, `x402`, whose value is the `x402` object as stored:

```text
task_id_hash = "sha256:" + SHA256(JCS({
  checks, contract_hash, limits_declared, outside_verdict,
  program_hash, result_digest, runtime, tier,
  x402            // only for an x402 deal
}))
```

- `termsHash` and `paymentInfoHash` were already in the preimage through `outside_verdict`. The `x402` member adds the inputs that let a third party recompute them, so the signature covers the terms, the salt nonce and the payment.
- For a deal that is not an x402 payment, the key is **absent**, not `null`. The preimage is then byte-identical to v0.7, so earlier verdicts, the conformance vectors and worked vector 01 keep their hashes. A verdict with `"x402": null` is rejected.
- If `sig_suite` (section 7) is also present, both are ordinary members and JCS key order places them.

### 11.6 Verification

A third party adds these steps to section 10: run checks 1 to 6 of section 11.3 on the stored `x402` member, without an offer to compare against. For step 4 of section 11.3, `requiredTotal` is compared with the number of checks in the program or in the contract's terms when either is given. When neither is given, it is compared with the number of rows if there are rows. A verdict with no rows, verified without the program or the contract, leaves `requiredTotal` unchecked. Check that `outside_verdict.termsHash` and `paymentInfoHash` equal the recomputed values and that `payoutBps` follows section 11.4. Without the member, both hashes must be `null`.

A settler, operator or verifier that relies on an x402 verdict MUST compare the verdict's `paymentInfoHash` with `AuthCaptureEscrow.getHash` of the `PaymentInfo` of the payment being settled, and MUST check that the stored `chainId` and `escrow` equal that payment's chain and escrow contract. A valid signature and a valid binding show that the verdict describes *some* payment with the committed salt. They do not show that it describes the payment being settled, because the salt does not commit to the payer, receiver, token or amount, and a correctly signed verdict from another chain or escrow verifies on its own.

### 11.7 Open questions

1. The proposal defines `termsHash` over an `OUTSIDE_VERDICT_TERMS_TYPEHASH` but does not publish its type string. AgentKoin's own terms file says its typehash is "the arbiter's TERMS_TYPEHASH, not a typehash defined by the x402 draft". The only implemented profile is therefore the deployed arbiter's. A profile for the draft's own typehash is reserved until that string exists.
2. The proposal's `salt-commit-v1` uses `keccak256("x402OutsideVerdictSalt(bytes32 termsHash,uint256 saltNonce)")`, while the deployed arbiter and the bundle use `AgentKoinTermsSalt(...)` under the same binding name. This spec takes the salt typehash from the terms profile.
3. The proposal's `OutsideVerdict` struct has six fields; the deployed arbiter's type string adds `resultDigest`. This format carries both `deliverableHash` and `resultDigest` and does not sign EIP-712 yet.
4. The `bpsTable` bit layout is inferred from the bundle's value and AgentKoin's `schedule.json`; the proposal does not state it.
5. Mapping `criteriaHash` to `contract_hash` is this spec's choice. The proposal's `criteria.sha256` hashes a criteria document, and here the contract document plays that role.
6. `terms.evaluator` is an EVM address, while this verifier signs with Ed25519, so the address cannot be derived from `verifier_pubkey`. Settling on chain would need an EIP-712 `OutsideVerdict` signed by that address, which is not specified here.
7. The meaning of the v0.3 `submitter` field and the proposal's "unbound mode" condition (`receiverAuthorizer` and `policy` both zero, which are not `PaymentInfo` fields) are not checked by this binding.

### 11.8 Sources

- x402 #4324 proposal, sections 2, 3 and 5: https://github.com/x402-foundation/x402/issues/4324
- The 2026-12-03 offline bundle (AgentKoin arbiter v0.3, Base Sepolia): https://github.com/x402-foundation/x402/issues/4324#issuecomment-7391490648 and its correction https://github.com/x402-foundation/x402/issues/4324#issuecomment-7399582780
- `AuthCaptureEscrow.getHash` and `PAYMENT_INFO_TYPEHASH`: https://github.com/base/commerce-payments/blob/b748fdd7a830a655a19a530edcf2a94b9dc7d25f/src/AuthCaptureEscrow.sol
- AgentKoin terms and schedule examples: https://github.com/stos-technologies/agentcoin/tree/ff2395710c059cfaa2619b6add52a5a69a7b50bf/examples/authcapture

### 11.9 Observation statements and x402 #4324 section 5a (v0.9, non-normative)

The discussion of `deliverableHash` on x402 #4324 asks a record to declare four things: the hash algorithm, the committed byte length, the representation of the hashed bytes, and the provenance of the hash. A Stipulatio verdict fixes the first and third by rule and does not carry the second or fourth. An observation statement (section 12) carries all four, next to the verdict:

| #4324 section 5a condition | Stipulatio verdict | Observation statement |
| --- | --- | --- |
| Hash algorithm | Implicit: SHA-256, named by the `sha256:` prefix of `result_digest`. | `hash_alg`, `"sha256"`. |
| Committed byte length | Not in the signed verdict. `_perf.input_bytes`, when present, is unsigned. | `byte_length`. |
| Representation | Implicit: the delivered bytes exactly as stored, or the tree hash for a directory (section 2.2). | `representation`, `"stored"` or `"tree"`. |
| Provenance | Not stated. Section 2.2 requires the signing verifier to compute `result_digest` from bytes it read itself. | `provenance`, `"observed"`, signed by the observer. |

`deliverableHash` in `outside_verdict` is `"0x"` + the hex of `result_digest`, so the statement's `result_digest` also fixes `deliverableHash`. This mapping describes how the records line up. It does not change the verdict, and it does not make a statement required for settlement.

## 12. Observation statements (v0.9, optional)

An observation statement is an optional signed record kept **next to** a verdict, never inside it. It says that a named observer read the delivered bytes itself and computed the verdict's `result_digest` from them, and it declares the hash algorithm, byte length and representation of those bytes. Verdicts do not change: a statement adds no field to the verdict, and a verdict verifies exactly as in section 10 whether or not a statement exists. Unknown verdict fields are still rejected (section 10, step 5).

A statement is evidence about observation. It is not a verdict, it does not change the verdict's outcome, and it does not decide settlement by itself.

### 12.1 Fields

A statement is a JSON object with exactly these members:

| Member | Value |
| --- | --- |
| `schema` | `"stipulatio.observation.v1"`. |
| `receipt_id` | The `receipt_id` of the verdict this statement is about, `"sha256:"` + 64 lowercase hex digits. |
| `result_digest` | The verdict's `result_digest`, `"sha256:"` + 64 lowercase hex digits. |
| `hash_alg` | `"sha256"`. |
| `byte_length` | A non-negative integer: for `"stored"`, the number of delivered bytes, BOM included; for `"tree"`, the length in bytes of the tree-hash preimage (section 2.1). For `"tree"`, it is not the total size of the files in the directory. |
| `representation` | `"stored"` for a single file hashed exactly as stored, or `"tree"` for a directory. This is the observer's declaration. File digests and tree hashes are not domain separated, so a settler can confirm the representation only from the delivered file or directory itself (step 8 of section 12.5). |
| `provenance` | `"observed"`: the observer read the bytes itself and computed `result_digest` from them. |
| `observer_kid` | The observer's key id, a non-empty string. |
| `observer_pubkey` | The observer's Ed25519 public key, 64 lowercase hex digits. |
| `sig_alg` | `"Ed25519"`. |
| `sig` | The observer's signature, unpadded base64url (section 12.2). |

A statement with a missing or unknown member is invalid. `provenance` has only the value `"observed"`: a party that did not read the bytes does not issue a statement.

### 12.2 Canonical form and signature

- The signed body is the statement without `sig`. It is canonicalized with RFC 8785 JCS, with the rules in section 1.
- The signing input is domain separated:

```text
signing_input = SHA-256("stipulatio/observation-statement/v1" || 0x00 || JCS(statement without sig))
```

  where `||` is byte concatenation and `0x00` is one zero byte. The context string is ASCII.
- `sig` is the unpadded base64url Ed25519 signature over the 32-byte `signing_input`.
- A verdict signature is Ed25519 over the SHA-256 of the JCS core, with no context string (section 3). Because the two signing inputs are built differently, an observation signature cannot verify as a verdict signature, and a verdict signature cannot verify as an observation signature.

The **observation digest**, by which a statement is cited, is `"sha256:"` + the hex SHA-256 of the JCS of the complete statement, `sig` included. Changing any member, including the signature, changes it.

### 12.3 Who observes

- The observer MAY be the verdict signer. Then the statement shows that the party that signed the verdict read the bytes.
- The observer MAY be a different party, for the case where one party reads and hashes the bytes and another signs the verdict. The statement is then that observer's own signed observation, and it MUST be cited by its observation digest. The citation is kept outside the verdict, in the settler's record of the deal, because the verdict format is unchanged. When the observer is not the verdict signer, the settler MUST take the cited observation digest from that record and MUST check that the statement's observation digest equals it (section 12.5, step 7). Without the citation, another statement by the same observer for the same verdict could be substituted, with a different `byte_length`, `representation` or `observer_kid`.

### 12.4 No delivery

- When the verdict's `result_digest` is `null` (no delivery, section 2.2), no observation statement is issued. There are no delivered bytes to observe, and a statement always names a non-null `result_digest`.
- A statement presented for a verdict whose `result_digest` is `null` does not check out.
- An empty delivery is not a missing one. A statement for it has `byte_length` 0 and `result_digest` equal to the SHA-256 of the empty byte string.

### 12.5 Checking a statement

A settler checks a statement against a verdict as follows. All steps must pass.

1. The statement has exactly the members in section 12.1, `schema` is `"stipulatio.observation.v1"`, `sig_alg` is `"Ed25519"`, `hash_alg` is `"sha256"`, `provenance` is `"observed"`, `representation` is `"stored"` or `"tree"`, and `byte_length` is a non-negative integer.
2. The verdict verifies under section 10.
3. The observation signature verifies under `observer_pubkey` over the signing input in section 12.2.
4. The statement's `receipt_id` equals the verdict's `receipt_id`.
5. The statement's `result_digest` equals the verdict's `result_digest`, and the verdict's `result_digest` is not `null`.
6. `observer_pubkey` is the verdict's `verifier_pubkey`, or a key the settler trusts as an observer.
7. If `observer_pubkey` is not the verdict's `verifier_pubkey`, the settler has the observation digest cited for this verdict in its deal record, and the statement's observation digest equals it. If the observer is the verdict signer, this check is required only when a citation is used; then the statement's observation digest equals the cited digest.
8. If `representation` is `"stored"`, optionally, if the settler holds the delivered file, its bytes as stored hash to `result_digest` and its length equals `byte_length`. If `representation` is `"tree"`, the settler MUST obtain the directory's tree-hash preimage, either as such or by computing it from the directory itself (section 2.1), and MUST check that it is well formed under section 2.1, that it hashes to `result_digest`, and that its length equals `byte_length`. Without that preimage the statement is rejected.

### 12.6 Settlement

- A missing or failed statement does not change a verdict. A verdict is judged by section 10, and a deterministic PASS or FAIL stays final; the only challenge to it is recomputation on the same bytes (section 10, step 7).
- A `null` `result_digest`, a missing statement, or INDETERMINATE / `MISSING_EVIDENCE` never becomes a refund on its own. The verdict records what the checks found; what happens to the funds is decided by the settlement rules of the escrow and the contract terms (section 9, and check-program.md section 10.9). INDETERMINATE and `MISSING_EVIDENCE` stay separate from refund policy.
- Whether a settler requires a statement before settling is the settler's policy, stated in the deal terms. This specification does not require one.
