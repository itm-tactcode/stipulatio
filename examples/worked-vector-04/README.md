# Worked vector 04: observation statement

A complete example of a Stipulatio v0.9 observation statement kept next to a signed verdict. The delivery is a pretty-printed JSON document, and the verdict is **PASS / `SPEC_MATCH`**, with `passMask` 7 (`0b111`) and `payoutBps` 10000. The observation statement is signed by a separate observer key, which shows the case where the party that read the bytes is not the party that signed the verdict ([verdict-format.md, section 12](../../spec/verdict-format.md#12-observation-statements-v09-optional)).

The verdict is an ordinary verdict. It has no new field, and it verifies under the v0.8 rules unchanged. The statement is a separate record.

This vector is not an x402 payment, so `paymentInfoHash` and `termsHash` are `null`.

## Files

| File | Contents |
| --- | --- |
| `delivery.json` | The delivered bytes, 91 bytes, pretty-printed JSON with LF line endings and a trailing newline. |
| `program.json` | The pinned check program (`tactcode-rules/1`, JSON input), three checks: `fields`, `status` and `translation`. |
| `contract.txt` | The contract document both parties sign, 1615 bytes. Its SHA-256 is `contract_hash`, and its terms pin the same checks as `program.json` and the same `program_hash`. |
| `verdict.json` | The signed verdict, produced by the reference checker in [`reference/`](../../reference/). |
| `observation.json` | The observation statement for that verdict. |
| `observer-seed.hex` | The observer's Ed25519 seed, hex. It is the test key from RFC 8032, section 7.1, TEST 2, a published test key. |
| `expected.json` | The expected values listed below. |
| `verify.py` | Standalone verifier: Python 3.9+ standard library plus `cryptography`. It imports nothing else. It checks this one vector only, against the files here; it is not a general verifier. |

## Expected values

| Value | Expected |
| --- | --- |
| `verdict` / `reason_code` | `PASS` / `SPEC_MATCH` |
| `result_digest` | `sha256:76b5b6d5878395d65175b3fa934e9d2b856958325ff4d78d5a6b3203c38ac6ad` |
| SHA-256 of the JCS of `delivery.json` | `sha256:64b96a4e98c7a64e3d652fc68514a58cb4f3d256fd173a753221aa5458b4a7e5` (different, because the file is pretty-printed) |
| `program_hash` | `sha256:4e49204196c173a2302343579b4b1ecd9ce1172b21af4a02a8fcff284bc70cea` |
| `contract_hash` | `sha256:eaae122c2a9a1770fcb594c17b3175164e53d44389eae54a580d85a01bd976f9` |
| `passMask` | `7` (`0b111`) |
| `reasonHash` | `0x8c13c0718d45a84d072832c94056c1cde9304ebff875e81ee71ac89d97974a45` |
| `payoutBps` | `10000` |
| `task_id_hash` | `sha256:81ef3f1069159aeab28fb8365d4238162ddb75a3e7bdfb77e61bd7d8e73a6f6a` |
| `receipt_id` | `sha256:5d175f753c68f3effc1e4d342491c20f6b044697fdc611c65d77440361e5cf80` |
| `verifier_pubkey` | `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` (RFC 8032 TEST 1) |
| `byte_length` | `91` |
| `representation` | `stored` |
| observation signing input | `sha256:f3d7d4eda86761da4217920954f88121c1612f32fac0b6f9bdff5c12afae753b` |
| `observer_pubkey` | `3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c` (RFC 8032 TEST 2) |
| observation digest | `sha256:844eef8c974d3deb6aa740565d97a9adc720d8adc72ca7f79cf7dfb6a2353fa6` |

## The verdict

The verdict is built as in [worked vector 01](../worked-vector-01/): `result_digest` is the SHA-256 of `delivery.json` exactly as stored, `program_hash` covers only the `checks` array, `task_id_hash` binds the extension, and `receipt_id` is the SHA-256 of the JCS six-field core, which the verdict signer signs with Ed25519. The verdict signer is the RFC 8032 TEST 1 key, as in vectors 01 and 02.

`delivery.json` is pretty-printed, so the SHA-256 of its JCS form is a different value. `result_digest` uses the stored bytes (verdict format, section 2.2), and the statement names that representation as `stored`.

## The observation statement

`observation.json`:

```json
{
  "schema": "stipulatio.observation.v1",
  "receipt_id": "sha256:5d175f753c68f3effc1e4d342491c20f6b044697fdc611c65d77440361e5cf80",
  "result_digest": "sha256:76b5b6d5878395d65175b3fa934e9d2b856958325ff4d78d5a6b3203c38ac6ad",
  "hash_alg": "sha256",
  "byte_length": 91,
  "representation": "stored",
  "provenance": "observed",
  "observer_kid": "stipulatio-worked-vector-observer-ed25519-02",
  "observer_pubkey": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
  "sig_alg": "Ed25519",
  "sig": "JzVeGCVdwTi0tNUQr6q2WQ-HT4rxwsJocZpSHDGyW8ZLE8Rn8PfF57Vez__3d9Ln7xTdOvgcCltvcZlGZH8rBw"
}
```

### 1. Signing input

The observer signs a domain-separated input:

```text
signing_input = SHA-256("stipulatio/observation-statement/v1" || 0x00 || JCS(statement without sig))
```

Preimage, JCS of the statement without `sig`:

```text
{"byte_length":91,"hash_alg":"sha256","observer_kid":"stipulatio-worked-vector-observer-ed25519-02","observer_pubkey":"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c","provenance":"observed","receipt_id":"sha256:5d175f753c68f3effc1e4d342491c20f6b044697fdc611c65d77440361e5cf80","representation":"stored","result_digest":"sha256:76b5b6d5878395d65175b3fa934e9d2b856958325ff4d78d5a6b3203c38ac6ad","schema":"stipulatio.observation.v1","sig_alg":"Ed25519"}
```

```text
signing_input = sha256:f3d7d4eda86761da4217920954f88121c1612f32fac0b6f9bdff5c12afae753b
```

`sig` is the unpadded base64url Ed25519 signature over those 32 bytes, by the RFC 8032 TEST 2 key.

### 2. Binding to the verdict

The statement's `receipt_id` equals the verdict's `receipt_id`, and its `result_digest` equals the verdict's `result_digest`, which is the SHA-256 of the 91 delivered bytes. `byte_length` is 91.

### 3. Observer

`observer_pubkey` is the TEST 2 key, not the verdict's `verifier_pubkey` (TEST 1). A settler accepts the statement only if it trusts the observer key and holds the statement's cited observation digest. In this vector, the settler's trusted observer list is `expected.json`'s `trusted_observers`, which holds the TEST 2 public key.

### 4. Observation digest

The digest by which the statement is cited is the SHA-256 of the JCS of the complete statement, `sig` included. Preimage:

```text
{"byte_length":91,"hash_alg":"sha256","observer_kid":"stipulatio-worked-vector-observer-ed25519-02","observer_pubkey":"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c","provenance":"observed","receipt_id":"sha256:5d175f753c68f3effc1e4d342491c20f6b044697fdc611c65d77440361e5cf80","representation":"stored","result_digest":"sha256:76b5b6d5878395d65175b3fa934e9d2b856958325ff4d78d5a6b3203c38ac6ad","schema":"stipulatio.observation.v1","sig":"JzVeGCVdwTi0tNUQr6q2WQ-HT4rxwsJocZpSHDGyW8ZLE8Rn8PfF57Vez__3d9Ln7xTdOvgcCltvcZlGZH8rBw","sig_alg":"Ed25519"}
```

```text
observation digest = sha256:844eef8c974d3deb6aa740565d97a9adc720d8adc72ca7f79cf7dfb6a2353fa6
```

## Verify

```sh
python3 -m pip install cryptography
python3 verify.py
```

The script recomputes the verdict's hashes, `receipt_id` and signature, then checks the statement's fields, its signing input and signature, its binding to the verdict, the observer key, `byte_length`, and the observation digest. It also checks that the observation signature does not verify over the verdict-style input without the context string, and that a changed `byte_length` or `representation` breaks the signature. It prints one line per check and exits with 0 only if all pass.

The reference checker can also check the statement:

```sh
cd ../../reference
python3 -m stipulatio verify-observation ../examples/worked-vector-04/observation.json \
  --verdict ../examples/worked-vector-04/verdict.json \
  --input ../examples/worked-vector-04/delivery.json \
  --trusted-observer 3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c \
  --cited-digest sha256:844eef8c974d3deb6aa740565d97a9adc720d8adc72ca7f79cf7dfb6a2353fa6
```

The observer is not the verdict signer, so the cited observation digest is required (verdict format, section 12.5, step 7).
