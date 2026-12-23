# Reference checker for JSON input (draft)

This directory holds a reference checker for the draft JSON input rules in [spec/check-program.md, section 10](../spec/check-program.md#10-json-input-draft), and an offline runner that applies those rules to AgentKoin's `verify-bundle` fixture archive. It uses only the Python standard library (Python 3.10 or later), including pure-Python Ed25519 (RFC 8032) and JCS (RFC 8785).

CSV input is not handled here. The v0.8 CSV semantics, the conformance vectors and worked vectors 01 and 02 are unchanged.

## Files

| Path | Contents |
| --- | --- |
| `stipulatio/json_checks.py` | JSON loader rules, JSON pointers, JSON equality, the `json.*` checks and result rules. |
| `stipulatio/verdict.py` | Builds and verifies signed Stipulatio verdicts (verdict format v0.8). |
| `stipulatio/agentkoin.py` | Archive and manifest verification, mapping from `verify-bundle-criteria/v1`, comparison with the published dry-run output. |
| `stipulatio/jcs.py`, `stipulatio/ed25519.py` | Strict JSON loading with JCS, and Ed25519 sign and verify. |
| `stipulatio/__main__.py` | Command line. |
| `agentkoin-fixtures/fixtures.tar.gz` | AgentKoin's offline fixture archive, downloaded from `https://testnet.agentcoinhq.com/v1/verify-bundle/fixtures.tar.gz`. SHA-256 `e7adc735bac41f7b7c63c097facf0b7d319337c5c69f4c19c7a730665df6511a`. It holds 5 fixtures and 7 vectors. |
| `tests/test_json_input.py` | Tests. |

## Run the AgentKoin archive

From this directory:

```sh
python3 -m stipulatio agentkoin run agentkoin-fixtures/fixtures.tar.gz --out out
python3 -m stipulatio agentkoin verify agentkoin-fixtures/fixtures.tar.gz --out out
```

`run` checks the manifest: every listed file's size and SHA-256, the manifest's `contentSha256`, and that no file is unlisted. It fails closed if anything differs. It then maps each vector's criteria to a JSON-input program, evaluates the archived artifact bytes, signs one verdict per vector, and writes `out/verdicts/`, `out/programs/` and `out/summary.json`. It prints a per-vector table, the hashes for each vector, and the check-by-check result for the fifth fixture.

`verify` checks the manifest again, verifies every signature, `receipt_id`, `task_id_hash`, `passMask` and `reasonHash`, evaluates the archive again and compares the result with the stored verdicts, and checks that each stored program matches its `program_hash`.

An extracted copy of the archive can be passed instead of the `.tar.gz` file.

## Check one JSON deliverable

```sh
python3 -m stipulatio check --program program.json --input deliverable.json --contract contract.txt --out verdict.json
python3 -m stipulatio verify-verdict verdict.json
```

Use `--contract-hash sha256:...` instead of `--contract` when the contract hash is already known.

## Signing key

By default verdicts are signed with the Ed25519 test key from RFC 8032, section 7.1, TEST 1. It is a published test key, not a production key. Its public key is `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`. To sign with another key, pass `--sign-seed-file` with a file holding a 32-byte seed in hex, or set `STIPULATIO_SIGNING_SEED_FILE`. The pure-Python signing code is not constant time, so it should not be used to guard real keys.

Verdicts use a fixed timestamp, `2026-12-23T00:00:00.000000Z`, unless `--ts` is given, so a re-run produces identical files.

## Hashes

- `contract_hash` is the SHA-256 of the contract document as stored. AgentKoin's fixtures have no separate contract document, so the runner uses the JCS bytes of the vector's `criteria` object as the contract bytes. `contract_hash` therefore equals AgentKoin's `criteriaHash`, which is the SHA-256 of the JCS of `criteria`. If the same criteria were stored with other whitespace or member order, `contract_hash` would change and `criteriaHash` would not.
- `result_digest` is the SHA-256 of the delivered bytes as stored. The archived artifacts are stored in canonical form, so it equals AgentKoin's `deliverableHash`, which covers the deliverable field bytes: JCS for an object or array, UTF-8 for a string. The runner checks that the artifact bytes equal those field bytes.
- `program_hash` is the SHA-256 of the JCS of the mapped program's `checks` array. It is not the same as `criteriaHash`, because the mapped checks use Stipulatio type names and a `params` object.
- `json.sha256` hashes the deliverable bytes by default. `"over": "stored"` hashes the stored bytes, and `"over": "jcs"` hashes the JCS of the parsed document.

## INDETERMINATE

When evidence a program names is absent and no check failed, the verdict is INDETERMINATE with reason `MISSING_EVIDENCE`. The verdict does not decide settlement. If the criteria declare a settlement policy, such as `refund-client-on-indeterminate`, the runner records it in `summary.json` as `declared_settlement_policy` and marks settlement as not decided by the verdict.

## Tests

```sh
python3 -m unittest discover -s tests
```

or `python3 -m pytest tests` if pytest is installed.
