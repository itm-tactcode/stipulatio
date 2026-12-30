# Reference checker for JSON input (draft)

This directory holds a reference checker for the draft JSON input rules in [spec/check-program.md, section 10](../spec/check-program.md#10-json-input-draft), and an offline runner that applies those rules to AgentKoin's `verify-bundle` fixture archive. It uses only the Python standard library (Python 3.10 or later), including pure-Python Ed25519 (RFC 8032) and JCS (RFC 8785).

CSV input is not handled here. The v0.8 CSV semantics, the conformance vectors and worked vectors 01 and 02 are unchanged.

## Files

| Path | Contents |
| --- | --- |
| `stipulatio/json_checks.py` | JSON loader rules, JSON pointers, JSON equality, the `json.*` checks and result rules. |
| `stipulatio/verdict.py` | Builds and verifies signed Stipulatio verdicts (verdict format v0.8). From v0.9, `build_verdict` takes `delivered`, the delivered bytes the verifier read, and computes `result_digest` from them. |
| `stipulatio/tree.py` | Directory tree hash (verdict format, section 2.1), and a check that bytes are a well-formed tree-hash preimage. |
| `stipulatio/observation.py` | Builds and checks optional signed observation statements kept next to a verdict (verdict format v0.9, section 12). |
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

## Observation statements (v0.9)

An observation statement is an optional signed record kept next to a verdict. It states that an observer read the delivered bytes and computed `result_digest` from them, with the byte length and representation.

```sh
# Sign a statement for an existing verdict. The observer key defaults to the published RFC 8032 TEST 1 key.
python3 -m stipulatio observe --verdict verdict.json --input deliverable.json --out observation.json

# Or write one, signed with the verdict key, while checking:
python3 -m stipulatio check --program program.json --input deliverable.json --contract contract.txt \
  --out verdict.json --observation-out observation.json

# Check a statement against its verdict. --trusted-observer names an observer key other than the verdict signer.
python3 -m stipulatio verify-observation observation.json --verdict verdict.json --input deliverable.json \
  --trusted-observer HEX --cited-digest sha256:...
```

For a directory, pass `--tree DIR` to compute its tree hash, or `--tree-preimage` with the tree-hash preimage, instead of `--input`. A `--tree-preimage` file that is not a well-formed preimage (section 2.1) is rejected. To verify a tree statement, `verify-observation` requires `--tree` or `--tree-preimage`. `python3 -m stipulatio tree-hash DIR` prints the tree hash, or the rejection reason. When no delivery was read, `check --observation-out` writes no statement, because `result_digest` is `null`.

`build_verdict` computes `result_digest` from `delivered`, the bytes the verifier read. Passing only `result_digest` is refused unless the caller also passes `digest_from_caller=True`. That path signs a digest the caller supplies, which the signing verifier must not do (verdict format, section 2.2). It is deprecated, emits a `DeprecationWarning`, and is kept only for existing callers. If `delivered` and `result_digest` are both given, they must agree.

When the observer is not the verdict signer, `verify-observation` needs `--cited-digest` with the observation digest cited in the settler's deal record (verdict format, section 12.5, step 7).

When no delivery was read, `check --observation-out PATH` removes an existing file at `PATH`, so that an earlier statement is not left next to a verdict whose `result_digest` is `null`. `check` refuses to run if `--out` and `--observation-out` name the same file.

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

## Missing delivery (v0.9)

A missing delivery is declared by the party running the check. It is never inferred from a path that does not exist or cannot be read.

- `check` needs either `--input FILE` or `--missing`. With `--missing` it signs FAIL / `OUTPUT_ABSENT` with `result_digest` `null`.
- If `--input` names a path that does not exist, a dangling symlink, or a file that cannot be read, `check` prints one error line, exits with 2, and writes no verdict or observation statement. The same holds when neither `--input` nor `--missing` is given, and when both are given.
- In the library, pass `delivered=verdict.MISSING` to `build_verdict` to declare a missing delivery. `delivered=None` raises `TypeError`, so a failed read that returns `None` cannot be signed as a missing delivery by accident.

## Directory tree hash (v0.9)

`stipulatio.tree.tree_preimage(dir)` returns the preimage and `tree_hash(dir)` the `"sha256:"` digest. Both raise `TreeError`, whose `reason` is the rejection reason, when the directory breaks the rules in verdict format section 2.1. `preimage_problem(bytes)` checks that bytes are a well-formed preimage. The conformance cases are in [`conformance/tree-hash/`](../conformance/tree-hash/).

Hidden entries, `__pycache__` and `__MACOSX` are not covered by the tree hash, so changing them does not change `result_digest`. Do not put deliverable content there. These entries are still examined, and a symbolic link or another non-regular file inside them rejects the tree. The tree is read through directory file descriptors without following symbolic links; on a platform without `O_NOFOLLOW` and `O_DIRECTORY`, hashing a directory fails with an `unsupported_platform` error.
