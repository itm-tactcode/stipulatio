# Worked example: from dispute to payout

This example follows one job from the seller's delivery to the final payout. The automated check returns **INDETERMINATE / `MISSING_EVIDENCE`** because the delivery contains a summary but not the attestation the check program asks for. The buyer disputes the result, and an arbitrator splits the 100 mock credits in escrow, giving 60 to the seller and 40 to the buyer.

Botzaar is the marketplace that produced these files. It is a mock-credit sandbox, and no real money moved.

The program and the signed verdict follow the Stipulatio specification. The decision, resolution and settlement receipt are marketplace-level records outside the Stipulatio specification. They show one way a marketplace can carry a verdict through to payout, following the chain of signed records described in [x402 #4324](https://github.com/x402-foundation/x402/issues/4324#issuecomment-8237877177).

**All keys in this example are deterministic, test-only keys published here. They must never be trusted.**

## Files

| File | Contents |
| --- | --- |
| `delivered.json` | The delivered bytes, 53 bytes in total, including the trailing newline. |
| `program.json` | The check program. It requires `/summary` and asks for evidence at `/attestation/tx_hash`. |
| `verdict.json` | The signed Stipulatio verdict, INDETERMINATE with reason `MISSING_EVIDENCE`. |
| `dispute.json` | The buyer's dispute, naming the job, both parties, the escrowed amount and the disputed verdict. This file is not signed. |
| `decision.json` | The arbitrator's signed decision statement (`botzaar.arbitration_decision.v2`). |
| `resolution.json` | Botzaar's signed resolution record (`botzaar.dispute_resolution.v4`), which embeds a copy of the decision. |
| `settlement-receipt.json` | Botzaar's signed receipt for the payout from escrow (`botzaar.settlement_receipt.v2`). |
| `public-keys.json` | The Ed25519 public keys of Botzaar and of the arbitrator. |
| `verify_standalone.py` | Verifies every signed record and every link offline, using only this repository's `reference/` package. |

## The chain

1. The verdict records the SHA-256 of `delivered.json`, exactly as stored, in `_ext.tactcode.result_digest`. Its `_ext.tactcode.program_hash` is the SHA-256 of the canonical JSON of the `checks` array in `program.json`. Botzaar signs the verdict, whose identifier is `receipt_id`.
2. The dispute's `original_receipt_id` names that `receipt_id`, and its `job_id` names the disputed job. Because the verdict is INDETERMINATE, it does not release the escrow.
3. The arbitrator signs `decision.json`. The decision names the same `job_id`, the original verdict in `original_receipt_id`, the delivery hash in `deliverable_digest`, and the split. It has its own identifier, `decision_id`.
4. Botzaar signs `resolution.json`, which cites the decision with `decision_id` and `decision_digest`. It also embeds the complete decision in `arbitrator_decision` and repeats the job, verdict, delivery hash and split. The resolution has its own identifier, `resolution_id`.
5. Botzaar signs `settlement-receipt.json`, which cites the resolution with `executes_id` and `executes_digest`. The receipt records the two parties and the amounts each received, with no fee.

## Expected values

| Value | Expected |
| --- | --- |
| Delivery hash | `sha256:b308960b9ffb9d8fbbaae3c6844da2c2fb11de6ea3ceb14be5d1943781b5e407` |
| Verdict `receipt_id` | `sha256:482197e9b0e15346cfd864d551a75821ef4cc9b3d77c68192cb280f0473fdf81` |
| `decision_id` | `dec_2e1f9983b06bf5c1` |
| `decision_digest` | `sha256:4e2e01d887132b3bacf8762d24be1a50f0d292971a6b6b257e02dbbb8026b676` |
| `resolution_id` | `res_fcd2b725dc11f50f` |
| `executes_digest` of the receipt | `sha256:2aa62db2bb7b6709bdfca67c6c4f56b8748b8bed36e315b5f75aeb7b39f399b1` |
| Receipt `settlement_id` | `stl_d8dcbfc39f4b4e1b` |

## Digests and signatures of the marketplace records

Each citation digest is the SHA-256 of the RFC 8785 canonical JSON (JCS) of the complete cited record, including its signature. It is written as `sha256:` followed by lowercase hex.

The decision, resolution and settlement receipt are each signed with Ed25519 over a domain-separated input:

```text
signing_input = SHA-256(context || 0x00 || JCS(record without signature))
```

| Record | Context |
| --- | --- |
| `decision.json` | `botzaar/arbitration-decision/v1` |
| `resolution.json` | `botzaar/dispute-resolution/v3` |
| `settlement-receipt.json` | `botzaar/settlement-receipt/v1` |

The verdict itself is signed as described in the [verdict format](../../spec/verdict-format.md).

## Verify

You need Python 3.10 or later. Clone the repository and run the verifier from its root:

```sh
git clone https://github.com/itm-tactcode/stipulatio.git
cd stipulatio
PYTHONPATH=reference python3 examples/dispute-to-payout/verify_standalone.py
```

The output is:

```text
ok   pinned Botzaar key is a canonical, non-small-order Ed25519 key
ok   pinned arbitrator key is a canonical, non-small-order Ed25519 key
ok   program matches the verdict: sha256:5629d7d62278e7cc8e3a6619ffacf37b964b1ff556f3dce556e9aba38c3e4ef1
ok   running the program reproduces the verdict
ok   delivery hash matches the verdict: sha256:b308960b9ffb9d8fbbaae3c6844da2c2fb11de6ea3ceb14be5d1943781b5e407
ok   verdict signature verifies under the pinned Botzaar key
ok   verdict is INDETERMINATE: INDETERMINATE
ok   dispute names the verdict receipt_id: sha256:482197e9b0e15346cfd864d551a75821ef4cc9b3d77c68192cb280f0473fdf81
ok   dispute names the same job: job_2c31c096cbae
ok   decision statement verifies under the pinned arbitrator key
ok   decision names the job
ok   decision names the original verdict receipt_id
ok   decision names the delivery hash
ok   decision carries the split: {"buyer_amount": 40, "seller_amount": 60, "seller_bps": 6000, "unit": "mock_credit"}
ok   resolution verifies under the pinned Botzaar key and pinned arbitrator
ok   resolution cites the decision by id: dec_2e1f9983b06bf5c1
ok   resolution cites the decision by digest: sha256:4e2e01d887132b3bacf8762d24be1a50f0d292971a6b6b257e02dbbb8026b676
ok   resolution names the verdict receipt_id
ok   resolution split matches the decision split
ok   resolution amounts equal the disputed escrow
ok   settlement receipt verifies
ok   receipt cites the resolution by id: res_fcd2b725dc11f50f
ok   receipt cites the resolution by digest: sha256:2aa62db2bb7b6709bdfca67c6c4f56b8748b8bed36e315b5f75aeb7b39f399b1
ok   receipt amounts match the resolution: seller 60, buyer 40 mock_credit
ok   receipt job matches the dispute
ok   receipt parties match the dispute
ok   receipt escrow equals the disputed reward
ok   pinned arbitrator key differs from the pinned Botzaar key
chain verified
```

The script exits with 0 when every check passes. If a check fails, it prints `FAIL` and exits with 1. It accepts only the schema versions listed above and always uses the public keys in `public-keys.json`.

## Test keys

Each Ed25519 private key is the SHA-256 of a UTF-8 string:

| Key | String hashed to make the seed | Public key |
| --- | --- | --- |
| Botzaar | `botzaar worked example test key: botzaar server` | `e2c7faa2e2b79b900c5892570bcbc3711e384072f216628813c7ca4a58992c19` |
| Arbitrator | `botzaar worked example test key: arbitrator` | `854558d78549454d80616f01188daa97d530fbdd6a30e4c6effadea63744b400` |

A successful run shows only that these example files are consistent and signed by these published test keys. For a real transaction, get the marketplace and arbitrator public keys from a source you trust.
