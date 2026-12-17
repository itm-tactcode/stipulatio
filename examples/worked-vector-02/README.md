# Worked vector 02: x402 binding

A complete example of a Stipulatio v0.8 signed verdict for a deal paid through an x402 `auth-capture` hold with the #4324 `outside-verdict` extension. It uses the same check program as [worked vector 01](../worked-vector-01/), on a delivery where every check passes, and it populates `termsHash` and `paymentInfoHash` as defined in [verdict-format.md, section 11](../../spec/verdict-format.md#11-x402-binding-v08).

The verdict is **PASS / `SPEC_MATCH`**, `passMask` 31 (`0b11111`), and `payoutBps` 10000, which is entry 5 of the terms' payout table `[0, 2000, 4000, 6000, 8000, 10000]`.

All addresses are test values on Base Sepolia (chain 84532). The operator is the AgentKoin arbiter v0.3 and the escrow is the `AuthCaptureEscrow` used in the 2026-12-03 #4324 bundle. Payer, receiver, submitter and evaluator are placeholders, nothing is funded, and no EVM key is involved.

## Files

| File | Contents |
| --- | --- |
| `delivery.csv` | The delivered bytes. It is worked vector 01's delivery with data row 2's `low` changed from 103.00 to 102.00, so every check passes. |
| `program.json` | The pinned check program, identical to worked vector 01's. |
| `contract.txt` | The contract document, 2655 bytes. Its SHA-256 is `contract_hash`, which is also the terms' `criteriaHash`. |
| `schedule.json` | The payout schedule, 439 bytes of JCS with no trailing newline. Its SHA-256 is the terms' `scheduleHash`. |
| `terms.json` | The terms profile, the terms struct and the `termsHash` the offer states. |
| `salt-nonce.txt` | The client's 32-byte `saltNonce`, as hex. It is `SHA-256("stipulatio worked vector 02 saltNonce")`, so anyone can regenerate it. |
| `payment-info.json` | The chain id, the escrow address and the `PaymentInfo` struct, including the committed `salt`. |
| `expected.json` | The expected values below. |
| `verdict.json` | The signed verdict, with the `_ext.tactcode.x402` member. |
| `verify.py` | Standalone verifier: Python 3.9+ standard library plus `cryptography`. keccak256 is vendored in the file as pure Python; it needs no other package. It checks this one vector only, against the files here; it is not a general verifier for other verdicts. |

## Expected values

| Value | Expected |
| --- | --- |
| `verdict` / `reason_code` | `PASS` / `SPEC_MATCH` |
| `result_digest` | `sha256:dd7f266e001a7837a018b09f84e76cbb8084d782af58da2539ed0d913d160468` |
| `program_hash` | `sha256:3a1ceb5082bf5d1ae396ac5f7bfc580c6481b273fc9086fd1d465553cc608bf7` |
| `contract_hash` | `sha256:8fcc04f743cdeb48bd0380121f035d45d5c553a7edcb6126a9e3a3b44cff6408` |
| `scheduleHash` | `0x86889842186f8b2b260890aae769ea02bfe824c5d2701eeed83a9591d4884a75` |
| `termsHash` | `0xdb1a06c849e4fc9f37b5c1c2a792a84529b1b0311b06a5f6a0abe9fbef9bb642` |
| `saltNonce` | `0xe06b504a62c019dffd87bb926d1919fe0ba388a08c3c759113d597eb9b532843` |
| `paymentInfo.salt` | `92815732960216977270931440048587602220184285575342719250322819630206082814802` |
| `paymentInfoHash` | `0x5bf8b19c431bd9baabdb550c928519de9f4afc7da55de8820d133c6cdc3813b2` |
| `passMask` | `31` (`0b11111`) |
| `reasonHash` | `0x2c389e3bccfd7b2ed48d393006047bd144a65b42a77d94f5eee140dc48b912d8` |
| `payoutBps` | `10000` |
| `task_id_hash` | `sha256:6692a0ff5699b660d2c16611ad51edccff0e681dccbdedc490ded5132a523d00` |
| `receipt_id` | `sha256:4e2c6f95c11cf74903d21faf3381277e5f4abdd3c922c5aad656659da007baf3` |
| `verifier_pubkey` | `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` |

## Step by step

Steps 1, 2 and 4 of worked vector 01 apply unchanged: `result_digest` is the SHA-256 of `delivery.csv`, `program_hash` is the SHA-256 of the JCS of the `checks` array, and `passMask` and `reasonHash` come from the check rows. `contract_hash` is the SHA-256 of `contract.txt` exactly as stored. The check rows, JCS:

```text
[{"id":"c1","index":0,"passed":true,"type":"dataset.schema"},{"id":"c2","index":1,"passed":true,"type":"dataset.row_count"},{"id":"c3","index":2,"passed":true,"type":"dataset.null_rate"},{"id":"c4","index":3,"passed":true,"type":"dataset.row_rules"},{"id":"c5","index":4,"passed":true,"type":"dataset.sequence_rules"}]
```

### 1. `keccak256` and ABI encoding

`keccak256` is Keccak-256 with the original padding, as in Solidity (not NIST SHA3-256). Every field here is a static ABI type, so `abi.encode(a, b, ...)` is the concatenation of one 32-byte word per value: an address is left-padded with 12 zero bytes, a `bytes32` is used as is, and an unsigned integer is big-endian. `verify.py` first checks its own keccak256 and encoding against `keccak256("")` and the three values published in the 2026-12-03 bundle on #4324.

### 2. `scheduleHash` and `bpsTable`

`scheduleHash = "0x" + hex(SHA-256(schedule.json bytes))`:

```text
{"asset":"0x036CbD53842c5426634e7929541eC2318f3dCF7e","bps_by_pass_count":[0,2000,4000,6000,8000,10000],"count_rule":"pass count = number of rows in _ext.tactcode.checks with passed = true","network":"eip155:84532","onchain":{"bpsTable":"0x27101f4017700fa007d00000","requiredTotal":5},"operator":"0xeBF71A9B9084E40935BA73EB3fdEdc6CEf2f67d5","pass_mask":"bit k (value 2^k) is set iff check k passed","schema":"stipulatio.payout-schedule/1"}
```

`bpsTable` packs entry k (the payout when k checks pass) into bits 16k to 16k+15 of a `uint256`. `[0, 2000, 4000, 6000, 8000, 10000]` packs to `0x27101f4017700fa007d00000`.

### 3. `termsHash`

Profile `agentkoin-arbiter-0.3`:

```text
TERMS_TYPEHASH = keccak256("AgentKoinTerms(address evaluator,bytes32 criteriaHash,bytes32 scheduleHash,uint8 requiredTotal,uint256 bpsTable,uint48 submitBy,uint32 evalWindow,address submitter)")
               = 0x8b1eaa5ae5d3eb6c995dcc79a0cf4244003358020d8a691f033b780ae1507cd4
termsHash      = keccak256(abi.encode(TERMS_TYPEHASH, evaluator, criteriaHash, scheduleHash,
                                      requiredTotal, bpsTable, submitBy, evalWindow, submitter))
```

Terms (`criteriaHash` is `"0x"` + the hex digits of `contract_hash`):

```json
{
  "evaluator": "0x4444444444444444444444444444444444444444",
  "criteriaHash": "0x8fcc04f743cdeb48bd0380121f035d45d5c553a7edcb6126a9e3a3b44cff6408",
  "scheduleHash": "0x86889842186f8b2b260890aae769ea02bfe824c5d2701eeed83a9591d4884a75",
  "requiredTotal": 5,
  "bpsTable": "0x27101f4017700fa007d00000",
  "submitBy": 1798761600,
  "evalWindow": 21600,
  "submitter": "0x3333333333333333333333333333333333333333"
}
```

Preimage, `abi.encode(...)` as hex (9 words, 288 bytes):

```text
8b1eaa5ae5d3eb6c995dcc79a0cf4244003358020d8a691f033b780ae1507cd4
0000000000000000000000004444444444444444444444444444444444444444
8fcc04f743cdeb48bd0380121f035d45d5c553a7edcb6126a9e3a3b44cff6408
86889842186f8b2b260890aae769ea02bfe824c5d2701eeed83a9591d4884a75
0000000000000000000000000000000000000000000000000000000000000005
000000000000000000000000000000000000000027101f4017700fa007d00000
000000000000000000000000000000000000000000000000000000006b36ec80
0000000000000000000000000000000000000000000000000000000000005460
0000000000000000000000003333333333333333333333333333333333333333
```

```text
termsHash = 0xdb1a06c849e4fc9f37b5c1c2a792a84529b1b0311b06a5f6a0abe9fbef9bb642
```

### 4. The `salt-commit-v1` salt

```text
SALT_TYPEHASH    = keccak256("AgentKoinTermsSalt(bytes32 termsHash,uint256 saltNonce)")
                 = 0xb4608ec125169501298305d6a6508051f2d307b371f700d58fe7c68a4b2102c0
PaymentInfo.salt = uint256(keccak256(abi.encode(SALT_TYPEHASH, termsHash, saltNonce)))
```

Preimage, as hex (3 words):

```text
b4608ec125169501298305d6a6508051f2d307b371f700d58fe7c68a4b2102c0
db1a06c849e4fc9f37b5c1c2a792a84529b1b0311b06a5f6a0abe9fbef9bb642
e06b504a62c019dffd87bb926d1919fe0ba388a08c3c759113d597eb9b532843
```

```text
salt = 92815732960216977270931440048587602220184285575342719250322819630206082814802
```

This is the `salt` in `payment-info.json`. Because the client's ERC-3009 or Permit2 signature commits to `PaymentInfo`, including `salt`, it commits to these terms.

### 5. `paymentInfoHash`

`AuthCaptureEscrow.getHash(paymentInfo)`, from base/commerce-payments:

```text
PAYMENT_INFO_TYPEHASH = keccak256("PaymentInfo(address operator,address payer,address receiver,address token,uint120 maxAmount,uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,uint16 maxFeeBps,address feeReceiver,uint256 salt)")
                      = 0xae68ac7ce30c86ece8196b61a7c486d8f0061f575037fbd34e7fe4e2820c6591
inner           = keccak256(abi.encode(PAYMENT_INFO_TYPEHASH, operator, payer, receiver, token, maxAmount,
                                       preApprovalExpiry, authorizationExpiry, refundExpiry,
                                       minFeeBps, maxFeeBps, feeReceiver, salt))
                = 0x64bf745d2bc9b6213a49b3a3f6e18d96e1278e7cb77c2cdc30813f693aa99088
paymentInfoHash = keccak256(abi.encode(chainId, escrow, inner))
```

With `chainId` 84532 and `escrow` `0xf96815976523E00e65Be8f34cA5e64b4f41EB19c`:

```text
paymentInfoHash = 0x5bf8b19c431bd9baabdb550c928519de9f4afc7da55de8820d133c6cdc3813b2
```

### 6. `payoutBps`

`requiredTotal` is 5, the number of checks in the program. In this vector the five rows are exactly those five checks, so counting passed rows gives the same number. All five passed, so `popcount(passMask)` is 5 and `payoutBps` is entry 5 of the table, 10000.

### 7. `task_id_hash`, with the `x402` member

The v0.8 preimage is the eight v0.7 members plus `x402`, the object stored in `_ext.tactcode.x402`. Its keys are `binding`, `terms_profile`, `terms`, `saltNonce`, `paymentInfo`, `chainId` and `escrow`. Preimage, JCS:

```text
{"checks":[{"id":"c1","index":0,"passed":true,"type":"dataset.schema"},{"id":"c2","index":1,"passed":true,"type":"dataset.row_count"},{"id":"c3","index":2,"passed":true,"type":"dataset.null_rate"},{"id":"c4","index":3,"passed":true,"type":"dataset.row_rules"},{"id":"c5","index":4,"passed":true,"type":"dataset.sequence_rules"}],"contract_hash":"sha256:8fcc04f743cdeb48bd0380121f035d45d5c553a7edcb6126a9e3a3b44cff6408","limits_declared":{"cpu_ms":null,"input_bytes":20971520,"memory_bytes":null},"outside_verdict":{"deliverableHash":"0xdd7f266e001a7837a018b09f84e76cbb8084d782af58da2539ed0d913d160468","passMask":31,"paymentInfoHash":"0x5bf8b19c431bd9baabdb550c928519de9f4afc7da55de8820d133c6cdc3813b2","payoutBps":10000,"reasonHash":"0x2c389e3bccfd7b2ed48d393006047bd144a65b42a77d94f5eee140dc48b912d8","resultDigest":"0xdd7f266e001a7837a018b09f84e76cbb8084d782af58da2539ed0d913d160468","termsHash":"0xdb1a06c849e4fc9f37b5c1c2a792a84529b1b0311b06a5f6a0abe9fbef9bb642"},"program_hash":"sha256:3a1ceb5082bf5d1ae396ac5f7bfc580c6481b273fc9086fd1d465553cc608bf7","result_digest":"sha256:dd7f266e001a7837a018b09f84e76cbb8084d782af58da2539ed0d913d160468","runtime":{"library_sha256":"sha256:c277b628cb6e1daed699134f785d16cf9f85fd95e2eb20c9621e75580e63bf39","name":"tactcode-rules","version":"1.0.0"},"tier":"cheap","x402":{"binding":"salt-commit-v1","chainId":84532,"escrow":"0xf96815976523E00e65Be8f34cA5e64b4f41EB19c","paymentInfo":{"authorizationExpiry":1799000000,"feeReceiver":"0x0000000000000000000000000000000000000000","maxAmount":"1000000","maxFeeBps":0,"minFeeBps":0,"operator":"0xeBF71A9B9084E40935BA73EB3fdEdc6CEf2f67d5","payer":"0x1111111111111111111111111111111111111111","preApprovalExpiry":1798000000,"receiver":"0x2222222222222222222222222222222222222222","refundExpiry":1799000000,"salt":"92815732960216977270931440048587602220184285575342719250322819630206082814802","token":"0x036CbD53842c5426634e7929541eC2318f3dCF7e"},"saltNonce":"0xe06b504a62c019dffd87bb926d1919fe0ba388a08c3c759113d597eb9b532843","terms":{"bpsTable":"0x27101f4017700fa007d00000","criteriaHash":"0x8fcc04f743cdeb48bd0380121f035d45d5c553a7edcb6126a9e3a3b44cff6408","evalWindow":21600,"evaluator":"0x4444444444444444444444444444444444444444","requiredTotal":5,"scheduleHash":"0x86889842186f8b2b260890aae769ea02bfe824c5d2701eeed83a9591d4884a75","submitBy":1798761600,"submitter":"0x3333333333333333333333333333333333333333"},"terms_profile":"agentkoin-arbiter-0.3"}}
```

```text
task_id_hash = sha256:6692a0ff5699b660d2c16611ad51edccff0e681dccbdedc490ded5132a523d00
```

### 8. `receipt_id` and the signature

JCS of the six-field core:

```text
{"confidence":1,"reason_code":"SPEC_MATCH","task_id_hash":"sha256:6692a0ff5699b660d2c16611ad51edccff0e681dccbdedc490ded5132a523d00","ts":"2026-12-17T12:00:00.000000Z","verdict":"PASS","verifier_kid":"stipulatio-worked-vector-ed25519-01"}
```

```text
receipt_id = sha256:4e2c6f95c11cf74903d21faf3381277e5f4abdd3c922c5aad656659da007baf3
sig        = ygLS4-c-mynfxfhbPjulrQNS7OJDS0N2Nsi5t2x5wUr3yo9f23X-q7y0bFWew_X4gWR3TUMWJVsE1HdfN1KfCQ
```

`sig` is the unpadded base64url Ed25519 signature over the raw 32-byte SHA-256 of the core. The key is the RFC 8032, section 7.1, TEST 1 test key, as in worked vector 01.

## Verify

```sh
python3 -m pip install cryptography
python3 verify.py
```

The script recomputes `program_hash`, `result_digest`, `contract_hash` (and checks that the contract pins the same checks), `passMask`, `reasonHash`, the verdict, `scheduleHash`, `termsHash`, the salt, `paymentInfoHash`, `payoutBps` from the table, `task_id_hash` and `receipt_id`. It checks that the verdict's `x402` member is exactly the input files and verifies the signature. It prints one line per check and exits with 0 only if all pass. It does not re-run the check program.

The keccak256 and ABI values were also cross-checked with `eth-abi` 6.0.0 and `eth-hash` 0.8.0 (pycryptodome backend), which give the same `termsHash`, salt and `paymentInfoHash` for this vector and for the 2026-12-03 bundle.
