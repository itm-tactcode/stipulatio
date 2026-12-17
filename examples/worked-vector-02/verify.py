#!/usr/bin/env python3
"""Standalone verifier for Stipulatio worked vector 02 (x402 binding, spec v0.8).

Recomputes, from the files in this directory: contract_hash, program_hash,
result_digest, the check projection, scheduleHash, termsHash, the
salt-commit-v1 salt, paymentInfoHash (AuthCaptureEscrow.getHash), payoutBps
from the terms' payout table, task_id_hash with the x402 member, receipt_id,
and the Ed25519 signature. It does not re-run the check program.

keccak256 is vendored below (pure Python, Keccak-f[1600] with the original
0x01 padding that Solidity uses; this is not NIST SHA3-256). It is
self-tested against keccak256("") and the values published in the
2026-12-03 bundle on x402 issue #4324.

Requires Python 3.9+ and the `cryptography` package:
    python3 -m pip install cryptography
    python3 verify.py
Exit status 0 if every check passes, 1 otherwise.
This script checks this one vector only. It compares against the files and
expected values in this directory, and it is not a general verifier for
other Stipulatio verdicts.
"""
import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
TEST1_PUBLIC_KEY = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
CORE_FIELDS = ["task_id_hash", "verdict", "confidence", "reason_code", "ts", "verifier_kid"]
PREIMAGE_FIELDS = ["checks", "contract_hash", "limits_declared", "outside_verdict",
                   "program_hash", "result_digest", "runtime", "tier"]

results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (("  " + detail) if detail else ""))


def jcs(value):
    """RFC 8785 canonical JSON for the value types used in this vector.

    Object keys are sorted by UTF-16 code units (the same as code-point order
    for the ASCII keys used here). No insignificant whitespace. Strings are
    emitted as UTF-8 with JSON escaping. Integers are written in full.
    Floats are rejected, because none appear in this vector.
    """
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise ValueError("floats are not used in this vector")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(jcs(k) + ":" + jcs(value[k]) for k in keys) + "}"
    raise TypeError(type(value))


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def contract_terms(text):
    """The contract document is: header, "\n---\n", prose, "\n---\n", JSON terms, "\n"."""
    parts = text.split("\n---\n")
    if len(parts) != 3 or not parts[0].startswith("stipulatio ricardian contract\n"):
        raise ValueError("not a contract document in canonical form")
    return json.loads(parts[2])


# ---- keccak256 (vendored, pure Python) ----
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_M = (1 << 64) - 1


def _f1600(a: list[list[int]]) -> None:
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & _M) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                r = _ROT[x][y]
                v = a[x][y]
                b[y][(2 * x + 3 * y) % 5] = ((v << r) | (v >> (64 - r))) & _M if r else v
        for x in range(5):
            for y in range(5):
                a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        a[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Keccak-256 with the original 0x01 padding (Ethereum's keccak256)."""
    rate = 136
    msg = bytearray(data)
    msg.append(0x01)
    while len(msg) % rate:
        msg.append(0)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        _f1600(a)
    out = b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out



# ---- ABI encoding: every field here is a static 32-byte word ----
TERMS_TYPE = ("AgentKoinTerms(address evaluator,bytes32 criteriaHash,bytes32 scheduleHash,"
              "uint8 requiredTotal,uint256 bpsTable,uint48 submitBy,uint32 evalWindow,address submitter)")
TERMS_FIELDS = ["evaluator:address", "criteriaHash:bytes32", "scheduleHash:bytes32", "requiredTotal:uint8",
                "bpsTable:uint256", "submitBy:uint48", "evalWindow:uint32", "submitter:address"]
SALT_TYPE = "AgentKoinTermsSalt(bytes32 termsHash,uint256 saltNonce)"
PAYMENT_INFO_TYPE = ("PaymentInfo(address operator,address payer,address receiver,address token,uint120 maxAmount,"
                     "uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,"
                     "uint16 maxFeeBps,address feeReceiver,uint256 salt)")
PAYMENT_INFO_FIELDS = ["operator:address", "payer:address", "receiver:address", "token:address",
                       "maxAmount:uint120", "preApprovalExpiry:uint48", "authorizationExpiry:uint48",
                       "refundExpiry:uint48", "minFeeBps:uint16", "maxFeeBps:uint16", "feeReceiver:address",
                       "salt:uint256"]


def to_int(value):
    if isinstance(value, int):
        return value
    return int(value, 16) if value.startswith("0x") else int(value)


def word(kind, value):
    if kind == "address":
        raw = bytes.fromhex(value[2:])
        assert len(raw) == 20
        return bytes(12) + raw
    if kind == "bytes32":
        raw = bytes.fromhex(value[2:])
        assert len(raw) == 32
        return raw
    bits = int(kind[4:])
    n = to_int(value)
    assert 0 <= n < 1 << bits, kind
    return n.to_bytes(32, "big")


def encode(obj, fields):
    assert set(obj) == {f.split(":")[0] for f in fields}
    return b"".join(word(f.split(":")[1], obj[f.split(":")[0]]) for f in fields)


def terms_hash(terms):
    return "0x" + keccak256(keccak256(TERMS_TYPE.encode()) + encode(terms, TERMS_FIELDS)).hex()


def salt_commit_v1(th, nonce):
    return int.from_bytes(keccak256(keccak256(SALT_TYPE.encode()) + word("bytes32", th) + word("uint256", nonce)), "big")


def payment_info_hash(info, chain_id, escrow):
    inner = keccak256(keccak256(PAYMENT_INFO_TYPE.encode()) + encode(info, PAYMENT_INFO_FIELDS))
    return "0x" + keccak256(word("uint256", chain_id) + word("address", escrow) + inner).hex()


def self_test():
    """keccak256("") and the 2026-12-03 #4324 bundle (AgentKoin arbiter v0.3, Base Sepolia)."""
    if keccak256(b"").hex() != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470":
        return False
    terms = {"evaluator": "0xDE5D0169eA11Ca16AE1D1Eb83fd4da03B06ce1A1",
             "criteriaHash": "0x7d8c12562de007ddb6b631031b22719aa45d560fb14f3ada92b4b15d0844d49d",
             "scheduleHash": "0xcb73b3d5654fa9a51e4416b7419c827f17527dd8b3e666e73c51281311e700b3",
             "requiredTotal": 4, "bpsTable": "0x27101d4c138809c40000", "submitBy": 1798761600,
             "evalWindow": 21600, "submitter": "0x3333333333333333333333333333333333333333"}
    th = terms_hash(terms)
    salt = salt_commit_v1(th, 1)
    info = {"operator": "0xeBF71A9B9084E40935BA73EB3fdEdc6CEf2f67d5",
            "payer": "0x1111111111111111111111111111111111111111",
            "receiver": "0x2222222222222222222222222222222222222222",
            "token": "0x036CbD53842c5426634e7929541eC2318f3dCF7e", "maxAmount": 1000000,
            "preApprovalExpiry": 1798000000, "authorizationExpiry": 1799000000, "refundExpiry": 1799000000,
            "minFeeBps": 0, "maxFeeBps": 0, "feeReceiver": "0x" + "0" * 40, "salt": salt}
    return (th == "0x3ffc8e050d6441fefeff81345d905ca053dcbda4b421819c320a6e1905348afd"
            and salt == 11374036084395689375848876941091440242918076003754808227836687264571766262984
            and payment_info_hash(info, 84532, "0xf96815976523E00e65Be8f34cA5e64b4f41EB19c")
            == "0x6327c7ea779507a69b4b157784ccffd7482a333cb279214f9d3737ebe18414ee")


def main():
    program = json.loads((HERE / "program.json").read_text(encoding="utf-8"))
    delivery = (HERE / "delivery.csv").read_bytes()
    verdict = json.loads((HERE / "verdict.json").read_text(encoding="utf-8"))
    expected = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))
    ext = verdict["_ext"]["tactcode"]
    outside = ext["outside_verdict"]

    program_hash = "sha256:" + sha256_hex(jcs(program["checks"]).encode("utf-8"))
    check("program_hash = SHA-256(JCS(program.checks))",
          program_hash == ext["program_hash"] == expected["program_hash"], program_hash)

    result_digest = "sha256:" + sha256_hex(delivery)
    check("result_digest = SHA-256(delivery.csv bytes)",
          result_digest == ext["result_digest"] == expected["result_digest"], result_digest)
    check("outside_verdict.resultDigest / deliverableHash = 0x + result_digest",
          outside["resultDigest"] == outside["deliverableHash"] == "0x" + result_digest[7:])

    contract_text = (HERE / "contract.txt").read_bytes()
    contract_hash = "sha256:" + sha256_hex(contract_text)
    check("contract_hash = SHA-256(contract.txt bytes)",
          contract_hash == ext["contract_hash"] == expected["contract_hash"], contract_hash)
    try:
        cterms = contract_terms(contract_text.decode("utf-8"))
        ok = "sha256:" + sha256_hex(jcs(cterms["checks"]).encode("utf-8")) == program_hash
    except (ValueError, KeyError):
        ok = False
    check("the contract's terms pin the same checks (program_hash)", ok)

    rows = ext["checks"]
    check("check rows are indexed 0..n-1 in program order",
          [r["index"] for r in rows] == list(range(len(rows)))
          and [r["id"] for r in rows] == [c["id"] for c in program["checks"]])
    mask = 0
    for r in rows:
        if r["passed"]:
            mask |= 1 << r["index"]
    check("passMask: bit k set when check k passed",
          mask == outside["passMask"] == expected["passMask"], f"{mask} = {bin(mask)}")

    reason_hash = "0x" + sha256_hex(jcs(rows).encode("utf-8"))
    check("reasonHash = 0x + SHA-256(JCS(check rows))",
          reason_hash == outside["reasonHash"] == expected["reasonHash"], reason_hash)

    all_passed = bool(rows) and all(r["passed"] for r in rows)
    want = ("PASS", "SPEC_MATCH") if all_passed else ("FAIL", "SPEC_MISMATCH")
    check("verdict and reason_code follow the check rows",
          (verdict["verdict"], verdict["reason_code"]) == want == (expected["verdict"], expected["reason_code"]),
          f"{verdict['verdict']} / {verdict['reason_code']}")

    check("keccak256 and ABI encoding self-test (empty string, #4324 2026-12-03 bundle)", self_test())

    terms_file = json.loads((HERE / "terms.json").read_text(encoding="utf-8"))
    pay_file = json.loads((HERE / "payment-info.json").read_text(encoding="utf-8"))
    nonce = (HERE / "salt-nonce.txt").read_text(encoding="ascii").strip()
    schedule = (HERE / "schedule.json").read_bytes()
    terms = terms_file["terms"]
    info = pay_file["paymentInfo"]
    binding = ext.get("x402", {})
    check("verdict's x402 member is exactly the input files",
          binding == {"binding": "salt-commit-v1", "terms_profile": terms_file["terms_profile"], "terms": terms,
                      "saltNonce": nonce, "paymentInfo": info, "chainId": pay_file["chainId"],
                      "escrow": pay_file["escrow"]}
          and terms_file["terms_profile"] == "agentkoin-arbiter-0.3")

    schedule_hash = "0x" + sha256_hex(schedule)
    table_json = json.loads(schedule)
    check("scheduleHash = 0x + SHA-256(schedule.json bytes), and its on-chain table is the terms' bpsTable",
          schedule_hash == terms["scheduleHash"] and table_json["onchain"]["bpsTable"] == terms["bpsTable"],
          schedule_hash)
    check("criteriaHash = 0x + contract_hash", terms["criteriaHash"] == "0x" + contract_hash[7:])

    th = terms_hash(terms)
    check("termsHash = keccak256(abi.encode(TERMS_TYPEHASH, terms...))",
          th == terms_file["termsHash"] == outside["termsHash"] == expected["termsHash"], th)

    salt = salt_commit_v1(th, nonce)
    check("salt-commit-v1: keccak256(abi.encode(SALT_TYPEHASH, termsHash, saltNonce)) = paymentInfo.salt",
          salt == to_int(info["salt"]) and str(salt) == expected["salt"], str(salt))

    pih = payment_info_hash(info, pay_file["chainId"], pay_file["escrow"])
    check("paymentInfoHash = AuthCaptureEscrow.getHash(paymentInfo)",
          pih == outside["paymentInfoHash"] == expected["paymentInfoHash"], pih)

    total = to_int(terms["requiredTotal"])
    packed = to_int(terms["bpsTable"])
    table = [(packed >> (16 * k)) & 0xFFFF for k in range(total + 1)]
    ok = (total == len(rows) and packed >> (16 * (total + 1)) == 0
          and all(a <= b for a, b in zip(table, table[1:])) and table[-1] <= 10000
          and table == table_json["bps_by_pass_count"])
    payout = table[bin(mask).count("1")] if ok else None
    check("payoutBps = bpsTable[popcount(passMask)] (requiredTotal = number of checks)",
          ok and outside["payoutBps"] == payout == expected["payoutBps"], f"table {table}, payout {payout}")

    preimage = {k: ext[k] for k in PREIMAGE_FIELDS}
    preimage["x402"] = ext["x402"]
    task = "sha256:" + sha256_hex(jcs(preimage).encode("utf-8"))
    check("task_id_hash = SHA-256(JCS(preimage))",
          task == verdict["task_id_hash"] == expected["task_id_hash"], task)

    core = {k: verdict[k] for k in CORE_FIELDS}
    digest = hashlib.sha256(jcs(core).encode("utf-8")).digest()
    check("receipt_id = SHA-256(JCS(six-field core))",
          verdict["receipt_id"] == "sha256:" + digest.hex() == expected["receipt_id"], verdict["receipt_id"])

    check("sig_alg is Ed25519 and verifier_pubkey is the RFC 8032 TEST 1 key",
          verdict["sig_alg"] == "Ed25519" and ext["verifier_pubkey"] == TEST1_PUBLIC_KEY == expected["verifier_pubkey"])
    sig = verdict["sig"]
    sig += "=" * (-len(sig) % 4)
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(ext["verifier_pubkey"])).verify(
            base64.urlsafe_b64decode(sig), digest)
        ok = True
    except (InvalidSignature, ValueError):
        ok = False
    check("Ed25519 signature verifies over the 32-byte core digest", ok)

    failed = results.count(False)
    print(f"{len(results) - failed}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
