"""Checks for the x402 binding member of a signed verdict (verdict format v0.8, section 11).

Stdlib only. keccak256 is pure Python (Keccak-f[1600] with the original 0x01
padding, as in Solidity). The checks follow sections 11.1, 11.3, 11.4 and 11.6
for what a third party can check from the stored verdict alone.
"""

from __future__ import annotations

import re
from typing import Any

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
                val = a[x][y]
                b[y][(2 * x + 3 * y) % 5] = ((val << r) | (val >> (64 - r))) & _M if r else val
        for x in range(5):
            for y in range(5):
                a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        a[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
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
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


TERMS_TYPE = ("AgentKoinTerms(address evaluator,bytes32 criteriaHash,bytes32 scheduleHash,"
              "uint8 requiredTotal,uint256 bpsTable,uint48 submitBy,uint32 evalWindow,address submitter)")
TERMS_FIELDS = {"evaluator": "address", "criteriaHash": "bytes32", "scheduleHash": "bytes32",
                "requiredTotal": "uint8", "bpsTable": "uint256", "submitBy": "uint48",
                "evalWindow": "uint32", "submitter": "address"}
SALT_TYPE = "AgentKoinTermsSalt(bytes32 termsHash,uint256 saltNonce)"
PAYMENT_INFO_TYPE = ("PaymentInfo(address operator,address payer,address receiver,address token,uint120 maxAmount,"
                     "uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,"
                     "uint16 maxFeeBps,address feeReceiver,uint256 salt)")
PAYMENT_INFO_FIELDS = {"operator": "address", "payer": "address", "receiver": "address", "token": "address",
                       "maxAmount": "uint120", "preApprovalExpiry": "uint48", "authorizationExpiry": "uint48",
                       "refundExpiry": "uint48", "minFeeBps": "uint16", "maxFeeBps": "uint16",
                       "feeReceiver": "address", "salt": "uint256"}
X402_KEYS = {"binding", "terms_profile", "terms", "saltNonce", "paymentInfo", "chainId", "escrow"}

_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
_BYTES32 = re.compile(r"0x[0-9a-f]{64}")
_HEX_UINT = re.compile(r"0x(?:0|[1-9a-f][0-9a-f]*)")
_DEC_UINT = re.compile(r"0|[1-9][0-9]*")


def _uint(value: Any, bits: int) -> int | None:
    if type(value) is int:
        n = value
    elif isinstance(value, str) and _HEX_UINT.fullmatch(value):
        n = int(value, 16)
    elif isinstance(value, str) and _DEC_UINT.fullmatch(value) and len(value) <= 78:
        n = int(value)
    else:
        return None
    return n if 0 <= n < 1 << bits else None


def _word(kind: str, value: Any) -> bytes | None:
    if kind == "address":
        if not isinstance(value, str) or not _ADDRESS.fullmatch(value):
            return None
        return bytes(12) + bytes.fromhex(value[2:])
    if kind == "bytes32":
        if not isinstance(value, str) or not _BYTES32.fullmatch(value):
            return None
        return bytes.fromhex(value[2:])
    n = _uint(value, int(kind[4:]))
    return None if n is None else n.to_bytes(32, "big")


def _encode(obj: Any, fields: dict[str, str]) -> bytes | None:
    if not isinstance(obj, dict) or set(obj) != set(fields):
        return None
    out = b""
    for name, kind in fields.items():
        w = _word(kind, obj[name])
        if w is None:
            return None
        out += w
    return out


def terms_hash(terms: dict) -> str | None:
    enc = _encode(terms, TERMS_FIELDS)
    if enc is None:
        return None
    return "0x" + keccak256(keccak256(TERMS_TYPE.encode()) + enc).hex()


def salt_commit_v1(th: str, nonce: str) -> int | None:
    w = _word("bytes32", nonce)
    if w is None:
        return None
    return int.from_bytes(keccak256(keccak256(SALT_TYPE.encode()) + bytes.fromhex(th[2:]) + w), "big")


def payment_info_hash(info: dict, chain_id: int, escrow: str) -> str | None:
    enc = _encode(info, PAYMENT_INFO_FIELDS)
    cid = _word("uint256", chain_id)
    esc = _word("address", escrow)
    if enc is None or cid is None or esc is None:
        return None
    inner = keccak256(keccak256(PAYMENT_INFO_TYPE.encode()) + enc)
    return "0x" + keccak256(cid + esc + inner).hex()


def check_binding(v: dict, ext: dict) -> tuple[list[str], int | None]:
    """Validate ext["x402"] and compute the section 11.4 payout.

    Returns (problems, expected payoutBps). expected is None when it cannot be computed.
    """
    problems: list[str] = []
    x = ext["x402"]
    outside = ext.get("outside_verdict", {})
    if not isinstance(x, dict):
        return ["x402 member is not an object"], None
    if set(x) != X402_KEYS:
        problems.append("x402 member does not have exactly the section 11.1 keys")
        return problems, None
    if x["binding"] != "salt-commit-v1":
        problems.append("x402 binding is not salt-commit-v1")
    if x["terms_profile"] != "agentkoin-arbiter-0.3":
        problems.append("x402 terms_profile is unknown")
    terms = x["terms"]
    th = terms_hash(terms) if isinstance(terms, dict) else None
    if th is None:
        problems.append("x402 terms are malformed")
        return problems, None
    if outside.get("termsHash") != th:
        problems.append("termsHash does not recompute from the x402 terms")
    contract_hash = ext.get("contract_hash")
    if not isinstance(contract_hash, str) or terms.get("criteriaHash") != "0x" + contract_hash.split(":", 1)[-1]:
        problems.append("terms.criteriaHash is not the contract hash")
    total = _uint(terms.get("requiredTotal"), 8)
    packed = _uint(terms.get("bpsTable"), 256)
    table = None
    if total is None or packed is None:
        problems.append("terms.requiredTotal or terms.bpsTable is malformed")
    else:
        table = [(packed >> (16 * k)) & 0xFFFF for k in range(total + 1)]
        if packed >> (16 * (total + 1)) != 0 or any(a > b for a, b in zip(table, table[1:])) or table[-1] > 10000:
            problems.append("terms.bpsTable is not a valid payout table")
            table = None
    rows = ext.get("checks") if isinstance(ext.get("checks"), list) else []
    if rows and total is not None and len(rows) != total and all(r.get("type") != "parse" for r in rows if isinstance(r, dict)):
        # Section 11.6: with rows present, requiredTotal is compared with the number of rows,
        # unless the rows are not one per program check (for example a parse failure row).
        if not (len(rows) == 1 and isinstance(rows[0], dict) and rows[0].get("type") == "parse"):
            problems.append("terms.requiredTotal does not equal the number of check rows")
    nonce = x["saltNonce"]
    info = x["paymentInfo"]
    salt = salt_commit_v1(th, nonce) if isinstance(nonce, str) else None
    if salt is None:
        problems.append("x402 saltNonce is malformed")
    elif not isinstance(info, dict) or _uint(info.get("salt"), 256) != salt:
        problems.append("termsHash and saltNonce do not reproduce paymentInfo.salt")
    chain_id = x["chainId"]
    if type(chain_id) is not int or chain_id < 0:
        problems.append("x402 chainId is not a non-negative integer")
        pih = None
    else:
        pih = payment_info_hash(info, chain_id, x["escrow"]) if isinstance(info, dict) else None
        if pih is None:
            problems.append("x402 paymentInfo, chainId or escrow is malformed")
    if pih is not None and outside.get("paymentInfoHash") != pih:
        problems.append("paymentInfoHash does not recompute from the x402 paymentInfo")

    verdict = v.get("verdict")
    if verdict == "INDETERMINATE":
        return problems, 0
    if table is None or total is None:
        return problems, None
    mask = outside.get("passMask")
    if type(mask) is not int:
        return problems, None
    program_rows = (len(rows) == total and all(isinstance(r, dict) and r.get("type") != "parse" for r in rows))
    count = bin(mask).count("1") if program_rows else 0
    return problems, table[count] if count <= total else None
