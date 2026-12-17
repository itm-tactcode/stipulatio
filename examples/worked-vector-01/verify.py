#!/usr/bin/env python3
"""Standalone verifier for Stipulatio worked vector 01.

Recomputes every hash in the vector from the files in this directory,
including contract_hash from contract.txt, and verifies the Ed25519
signature. It does not re-run the check program; it checks that the signed
verdict is bound to the contract, the program, the delivered bytes and the
per-check results.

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

    payout = 10000 if verdict["verdict"] == "PASS" else 0
    check("payoutBps is 10000 on PASS, else 0 (no x402 binding)",
          outside["payoutBps"] == payout == expected["payoutBps"], str(outside["payoutBps"]))
    check("not an x402 deal: no x402 member, paymentInfoHash and termsHash are null",
          "x402" not in ext and outside["paymentInfoHash"] is None and outside["termsHash"] is None)

    preimage = {k: ext[k] for k in PREIMAGE_FIELDS}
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
