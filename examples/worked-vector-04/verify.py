#!/usr/bin/env python3
"""Standalone verifier for Stipulatio worked vector 04: observation statement.

Recomputes every hash in the vector from the files in this directory,
verifies the verdict's Ed25519 signature, and checks the observation
statement kept next to it: its signature under the domain-separated
signing input, its binding to the verdict, the observer key, the byte
length and representation, and the observation digest by which it is cited.

Requires Python 3.9+ and the `cryptography` package:
    python3 -m pip install cryptography
    python3 verify.py
Exit status 0 if every check passes, 1 otherwise.
This script checks this one vector only. It compares against the files and
expected values in this directory, and it is not a general verifier for
other Stipulatio verdicts or observation statements.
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
TEST2_PUBLIC_KEY = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
CORE_FIELDS = ["task_id_hash", "verdict", "confidence", "reason_code", "ts", "verifier_kid"]
PREIMAGE_FIELDS = ["checks", "contract_hash", "limits_declared", "outside_verdict",
                   "program_hash", "result_digest", "runtime", "tier"]
OBSERVATION_FIELDS = ["schema", "receipt_id", "result_digest", "hash_alg", "byte_length",
                      "representation", "provenance", "observer_kid", "observer_pubkey", "sig_alg"]
OBSERVATION_CONTEXT = b"stipulatio/observation-statement/v1"

results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (("  " + detail) if detail else ""))


def jcs(value):
    """RFC 8785 canonical JSON for the values in this vector (no floats)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def verifies(public_hex, message, sig_b64):
    try:
        sig = base64.urlsafe_b64decode(sig_b64 + "=" * (-len(sig_b64) % 4))
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(sig, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def observation_signing_input(stmt):
    body = {k: stmt[k] for k in OBSERVATION_FIELDS}
    return hashlib.sha256(OBSERVATION_CONTEXT + b"\x00" + jcs(body).encode("utf-8")).digest()


def main():
    delivery = (HERE / "delivery.json").read_bytes()
    program = json.loads((HERE / "program.json").read_text(encoding="utf-8"))
    contract = (HERE / "contract.txt").read_bytes()
    verdict = json.loads((HERE / "verdict.json").read_text(encoding="utf-8"))
    stmt = json.loads((HERE / "observation.json").read_text(encoding="utf-8"))
    expected = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))
    ext = verdict["_ext"]["tactcode"]
    outside = ext["outside_verdict"]

    # Verdict, as in worked vectors 01 and 02.
    result_digest = "sha256:" + sha256_hex(delivery)
    check("result_digest = SHA-256(delivery.json bytes as stored)",
          result_digest == ext["result_digest"] == expected["result_digest"], result_digest)
    check("outside_verdict.resultDigest / deliverableHash = 0x + result_digest",
          outside["resultDigest"] == outside["deliverableHash"] == "0x" + result_digest[7:])
    jcs_digest = "sha256:" + sha256_hex(jcs(json.loads(delivery)).encode("utf-8"))
    check("JCS hash of the same JSON document differs from the stored-bytes digest",
          jcs_digest != result_digest and jcs_digest == expected["delivery_jcs_sha256"], jcs_digest)
    program_hash = "sha256:" + sha256_hex(jcs(program["checks"]).encode("utf-8"))
    check("program_hash = SHA-256(JCS(program checks))",
          program_hash == ext["program_hash"] == expected["program_hash"], program_hash)
    contract_hash = "sha256:" + sha256_hex(contract)
    check("contract_hash = SHA-256(contract.txt bytes)",
          contract_hash == ext["contract_hash"] == expected["contract_hash"], contract_hash)
    terms = json.loads(contract.decode("utf-8").split("\n---\n")[2])
    check("contract terms pin the same checks and program_hash",
          terms["checks"] == program["checks"] and terms["program_hash"] == program_hash)
    rows = ext["checks"]
    mask = 0
    for row in rows:
        if row["passed"] and row["type"] != "parse":
            mask |= 1 << row["index"]
    check("passMask matches the check rows", mask == outside["passMask"] == expected["passMask"], str(mask))
    reason_hash = "0x" + sha256_hex(jcs(rows).encode("utf-8"))
    check("reasonHash = SHA-256(JCS(check rows))",
          reason_hash == outside["reasonHash"] == expected["reasonHash"], reason_hash)
    check("verdict / reason_code / payoutBps",
          (verdict["verdict"], verdict["reason_code"], outside["payoutBps"])
          == (expected["verdict"], expected["reason_code"], expected["payoutBps"]),
          f"{verdict['verdict']} / {verdict['reason_code']} / {outside['payoutBps']}")
    preimage = {k: ext[k] for k in PREIMAGE_FIELDS}
    task_id_hash = "sha256:" + sha256_hex(jcs(preimage).encode("utf-8"))
    check("task_id_hash = SHA-256(JCS(preimage))",
          task_id_hash == verdict["task_id_hash"] == expected["task_id_hash"], task_id_hash)
    core = {k: verdict[k] for k in CORE_FIELDS}
    core_digest = hashlib.sha256(jcs(core).encode("utf-8")).digest()
    check("receipt_id = SHA-256(JCS(core))",
          "sha256:" + core_digest.hex() == verdict["receipt_id"] == expected["receipt_id"], verdict["receipt_id"])
    check("verdict signer is the RFC 8032 TEST 1 key",
          ext["verifier_pubkey"] == TEST1_PUBLIC_KEY == expected["verifier_pubkey"])
    check("verdict Ed25519 signature verifies over the 32-byte core digest",
          verdict["sig_alg"] == "Ed25519" and verifies(ext["verifier_pubkey"], core_digest, verdict["sig"]))

    # Observation statement (verdict format section 12).
    check("statement has exactly the section 12 fields",
          set(stmt) == set(OBSERVATION_FIELDS) | {"sig"})
    check("schema, hash_alg, provenance and sig_alg have their fixed values",
          (stmt["schema"], stmt["hash_alg"], stmt["provenance"], stmt["sig_alg"])
          == ("stipulatio.observation.v1", "sha256", "observed", "Ed25519"))
    check("statement receipt_id matches the verdict", stmt["receipt_id"] == verdict["receipt_id"])
    check("statement result_digest matches the verdict and the delivered bytes",
          stmt["result_digest"] == ext["result_digest"] == result_digest)
    check("representation is stored", stmt["representation"] == "stored" == expected["representation"])
    check("byte_length = length of delivery.json",
          stmt["byte_length"] == len(delivery) == expected["byte_length"], str(len(delivery)))
    signing_input = observation_signing_input(stmt)
    check("observation signing input = SHA-256(context || 0x00 || JCS(statement without sig))",
          "sha256:" + signing_input.hex() == expected["observation_signing_input"], "sha256:" + signing_input.hex())
    check("observer is the RFC 8032 TEST 2 key, not the verdict signer",
          stmt["observer_pubkey"] == TEST2_PUBLIC_KEY == expected["observer_pubkey"]
          and stmt["observer_pubkey"] != ext["verifier_pubkey"])
    check("observation Ed25519 signature verifies under the observer key",
          verifies(stmt["observer_pubkey"], signing_input, stmt["sig"]))
    check("observation signature does not verify as a verdict signature (domain separation)",
          not verifies(stmt["observer_pubkey"],
                       hashlib.sha256(jcs({k: stmt[k] for k in OBSERVATION_FIELDS}).encode("utf-8")).digest(),
                       stmt["sig"]))
    obs_digest = "sha256:" + sha256_hex(jcs(stmt).encode("utf-8"))
    check("observation digest = SHA-256(JCS(complete statement))",
          obs_digest == expected["observation_digest"], obs_digest)
    check("observer is trusted by this vector's settler policy",
          stmt["observer_pubkey"] in expected["trusted_observers"])

    # Negative checks: changed statements must fail.
    tampered = dict(stmt, byte_length=stmt["byte_length"] + 1)
    check("a changed byte_length breaks the observation signature",
          not verifies(tampered["observer_pubkey"], observation_signing_input(tampered), tampered["sig"]))
    swapped = dict(stmt, representation="tree")
    check("a changed representation breaks the observation signature",
          not verifies(swapped["observer_pubkey"], observation_signing_input(swapped), swapped["sig"]))

    passed = sum(1 for r in results if r)
    print(f"{passed}/{len(results)} checks passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
