#!/usr/bin/env python3
"""Verify the dispute-to-payout example without any Botzaar code.

Dependencies:
  - the Stipulatio reference package in this repository (v0.9 or later),
    used for the verdict signature, the check program, RFC 8785 canonical JSON
    and strict Ed25519 verification. The strict verification
    rejects small-order public keys and R values, non-canonical point
    encodings and S values that are not less than the group order.

The script does not import botzaar. Run it from the repository root:

    PYTHONPATH=reference python3 examples/dispute-to-payout/verify_standalone.py

It always requires the current schemas and exits 0 only when every check passes.
A failed check, a missing file or malformed JSON exits 1 with a message and no traceback.

What it checks
--------------
Canonical JSON is RFC 8785, as implemented by stipulatio.jcs. Digests are
"sha256:" followed by the lowercase hex SHA-256 of the canonical JSON of the
complete signed record, signature included.

0. Program. program.json must match the verdict's program_hash, which covers
   its checks array. Running it on the delivery must give the checks and outcome
   recorded in the verdict.
1. Delivery. delivered.json is hashed with SHA-256. The verdict's
   _ext.tactcode.result_digest must equal that hash.
2. Verdict. The Stipulatio verdict must verify under the pinned Botzaar public
   key, and its verdict must be INDETERMINATE.
3. Dispute. dispute.json must name the same job and the verdict's receipt_id.
4. Decision, botzaar.arbitration_decision.v2. The arbitrator signs Ed25519 over
   SHA-256 of "botzaar/arbitration-decision/v1", a zero byte, and the canonical
   JSON of the statement without its signature. The statement must have exactly
   the v2 fields, a decision_id of the form dec_ plus 16 hex characters, and the
   pinned arbitrator public key. Its arbitrator_kid must be
   botzaar-arbitrator-ed25519- plus the first 16 hex characters of SHA-256 of the
   raw public key. The split must match the decision and seller_bps, with the
   seller receiving floor(total * seller_bps / 10000) and the buyer the rest.
5. Resolution, botzaar.dispute_resolution.v4. Botzaar signs Ed25519 over SHA-256
   of "botzaar/dispute-resolution/v3", a zero byte, and the canonical JSON of the
   resolution without its signature. The resolution must have exactly the v4
   fields and the pinned Botzaar public key. It embeds the decision and cites it
   by decision_id and decision_digest. The embedded statement must equal
   decision.json. The resolution must repeat the decision's job, original
   receipt_id, delivery hash, decision, split, reason and arbitrator.
6. Settlement receipt, botzaar.settlement_receipt.v2. Botzaar signs Ed25519 over
   SHA-256 of "botzaar/settlement-receipt/v1", a zero byte, and the canonical
   JSON of the receipt without its signature. The receipt must have exactly the
   v2 fields and the pinned Botzaar public key. It cites the resolution by
   executes_id, which must equal resolution_id, and executes_digest. Its job,
   payout kind, parties' amounts and escrow total must match the resolution and
   the dispute. Arbitration charges no fee.

Pinned keys are read from public-keys.json in this directory.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REFERENCE = HERE.parent.parent / "reference"


def _drop_script_directory() -> None:
    """Do not import modules planted next to this script or in the working directory."""
    kept = []
    for entry in sys.path:
        location = Path.cwd() if entry == "" else Path(entry)
        try:
            if location.resolve() == HERE:
                continue
        except OSError:
            pass
        kept.append(entry)
    sys.path[:] = kept


_drop_script_directory()
if (REFERENCE / "stipulatio" / "__init__.py").is_file():
    sys.path.insert(0, str(REFERENCE))
sys.dont_write_bytecode = True

try:
    from stipulatio import ed25519
    from stipulatio import jcs
    from stipulatio import json_checks
    from stipulatio import verdict as stip_verdict
except ImportError as exc:  # pragma: no cover - environment problem
    print(f"FAIL cannot import the Stipulatio reference package: {exc}")
    print("Run this script from a clone of https://github.com/itm-tactcode/stipulatio; see README.md.")
    raise SystemExit(1)

DECISION_SCHEMA = "botzaar.arbitration_decision.v2"
RESOLUTION_SCHEMA = "botzaar.dispute_resolution.v4"
RECEIPT_SCHEMA = "botzaar.settlement_receipt.v2"

DECISION_CONTEXT = b"botzaar/arbitration-decision/v1"
RESOLUTION_CONTEXT = b"botzaar/dispute-resolution/v3"
RECEIPT_CONTEXT = b"botzaar/settlement-receipt/v1"

DECISION_FIELDS = {
    "schema", "decision_id", "job_id", "original_receipt_id", "deliverable_digest", "decision",
    "split", "reason", "ts", "arbitrator_id", "arbitrator_kid", "arbitrator_pubkey", "sig_alg",
    "signature",
}
SPLIT_FIELDS = {"seller_bps", "seller_amount", "buyer_amount", "unit"}
RESOLUTION_FIELDS = {
    "schema", "resolution_id", "decision_id", "job_id", "original_receipt_id", "deliverable_digest",
    "decision", "seller_bps", "seller_amount", "buyer_amount", "reason", "arbitrator_id", "ts",
    "signer_kid", "signer_pubkey", "sig_alg", "decision_digest", "arbitrator_kid",
    "arbitrator_decision", "signature",
}
RECEIPT_FIELDS = {
    "schema", "settlement_id", "job_id", "payout_kind", "executes_kind", "executes_id",
    "executes_digest", "ledger_entry_ids", "escrow_account", "buyer_id", "seller_id",
    "escrow_amount", "seller_amount", "buyer_amount", "fee_amount", "unit", "ts",
    "signer_kid", "signer_pubkey", "sig_alg", "signature",
}
PAYOUT_FOR_DECISION = {
    "RELEASE_SELLER": "arbitration_release",
    "REFUND_BUYER": "arbitration_refund",
    "SPLIT": "arbitration_split",
}

TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX128 = re.compile(r"^[0-9a-f]{128}$")
DECISION_ID = re.compile(r"^dec_[0-9a-f]{16}$")
RESOLUTION_ID = re.compile(r"^res_[0-9a-f]{16}$")
ENTRY_ID = re.compile(r"^je_[0-9a-f]{16}$")


class CheckFailed(Exception):
    pass


def is_int(value) -> bool:
    return type(value) is int


def canonical(value) -> bytes:
    return jcs.canonicalize(value)


def digest_of(value) -> str:
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def ed25519_ok(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
    """Strict Ed25519 verification from the Stipulatio reference package."""
    try:
        return bool(ed25519.verify(
            bytes.fromhex(public_key_hex), message, bytes.fromhex(signature_hex)
        ))
    except (ValueError, TypeError):
        return False


def pinned_key_problem(public_key_hex) -> str:
    """Empty string if the pinned key is a canonical, non-small-order Ed25519 point."""
    if not isinstance(public_key_hex, str) or not HEX64.fullmatch(public_key_hex):
        return "pinned key must be 64 lowercase hex chars"
    point = ed25519._decompress(bytes.fromhex(public_key_hex))
    if point is None:
        return "pinned key is not a canonical Ed25519 point"
    if ed25519._small_order(point):
        return "pinned key is a small-order Ed25519 point"
    return ""


def parse_ts(value):
    if not isinstance(value, str) or not TS.fullmatch(value):
        return None
    try:
        return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def exact_fields(obj, fields: set[str], label: str) -> list[str]:
    if not isinstance(obj, dict):
        return [f"{label} must be a JSON object"]
    problems = []
    missing = sorted(fields - set(obj))
    unknown = sorted(set(obj) - fields)
    if missing:
        problems.append(f"{label} missing fields: {missing}")
    if unknown:
        problems.append(f"{label} unknown fields: {unknown}")
    return problems


def valid_arbitrator_id(value) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 200 and value == value.strip() and all(ord(c) >= 32 and ord(c) != 127 for c in value)


def arbitrator_kid(public_key_hex: str) -> str:
    return "botzaar-arbitrator-ed25519-" + hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()[:16]


def check_split(decision, bps, seller, buyer, unit) -> list[str]:
    problems = []
    if decision not in ("RELEASE_SELLER", "REFUND_BUYER", "SPLIT"):
        return ["invalid decision"]
    if any(not is_int(x) or x < 0 for x in (bps, seller, buyer)):
        return ["split amounts must be non-negative integers"]
    if unit != "mock_credit":
        problems.append("split unit must be mock_credit")
    if bps > 10000 or (decision == "RELEASE_SELLER" and bps != 10000) or (
        decision == "REFUND_BUYER" and bps != 0
    ) or (decision == "SPLIT" and not 1 <= bps <= 9999):
        problems.append("seller_bps inconsistent with decision")
    elif seller != ((seller + buyer) * bps) // 10000:
        problems.append("seller amount does not match seller_bps split (remainder goes to buyer)")
    return problems


def verify_decision(statement, pinned_arb: str) -> list[str]:
    problems = exact_fields(statement, DECISION_FIELDS, "arbitrator decision")
    if problems:
        return problems
    if statement["schema"] != DECISION_SCHEMA:
        problems.append(f"decision schema must be {DECISION_SCHEMA}")
    if not isinstance(statement["decision_id"], str) or not DECISION_ID.fullmatch(statement["decision_id"]):
        problems.append("decision_id must be dec_ followed by 16 hex chars")
    if statement["sig_alg"] != "Ed25519":
        problems.append("decision sig_alg must be Ed25519")
    for key in ("job_id", "original_receipt_id", "arbitrator_kid"):
        if not isinstance(statement[key], str) or not statement[key]:
            problems.append(f"decision {key} must be a non-empty string")
    if not valid_arbitrator_id(statement["arbitrator_id"]):
        problems.append("decision arbitrator_id is invalid")
    reason = statement["reason"]
    if not isinstance(reason, str) or not reason or reason != reason.strip() or len(reason) > 2000:
        problems.append("decision reason must be a trimmed non-empty string (max 2000 chars)")
    digest = statement["deliverable_digest"]
    if digest is not None and (not isinstance(digest, str) or not DIGEST.fullmatch(digest)):
        problems.append("decision deliverable_digest must be null or a sha256 digest")
    if parse_ts(statement["ts"]) is None:
        problems.append("decision ts must be UTC ISO-8601 with milliseconds")
    split = statement["split"]
    if not isinstance(split, dict) or set(split) != SPLIT_FIELDS:
        problems.append("decision split must contain seller_bps, seller_amount, buyer_amount and unit")
    else:
        problems.extend(check_split(statement["decision"], split["seller_bps"], split["seller_amount"],
                                    split["buyer_amount"], split["unit"]))
    pub = statement["arbitrator_pubkey"]
    if not isinstance(pub, str) or not HEX64.fullmatch(pub):
        problems.append("decision arbitrator_pubkey must be 64 hex chars")
    else:
        if statement["arbitrator_kid"] != arbitrator_kid(pub):
            problems.append("decision arbitrator_kid does not match arbitrator_pubkey")
        if pub != pinned_arb:
            problems.append("decision was not signed by the pinned arbitrator public key")
        if pub == stip_verdict.TEST_PUBLIC:
            problems.append("decision uses the published test key")
    sig = statement["signature"]
    if not isinstance(sig, str) or not HEX128.fullmatch(sig):
        problems.append("decision signature must be 128 hex chars")
        return problems
    if problems:
        return problems
    body = {k: statement[k] for k in DECISION_FIELDS if k != "signature"}
    message = hashlib.sha256(DECISION_CONTEXT + b"\x00" + canonical(body)).digest()
    if not ed25519_ok(pub, message, sig):
        problems.append("decision Ed25519 signature did not verify")
    return problems


def verify_resolution(resolution, pinned_server: str, pinned_arb: str) -> list[str]:
    problems = exact_fields(resolution, RESOLUTION_FIELDS, "resolution")
    if problems:
        return problems
    if resolution["schema"] != RESOLUTION_SCHEMA:
        problems.append(f"resolution schema must be {RESOLUTION_SCHEMA}")
    digest = resolution["deliverable_digest"]
    if digest is not None and (not isinstance(digest, str) or not DIGEST.fullmatch(digest)):
        problems.append("resolution deliverable_digest must be null or a sha256 digest")
    if resolution["sig_alg"] != "Ed25519":
        problems.append("resolution sig_alg must be Ed25519")
    decision = resolution["decision"]
    bps = resolution["seller_bps"]
    if decision not in ("RELEASE_SELLER", "REFUND_BUYER", "SPLIT"):
        problems.append("resolution has an invalid decision")
    if not is_int(bps) or not 0 <= bps <= 10000:
        problems.append("resolution seller_bps must be an int in 0..10000")
    elif (decision == "RELEASE_SELLER" and bps != 10000) or (decision == "REFUND_BUYER" and bps != 0) or (
        decision == "SPLIT" and not 1 <= bps <= 9999
    ):
        problems.append("resolution seller_bps inconsistent with decision")
    for key in ("seller_amount", "buyer_amount"):
        if not is_int(resolution[key]) or resolution[key] < 0:
            problems.append(f"resolution {key} must be a non-negative int")
    if all(is_int(resolution[k]) for k in ("seller_amount", "buyer_amount")) and is_int(bps):
        total = resolution["seller_amount"] + resolution["buyer_amount"]
        if resolution["seller_amount"] != (total * bps) // 10000:
            problems.append("resolution seller_amount does not match seller_bps split (remainder goes to buyer)")
    for key in ("job_id", "original_receipt_id", "reason", "arbitrator_id", "signer_kid"):
        if not isinstance(resolution[key], str) or not resolution[key]:
            problems.append(f"resolution {key} must be a non-empty string")
    if parse_ts(resolution["ts"]) is None:
        problems.append("resolution ts must be UTC ISO-8601 with milliseconds")
    if resolution["signer_pubkey"] != pinned_server:
        problems.append("resolution signer_pubkey does not match the pinned Botzaar public key")
    sig = resolution["signature"]
    if not isinstance(sig, str) or not HEX128.fullmatch(sig):
        problems.append("resolution signature must be 128 hex chars")
        return problems

    statement = resolution["arbitrator_decision"]
    decision_problems = verify_decision(statement, pinned_arb)
    problems.extend(decision_problems)
    try:
        if resolution["decision_digest"] != digest_of(statement):
            problems.append("arbitrator_decision does not match decision_digest")
    except Exception:
        problems.append("arbitrator_decision cannot be hashed")
    if not isinstance(resolution["resolution_id"], str) or not RESOLUTION_ID.fullmatch(resolution["resolution_id"]):
        problems.append("resolution_id must be res_ followed by 16 hex chars")
    if not isinstance(statement, dict) or statement.get("schema") != DECISION_SCHEMA:
        problems.append("a v4 resolution must cite a v2 decision statement with a decision_id")
    elif resolution["decision_id"] != statement.get("decision_id"):
        problems.append("decision_id does not match arbitrator_decision")
    if not decision_problems and isinstance(statement, dict):
        for key in ("job_id", "original_receipt_id", "deliverable_digest", "decision", "reason", "arbitrator_id"):
            if statement.get(key) != resolution[key]:
                problems.append(f"arbitrator decision {key} does not match the resolution")
        split = statement.get("split") if isinstance(statement.get("split"), dict) else {}
        for key in ("seller_bps", "seller_amount", "buyer_amount"):
            if split.get(key) != resolution[key]:
                problems.append(f"arbitrator decision split {key} does not match the resolution")
        if resolution["arbitrator_kid"] != statement.get("arbitrator_kid"):
            problems.append("arbitrator_kid does not match arbitrator_decision")
        if statement.get("arbitrator_pubkey") == resolution["signer_pubkey"]:
            problems.append("arbitrator key must differ from the Botzaar signing key")
        decided = parse_ts(statement.get("ts"))
        resolved = parse_ts(resolution["ts"])
        if decided is not None and resolved is not None and (decided - resolved).total_seconds() > 300:
            problems.append("arbitrator decision is later than the resolution")

    body = {k: resolution[k] for k in RESOLUTION_FIELDS if k != "signature"}
    message = hashlib.sha256(RESOLUTION_CONTEXT + b"\x00" + canonical(body)).digest()
    if not isinstance(pinned_server, str) or not HEX64.fullmatch(pinned_server) or not ed25519_ok(
        pinned_server, message, sig
    ):
        problems.append("resolution Ed25519 signature did not verify")
    return problems


def verify_receipt(receipt, resolution, pinned_server: str) -> list[str]:
    problems = exact_fields(receipt, RECEIPT_FIELDS, "settlement receipt")
    if problems:
        return problems
    if receipt["schema"] != RECEIPT_SCHEMA:
        problems.append(f"settlement receipt schema must be {RECEIPT_SCHEMA}")
    kind = receipt["payout_kind"]
    if kind not in PAYOUT_FOR_DECISION.values():
        return problems + ["payout_kind must be an arbitration payout for this example"]
    if receipt["executes_kind"] != "resolution":
        problems.append(f"{kind} must execute a resolution")
    if receipt["sig_alg"] != "Ed25519":
        problems.append("receipt sig_alg must be Ed25519")
    if receipt["unit"] != "mock_credit":
        problems.append("receipt unit must be mock_credit")
    for key in ("settlement_id", "job_id", "buyer_id", "seller_id", "signer_kid"):
        if not isinstance(receipt[key], str) or not receipt[key]:
            problems.append(f"receipt {key} must be a non-empty string")
    if parse_ts(receipt["ts"]) is None:
        problems.append("receipt ts must be UTC ISO-8601 with milliseconds")
    if not isinstance(receipt["executes_digest"], str) or not DIGEST.fullmatch(receipt["executes_digest"]):
        problems.append("executes_digest must be a sha256 digest")
    ids = receipt["ledger_entry_ids"]
    if not isinstance(ids, list) or not ids or not all(isinstance(i, str) and ENTRY_ID.fullmatch(i) for i in ids):
        problems.append("ledger_entry_ids must be a non-empty list of ledger entry ids")
    elif len(set(ids)) != len(ids):
        problems.append("ledger_entry_ids must not repeat an id")
    amounts_ok = all(is_int(receipt[k]) and receipt[k] >= 0 for k in
                     ("escrow_amount", "seller_amount", "buyer_amount", "fee_amount"))
    if not amounts_ok:
        problems.append("receipt amounts must be non-negative integers")
    if isinstance(receipt["job_id"], str) and receipt["escrow_account"] != f"escrow:{receipt['job_id']}:held":
        problems.append("escrow_account does not match job_id")
    pub = receipt["signer_pubkey"]
    if not isinstance(pub, str) or not HEX64.fullmatch(pub):
        problems.append("receipt signer_pubkey must be 64 hex chars")
    elif pub != pinned_server:
        problems.append("receipt signer_pubkey does not match the pinned Botzaar public key")
    elif receipt["signer_kid"] != f"botzaar-ed25519-{pub[:12]}":
        problems.append("receipt signer_kid does not match signer_pubkey")
    if amounts_ok:
        if receipt["escrow_amount"] <= 0:
            problems.append("escrow_amount must be positive")
        if receipt["seller_amount"] + receipt["buyer_amount"] + receipt["fee_amount"] != receipt["escrow_amount"]:
            problems.append("payout amounts plus fee do not equal the escrow amount")
        if receipt["fee_amount"] != 0:
            problems.append("arbitration applies no platform fee")
        if kind == "arbitration_release" and receipt["buyer_amount"] != 0:
            problems.append("an arbitration release pays nothing to the buyer")
        if kind == "arbitration_refund" and receipt["seller_amount"] != 0:
            problems.append("a refund returns the whole escrow to the buyer")

    if not isinstance(resolution, dict):
        problems.append("cited resolution must be a JSON object")
    else:
        if digest_of(resolution) != receipt["executes_digest"]:
            problems.append("cited resolution does not match executes_digest")
        if not isinstance(receipt["executes_id"], str) or not receipt["executes_id"]:
            problems.append("executes_id must be a non-empty string")
        elif resolution.get("resolution_id") != receipt["executes_id"]:
            problems.append("cited resolution does not match executes_id")
        if PAYOUT_FOR_DECISION.get(resolution.get("decision")) != kind:
            problems.append(f"{kind} does not match the resolution decision")
        if resolution.get("job_id") != receipt["job_id"]:
            problems.append("cited resolution is for a different job")
        if amounts_ok and (
            resolution.get("seller_amount") != receipt["seller_amount"]
            or resolution.get("buyer_amount") != receipt["buyer_amount"]
        ):
            problems.append("receipt amounts do not match the cited resolution")

    sig = receipt["signature"]
    if not isinstance(sig, str) or not HEX128.fullmatch(sig):
        problems.append("receipt signature must be 128 hex chars")
        return problems
    body = {k: receipt[k] for k in RECEIPT_FIELDS if k != "signature"}
    message = hashlib.sha256(RECEIPT_CONTEXT + b"\x00" + canonical(body)).digest()
    if not isinstance(pinned_server, str) or not HEX64.fullmatch(pinned_server) or not ed25519_ok(
        pinned_server, message, sig
    ):
        problems.append("receipt Ed25519 signature did not verify")
    return problems


def load_json(name: str):
    path = HERE / name
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise CheckFailed(f"cannot read {name}: {exc.strerror}") from exc
    try:
        return jcs.plain(jcs.loads(raw))
    except RecursionError as exc:
        raise CheckFailed(f"{name}: JSON is nested too deeply") from exc
    except Exception as exc:
        raise CheckFailed(f"{name}: invalid JSON: {exc}") from exc


def main() -> int:
    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"{'ok  ' if ok else 'FAIL'} {label}{': ' + detail if detail else ''}")
        if not ok:
            failures.append(label)

    def check_problems(label: str, problems: list[str]) -> None:
        check(label, not problems, "; ".join(problems))

    try:
        delivered = (HERE / "delivered.json").read_bytes()
        program = load_json("program.json")
        verdict = load_json("verdict.json")
        disputed = load_json("dispute.json")
        decision = load_json("decision.json")
        resolution = load_json("resolution.json")
        receipt = load_json("settlement-receipt.json")
        keys = load_json("public-keys.json")
        server_pub = keys["botzaar_verifier"]["public_key"]
        arb_pub = keys["arbitrator"]["public_key"]
        for label, pinned in (("Botzaar", server_pub), ("arbitrator", arb_pub)):
            problem = pinned_key_problem(pinned)
            check(f"pinned {label} key is a canonical, non-small-order Ed25519 key", not problem, problem)
        for label, obj, expected in (
            ("decision", decision, DECISION_SCHEMA),
            ("resolution", resolution, RESOLUTION_SCHEMA),
            ("settlement receipt", receipt, RECEIPT_SCHEMA),
        ):
            if not isinstance(obj, dict) or obj.get("schema") != expected:
                got = obj.get("schema") if isinstance(obj, dict) else None
                raise CheckFailed(f"{label} must use {expected}; got {got!r}")

        delivery_digest = "sha256:" + hashlib.sha256(delivered).hexdigest()
        pinned_program = stip_verdict.program_hash(program)
        check("program matches the verdict",
              verdict["_ext"]["tactcode"]["program_hash"] == pinned_program, pinned_program)
        try:
            evaluated = json_checks.evaluate(program, delivered)
        except json_checks.ProgramInvalid as exc:
            raise CheckFailed(f"program.json is invalid: {exc}") from exc
        check("running the program reproduces the verdict",
              evaluated["verdict"] == verdict.get("verdict")
              and evaluated["reason_code"] == verdict.get("reason_code")
              and evaluated["rows"] == verdict["_ext"]["tactcode"]["checks"])
        check("delivery hash matches the verdict",
              verdict["_ext"]["tactcode"]["result_digest"] == delivery_digest, delivery_digest)
        verdict_problems = stip_verdict.verify_verdict(verdict, public_key_hex=server_pub)
        check_problems("verdict signature verifies under the pinned Botzaar key", list(verdict_problems))
        check("verdict is INDETERMINATE", verdict.get("verdict") == "INDETERMINATE", str(verdict.get("verdict")))

        check("dispute names the verdict receipt_id", disputed["original_receipt_id"] == verdict["receipt_id"],
              verdict["receipt_id"])
        check("dispute names the same job", disputed["job_id"] == resolution["job_id"], disputed["job_id"])

        check_problems("decision statement verifies under the pinned arbitrator key",
                       verify_decision(decision, arb_pub))
        check("decision names the job", decision["job_id"] == disputed["job_id"])
        check("decision names the original verdict receipt_id",
              decision["original_receipt_id"] == verdict["receipt_id"])
        check("decision names the delivery hash", decision["deliverable_digest"] == delivery_digest)
        split = decision["split"]
        check("decision carries the split",
              split["seller_amount"] + split["buyer_amount"] == disputed["reward_credits"],
              json.dumps(split, sort_keys=True))

        check_problems("resolution verifies under the pinned Botzaar key and pinned arbitrator",
                       verify_resolution(resolution, server_pub, arb_pub))
        check("resolution cites the decision by id",
              resolution["decision_id"] == decision["decision_id"]
              and resolution["arbitrator_decision"] == decision,
              resolution["decision_id"])
        check("resolution cites the decision by digest",
              resolution["decision_digest"] == digest_of(decision), resolution["decision_digest"])
        check("resolution names the verdict receipt_id",
              resolution["original_receipt_id"] == verdict["receipt_id"])
        check("resolution split matches the decision split",
              (resolution["seller_bps"], resolution["seller_amount"], resolution["buyer_amount"])
              == (split["seller_bps"], split["seller_amount"], split["buyer_amount"]))
        check("resolution amounts equal the disputed escrow",
              resolution["seller_amount"] + resolution["buyer_amount"] == disputed["reward_credits"])

        check_problems("settlement receipt verifies", verify_receipt(receipt, resolution, server_pub))
        check("receipt cites the resolution by id", receipt["executes_id"] == resolution["resolution_id"],
              receipt["executes_id"])
        check("receipt cites the resolution by digest",
              receipt["executes_digest"] == digest_of(resolution), receipt["executes_digest"])
        check("receipt amounts match the resolution",
              (receipt["seller_amount"], receipt["buyer_amount"])
              == (resolution["seller_amount"], resolution["buyer_amount"]),
              f"seller {receipt['seller_amount']}, buyer {receipt['buyer_amount']} {receipt['unit']}")
        check("receipt job matches the dispute", receipt["job_id"] == disputed["job_id"])
        check("receipt parties match the dispute",
              (receipt["buyer_id"], receipt["seller_id"]) == (disputed["buyer_id"], disputed["seller_id"]))
        check("receipt escrow equals the disputed reward", receipt["escrow_amount"] == disputed["reward_credits"])
        check("pinned arbitrator key differs from the pinned Botzaar key", arb_pub != server_pub)
    except CheckFailed as exc:
        print(f"FAIL chain verification: {exc}")
        return 1
    except KeyError as exc:
        print(f"FAIL chain verification: missing field {exc}")
        return 1
    except (OSError, ValueError, TypeError, AttributeError, IndexError, RecursionError) as exc:
        print(f"FAIL chain verification: cannot read or check the example: {type(exc).__name__}: {exc}")
        return 1

    if failures:
        print(f"{len(failures)} check(s) failed")
        return 1
    print("chain verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
