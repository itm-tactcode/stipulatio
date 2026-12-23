"""Command line for the Stipulatio reference checker (JSON input, draft).

    python3 -m stipulatio check --program P.json --input D.json [--contract C | --contract-hash sha256:...]
                               [--sign-seed-file SEED.hex] [--ts TS] [--out verdict.json]
    python3 -m stipulatio verify-verdict VERDICT.json [--pubkey HEX]
    python3 -m stipulatio agentkoin run ARCHIVE.tar.gz|DIR --out OUTDIR [--ts TS] [--sign-seed-file SEED.hex]
    python3 -m stipulatio agentkoin verify ARCHIVE.tar.gz|DIR --out OUTDIR [--pubkey HEX]

Stdlib only, Python 3.10+. By default verdicts are signed with the published
RFC 8032 TEST 1 key, which is a test key, not a production key.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import agentkoin as A
from . import jcs
from . import verdict as V
from .json_checks import ProgramInvalid, evaluate, validate_program

LABEL = ("Stipulatio reference checker, JSON input (draft addition; CSV input semantics of v0.8 unchanged). "
         "Signed with the published RFC 8032 TEST 1 key unless --sign-seed-file is given.")


def _seed(path: str | None) -> bytes:
    src = path or os.environ.get("STIPULATIO_SIGNING_SEED_FILE")
    if not src:
        return V.TEST_SEED
    text = Path(src).read_text().strip()
    seed = bytes.fromhex(text)
    if len(seed) != 32:
        raise SystemExit("signing seed must be 32 bytes of hex")
    return seed


def _read_json(path: str):
    return jcs.loads(Path(path).read_bytes())


def cmd_check(a) -> int:
    program = _read_json(a.program)
    raw = None if a.input is None or not Path(a.input).exists() else Path(a.input).read_bytes()
    if a.contract:
        contract_hash = V.sha256_tag(Path(a.contract).read_bytes())
    elif a.contract_hash:
        contract_hash = a.contract_hash
    else:
        raise SystemExit("give --contract or --contract-hash")
    try:
        validate_program(program)
        res = evaluate(program, raw)
    except ProgramInvalid as exc:
        res = {"verdict": "INDETERMINATE", "reason_code": "PROGRAM_INVALID", "rows": [], "missing": [], "detail": str(exc)}
    digest = None if raw is None else V.sha256_tag(raw)
    try:
        v = V.build_verdict(res, program, contract_hash, digest, a.ts, a.kid, _seed(a.sign_seed_file))
    except (ProgramInvalid, jcs.JsonError, KeyError, TypeError) as exc:
        print(f"cannot sign: {exc}", file=sys.stderr)
        return 2
    text = A.dump(v)
    if a.out:
        Path(a.out).write_text(text)
    else:
        sys.stdout.write(text)
    print(f"{res['verdict']} / {res['reason_code']}", file=sys.stderr)
    return 0


def _load_strict(path: Path):
    """Load a JSON file with the strict loader (duplicate keys and other faults rejected)."""
    return jcs.plain(jcs.loads(path.read_bytes()))


def cmd_verify_verdict(a) -> int:
    try:
        v = _load_strict(Path(a.verdict))
    except (OSError, jcs.JsonError) as exc:
        print(f"FAIL cannot read verdict: {exc}")
        return 1
    problems = V.verify_verdict(v, a.pubkey)
    for p in problems:
        print("FAIL " + p)
    print("verdict verifies" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


def _table(results: list[dict]) -> str:
    head = f"{'vector':58s} {'expected':13s} {'stipulatio':14s} {'reason':17s} {'mask':>4s} {'payout':>6s} hashes agree"
    lines = [head, "-" * len(head)]
    for r in results:
        e = r["expected"]
        exp = str(e["verdict"]) + ("/" + e["reasonCode"] if e.get("reasonCode") else "")
        s = r["stipulatio"]
        lines.append(f"{r['vector']:58s} {exp:13s} {s['verdict']:14s} {s['reason_code']:17s} {s['passMask']:4d} "
                     f"{s['payoutBps']:6d} {'ok' if r['hashes_ok'] else 'MISMATCH':6s} {'yes' if r['agree'] else 'NO'}")
    return "\n".join(lines)


def _case5(results: list[dict]) -> str:
    lines = []
    for r in results:
        if not r["vector"].startswith("request-binding-wrong-answer."):
            continue
        lines.append(f"{r['vector']}: {r['stipulatio']['verdict']} / {r['stipulatio']['reason_code']}")
        for c in r["checks"]:
            lines.append(f"    [{c['index']}] {c['id']:20s} {c['type']:18s} {c['class']:10s} {c['status']}")
    return "\n".join(lines)


def cmd_agentkoin_run(a) -> int:
    try:
        run = A.run(a.archive, ts=a.ts, seed=_seed(a.sign_seed_file), kid=a.kid)
    except A.ArchiveError as exc:
        print(f"archive rejected: {exc}", file=sys.stderr)
        return 2
    out = Path(a.out)
    (out / "verdicts").mkdir(parents=True, exist_ok=True)
    (out / "programs").mkdir(parents=True, exist_ok=True)
    summary = {"about": LABEL, "manifest": run["manifest"], "vectors": []}
    for r in run["vectors"]:
        (out / r["verdict_file"]).write_text(A.dump(r["signed_verdict"]))
        (out / "programs" / f"{r['vector']}.json").write_text(A.dump(jcs.plain(r["program"])))
        summary["vectors"].append(jcs.plain({k: v for k, v in r.items() if k not in ("signed_verdict",)}))
    summary["agree"] = sum(1 for r in run["vectors"] if r["agree"])
    summary["total"] = len(run["vectors"])
    (out / "summary.json").write_text(A.dump(summary))
    m = run["manifest"]
    print(LABEL)
    print(f"manifest: {'ok' if m['ok'] else 'FAILED'}, {len(m['files'])} files, contentSha256 {m['contentSha256']} "
          f"({'matches' if m['content_ok'] else 'MISMATCH'})")
    print(f"fixtures.json sha256 {m['fixtures_json_sha256']}")
    print()
    print(_table(run["vectors"]))
    print()
    print("Hashes per vector (criteria and payload hashes are JCS; artifact and deliverable hashes are over stored bytes,")
    print("which equal the JCS bytes here because the artifacts are stored in canonical form):")
    for r in run["vectors"]:
        h = r["hashes"]
        print(f"  {r['vector']}")
        print(f"    criteriaHash (JCS of criteria)      {h['criteriaHash_jcs']}  expected {h['expected_criteriaHash']}")
        print(f"    contract_hash (JCS bytes of criteria){h['contract_hash']}")
        print(f"    program_hash (JCS of checks)        {h['program_hash']}")
        print(f"    deliverableHash (field bytes)       {h['deliverableHash_field_bytes']}  expected {h['expected_deliverableHash']}")
        print(f"    result_digest (stored bytes)        {h['result_digest']}")
        print(f"    payload sha256 (JCS of payload)     {h['payload_sha256_jcs']}  expected {h['expected_payload_sha256']}")
    print()
    print("Fifth fixture, request-binding-wrong-answer:")
    print(_case5(run["vectors"]))
    print()
    for r in run["vectors"]:
        if r["stipulatio"]["verdict"] == "INDETERMINATE":
            print(f"{r['vector']}: INDETERMINATE / {r['stipulatio']['reason_code']}; declared settlement policy "
                  f"{r['declared_settlement_policy']!r} is recorded separately and not applied by the verdict.")
    print()
    print(f"{summary['agree']}/{summary['total']} vectors agree with the published dry-run output. Output written to {out}")
    return 0 if summary["agree"] == summary["total"] else 1


def cmd_agentkoin_verify(a) -> int:
    out = Path(a.out)
    problems: list[str] = []
    checks = 0

    def ok(name: str, cond: bool, detail: str = "") -> None:
        nonlocal checks
        checks += 1
        print(("PASS " if cond else "FAIL ") + name + (f"  {detail}" if detail else ""))
        if not cond:
            problems.append(name)

    try:
        run = A.run(a.archive)
    except A.ArchiveError as exc:
        print(f"FAIL archive rejected: {exc}")
        return 1
    ok("archive manifest verifies", run["manifest"]["ok"])
    try:
        summary = _load_strict(out / "summary.json")
    except (OSError, jcs.JsonError) as exc:
        print(f"FAIL cannot read summary.json: {exc}")
        return 1
    entries = summary.get("vectors") if isinstance(summary, dict) else None
    if not isinstance(entries, list) or not all(isinstance(e, dict) and isinstance(e.get("vector"), str) for e in entries):
        print("FAIL summary.json has no valid vectors list")
        return 1
    stored = {e["vector"]: e for e in entries}
    ok("summary.json lists each vector once", len(stored) == len(entries) == len(run["vectors"]))
    pubkey = a.pubkey
    for r in run["vectors"]:
        name = r["vector"]
        path = out / r["verdict_file"]
        try:
            v = _load_strict(path)
        except (OSError, jcs.JsonError) as exc:
            ok(f"{name}: verdict file readable", False, str(exc))
            continue
        probs = V.verify_verdict(v, pubkey)
        ok(f"{name}: signature, receipt_id, task_id_hash, passMask, payoutBps, hashes, reasonHash",
           not probs, "; ".join(probs))
        ext = v.get("_ext", {}).get("tactcode") if isinstance(v, dict) and isinstance(v.get("_ext"), dict) else None
        fresh = r["signed_verdict"]["_ext"]["tactcode"]
        if not isinstance(ext, dict):
            ok(f"{name}: verdict matches a fresh evaluation of the archive", False, "no _ext.tactcode block")
        else:
            same = (v.get("verdict") == r["stipulatio"]["verdict"] and v.get("reason_code") == r["stipulatio"]["reason_code"]
                    and ext.get("checks") == fresh["checks"]
                    and ext.get("program_hash") == r["hashes"]["program_hash"]
                    and ext.get("contract_hash") == r["hashes"]["contract_hash"]
                    and ext.get("result_digest") == r["hashes"]["result_digest"]
                    and ext.get("outside_verdict") == fresh["outside_verdict"])
            ok(f"{name}: verdict matches a fresh evaluation of the archive", same,
               f"{v.get('verdict')} / {v.get('reason_code')}")
        s = stored.get(name)
        summary_same = (isinstance(s, dict) and s.get("agree") is True and r["agree"]
                        and s.get("stipulatio") == r["stipulatio"]
                        and s.get("expected") == jcs.plain(r["expected"])
                        and s.get("hashes") == r["hashes"]
                        and s.get("checks") == jcs.plain(r["checks"]))
        ok(f"{name}: summary matches a fresh evaluation and the published dry-run output", summary_same)
        try:
            prog = jcs.loads((out / "programs" / f"{name}.json").read_bytes())
            want = ext.get("program_hash") if isinstance(ext, dict) else fresh["program_hash"]
            ok(f"{name}: program_hash matches the stored program", V.program_hash(prog) == want)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            ok(f"{name}: stored program readable", False, str(exc))
    failed = len(problems)
    print(f"{checks - failed}/{checks} checks passed")
    return 1 if failed else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m stipulatio", description=LABEL)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="evaluate a JSON-input program and sign a verdict")
    c.add_argument("--program", required=True)
    c.add_argument("--input")
    c.add_argument("--contract")
    c.add_argument("--contract-hash")
    c.add_argument("--ts", default=A.DEFAULT_TS)
    c.add_argument("--kid", default="stipulatio-json-input-test-ed25519-01")
    c.add_argument("--sign-seed-file")
    c.add_argument("--out")
    vv = sub.add_parser("verify-verdict", help="verify one signed verdict offline")
    vv.add_argument("verdict")
    vv.add_argument("--pubkey")
    ak = sub.add_parser("agentkoin", help="run or verify AgentKoin's offline verify-bundle fixture archive")
    aksub = ak.add_subparsers(dest="akcmd", required=True)
    r = aksub.add_parser("run")
    r.add_argument("archive")
    r.add_argument("--out", required=True)
    r.add_argument("--ts", default=A.DEFAULT_TS)
    r.add_argument("--kid", default=A.DEFAULT_KID)
    r.add_argument("--sign-seed-file")
    v = aksub.add_parser("verify")
    v.add_argument("archive")
    v.add_argument("--out", required=True)
    v.add_argument("--pubkey")
    a = ap.parse_args(argv)
    if a.cmd == "check":
        return cmd_check(a)
    if a.cmd == "verify-verdict":
        return cmd_verify_verdict(a)
    return cmd_agentkoin_run(a) if a.akcmd == "run" else cmd_agentkoin_verify(a)


if __name__ == "__main__":
    sys.exit(main())
