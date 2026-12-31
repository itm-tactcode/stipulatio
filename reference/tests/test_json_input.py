"""Tests for the Stipulatio JSON-input reference checker and the AgentKoin offline runner.

Run from the repository root:  python3 -m pytest reference/tests
or:                            python3 -m unittest discover -s reference/tests
Stdlib only.
"""

import copy
import gzip
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REFERENCE = Path(__file__).resolve().parents[1]
ROOT = REFERENCE.parent
sys.path.insert(0, str(REFERENCE))

from stipulatio import agentkoin as A
from stipulatio import ed25519, jcs
from stipulatio import verdict as V
from stipulatio import x402 as X
from stipulatio.json_checks import ProgramInvalid, evaluate, validate_program

ARCHIVE = REFERENCE / "agentkoin-fixtures" / "fixtures.tar.gz"

EXPECTED = {
    "pass-mainnet-job4": ("PASS", "SPEC_MATCH", 63, 10000),
    "fail-status-mismatch": ("FAIL", "SPEC_MISMATCH", 1, 0),
    "indeterminate-missing-evidence": ("INDETERMINATE", "MISSING_EVIDENCE", 1, 0),
    "fail-request-binding-swap.withoutRequestBinding": ("PASS", "SPEC_MATCH", 7, 10000),
    "fail-request-binding-swap.withRequestBinding": ("FAIL", "SPEC_MISMATCH", 7, 0),
    "request-binding-wrong-answer.pass-structural-wrong-answer": ("PASS", "SPEC_MATCH", 15, 10000),
    "request-binding-wrong-answer.fail-content-check": ("FAIL", "SPEC_MISMATCH", 15, 0),
}


def program(checks, **extra):
    p = {"program_format": "tactcode-rules/1",
         "input": {"kind": "file", "media_type": "application/json"},
         "checks": checks, "combine": "all"}
    p.update(extra)
    return jcs.loads(json.dumps(p))


def check(cid, ctype, **params):
    return {"id": cid, "type": ctype, "params": params}


def run_cli(*args, cwd=REFERENCE):
    return subprocess.run([sys.executable, "-m", "stipulatio", *args], cwd=cwd,
                          capture_output=True, text=True)


def repack(files: dict) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        for name in sorted(files):
            info = tarfile.TarInfo(name)
            info.size = len(files[name])
            tf.addfile(info, io.BytesIO(files[name]))
    return gzip.compress(raw.getvalue(), mtime=0)


def flip_byte(data: bytes, needle: bytes) -> bytes:
    i = data.index(needle)
    b = bytearray(data)
    b[i] = b[i] ^ 0x01
    return bytes(b)


class AgentKoinVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = A.run(ARCHIVE)
        cls.by_name = {v["vector"]: v for v in cls.result["vectors"]}

    def test_manifest(self):
        m = self.result["manifest"]
        self.assertTrue(m["ok"])
        self.assertEqual(len(m["files"]), 11)
        self.assertTrue(m["content_ok"])
        self.assertEqual(m["fixtures_json_sha256"],
                         "b96411196589c13d9211762d899309898f26d59fc249e14863ae811a43118e1d")
        self.assertEqual(hashlib.sha256(ARCHIVE.read_bytes()).hexdigest(),
                         "e7adc735bac41f7b7c63c097facf0b7d319337c5c69f4c19c7a730665df6511a")

    def test_seven_vectors(self):
        self.assertEqual(len(self.result["vectors"]), 7)
        self.assertEqual(set(self.by_name), set(EXPECTED))
        for name, (verdict, reason, mask, payout) in EXPECTED.items():
            with self.subTest(name):
                v = self.by_name[name]
                s = v["stipulatio"]
                self.assertEqual((s["verdict"], s["reason_code"], s["passMask"], s["payoutBps"]),
                                 (verdict, reason, mask, payout))
                self.assertTrue(v["agree"])
                self.assertTrue(v["check_rows_agree"])
                self.assertTrue(v["hashes_ok"])
                self.assertTrue(v["artifact_matches_payload"])

    def test_signed_verdicts_verify(self):
        for v in self.result["vectors"]:
            with self.subTest(v["vector"]):
                self.assertEqual(V.verify_verdict(v["signed_verdict"], V.TEST_PUBLIC), [])
                ext = v["signed_verdict"]["_ext"]["tactcode"]
                self.assertEqual(ext["program_hash"], V.program_hash(v["program"]))
                self.assertEqual(ext["result_digest"], "sha256:" + v["hashes"]["artifact_stored_sha256"][2:])

    def test_fifth_fixture_structural_pass_content_fail(self):
        a = self.by_name["request-binding-wrong-answer.pass-structural-wrong-answer"]
        b = self.by_name["request-binding-wrong-answer.fail-content-check"]
        self.assertEqual(a["stipulatio"]["verdict"], "PASS")
        self.assertEqual([c["status"] for c in a["checks"]], ["pass"] * 4)
        self.assertEqual(b["stipulatio"]["verdict"], "FAIL")
        first_four = b["checks"][:4]
        self.assertEqual([c["id"] for c in first_four],
                         ["artifact-fields", "artifact-status-ok", "artifact-sha256", "request-binding"])
        self.assertTrue(all(c["status"] == "pass" for c in first_four))
        self.assertEqual([c["class"] for c in first_four], ["structural", "value", "structural", "structural"])
        last = b["checks"][4]
        self.assertEqual((last["id"], last["type"], last["status"]), ("translation-hello", "json.equals", "fail"))
        self.assertEqual(b["stipulatio"]["payoutBps"], 0)
        # Same deliverable bytes in both variants.
        self.assertEqual(a["hashes"]["result_digest"], b["hashes"]["result_digest"])

    def test_missing_evidence_separate_from_refund_policy(self):
        v = self.by_name["indeterminate-missing-evidence"]
        sv = v["signed_verdict"]
        self.assertEqual(sv["verdict"], "INDETERMINATE")
        self.assertEqual(sv["reason_code"], "MISSING_EVIDENCE")
        self.assertEqual(sv["confidence"], 0)
        self.assertEqual(v["declared_settlement_policy"], "refund-client-on-indeterminate")
        self.assertEqual(v["settlement"], "not decided by the verdict")
        text = json.dumps(sv)
        self.assertNotIn("refund", text)
        self.assertNotIn("settlementPolicy", text)
        self.assertEqual(sv["_ext"]["tactcode"]["checks"][1]["passed"], False)

    def test_cli_run_and_verify(self):
        with tempfile.TemporaryDirectory() as d:
            r = run_cli("agentkoin", "run", str(ARCHIVE), "--out", d)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("7/7 vectors agree", r.stdout)
            self.assertIn("request-binding-wrong-answer.fail-content-check: FAIL / SPEC_MISMATCH", r.stdout)
            v = run_cli("agentkoin", "verify", str(ARCHIVE), "--out", d)
            self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
            self.assertIn("30/30 checks passed", v.stdout)
            # Tamper with a stored verdict.
            p = Path(d) / "verdicts" / "fail-status-mismatch.json"
            doc = json.loads(p.read_text())
            doc["verdict"] = "PASS"
            p.write_text(json.dumps(doc))
            v = run_cli("agentkoin", "verify", str(ARCHIVE), "--out", d)
            self.assertEqual(v.returncode, 1)
            self.assertIn("FAIL fail-status-mismatch", v.stdout)

    def test_cli_output_is_deterministic(self):
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            run_cli("agentkoin", "run", str(ARCHIVE), "--out", d1)
            run_cli("agentkoin", "run", str(ARCHIVE), "--out", d2)
            for p in sorted(Path(d1).rglob("*.json")):
                self.assertEqual(p.read_bytes(), (Path(d2) / p.relative_to(d1)).read_bytes(), p.name)

    def test_extracted_directory_input(self):
        with tempfile.TemporaryDirectory() as d:
            files = A.read_archive(ARCHIVE)
            for name, data in files.items():
                p = Path(d) / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            r = A.run(d)
            self.assertEqual(sum(v["agree"] for v in r["vectors"]), 7)


class ArchiveTampering(unittest.TestCase):
    def setUp(self):
        self.files = A.read_archive(ARCHIVE)

    def assert_rejected(self, files):
        with self.assertRaises(A.ArchiveError):
            A.run(repack(files))

    def test_tampered_manifest_byte(self):
        f = dict(self.files)
        f["manifest.json"] = f["manifest.json"].replace(b"f81153551b7effc1", b"f81153551b7effc2")
        self.assert_rejected(f)

    def test_tampered_deliverable_byte(self):
        f = dict(self.files)
        f["artifacts/request-binding-wrong-answer.json"] = f["artifacts/request-binding-wrong-answer.json"].replace(
            b"thank you", b"thank you ")
        self.assert_rejected(f)

    def test_tampered_criteria_byte(self):
        f = dict(self.files)
        f["fixtures.json"] = f["fixtures.json"].replace(b'"equals": "hello"', b'"equals": "hellp"')
        self.assertNotEqual(f["fixtures.json"], self.files["fixtures.json"])
        self.assert_rejected(f)

    def test_tampered_expected_byte(self):
        f = dict(self.files)
        data = f["expected/fail-status-mismatch.json"]
        f["expected/fail-status-mismatch.json"] = data.replace(b'"FAIL"', b'"PASS"', 1)
        self.assert_rejected(f)

    def test_unlisted_file(self):
        f = dict(self.files)
        f["extra.json"] = b"{}"
        self.assert_rejected(f)

    def test_missing_file(self):
        f = dict(self.files)
        del f["artifacts/pass-mainnet-job4.json"]
        self.assert_rejected(f)

    def test_path_traversal_member(self):
        f = dict(self.files)
        f["../escape.json"] = b"{}"
        self.assert_rejected(f)

    def test_not_an_archive(self):
        with self.assertRaises(A.ArchiveError):
            A.run(b"not a gzip stream")

    def test_cli_reports_rejection(self):
        with tempfile.TemporaryDirectory() as d:
            f = dict(self.files)
            f["fixtures.json"] += b" "
            p = Path(d) / "bad.tar.gz"
            p.write_bytes(repack(f))
            r = run_cli("agentkoin", "run", str(p), "--out", str(Path(d) / "out"))
            self.assertEqual(r.returncode, 2)
            self.assertIn("archive rejected", r.stderr)


class VerdictTampering(unittest.TestCase):
    def setUp(self):
        run = A.run(ARCHIVE)
        self.v = run["vectors"][0]["signed_verdict"]

    def test_signature_byte(self):
        v = copy.deepcopy(self.v)
        sig = v["sig"]
        v["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
        self.assertTrue(V.verify_verdict(v))

    def test_check_row_edit(self):
        v = copy.deepcopy(self.v)
        v["_ext"]["tactcode"]["checks"][0]["passed"] = False
        self.assertTrue(V.verify_verdict(v))

    def test_passmask_edit(self):
        v = copy.deepcopy(self.v)
        v["_ext"]["tactcode"]["outside_verdict"]["passMask"] = 0
        probs = V.verify_verdict(v)
        self.assertTrue(any("passMask" in p or "task_id_hash" in p for p in probs))

    def test_reason_code_edit(self):
        v = copy.deepcopy(self.v)
        v["reason_code"] = "SPEC_MISMATCH"
        self.assertTrue(V.verify_verdict(v))

    def test_wrong_key(self):
        other = ed25519.public_key(bytes(range(32))).hex()
        self.assertTrue(V.verify_verdict(self.v, other))

    def test_small_order_key_rejected(self):
        identity = b"\x01" + b"\x00" * 31
        self.assertFalse(ed25519.verify(identity, b"msg", b"\x00" * 64))

    def test_rfc8032_test1(self):
        self.assertEqual(ed25519.public_key(V.TEST_SEED).hex(), V.TEST_PUBLIC)
        self.assertEqual(ed25519.sign(V.TEST_SEED, b"").hex(),
                         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
                         "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")


class JsonLoader(unittest.TestCase):
    def assertMalformed(self, raw, checks=None):
        p = program(checks or [check("c", "json.required", paths=[""])])
        r = evaluate(p, raw if isinstance(raw, bytes) else raw.encode())
        self.assertEqual((r["verdict"], r["reason_code"]), ("FAIL", "OUTPUT_MALFORMED"), raw)

    def test_malformed_inputs(self):
        for raw in [b"{", b"[1,]", b'{"a":1} x', b"", b"\xff\xfe", b'{"a": NaN}', b"[Infinity]",
                    b'{"a": 1, "a": 2}', b'{"o": {"k": 1, "k": 2}}', b'"\\ud800"', b"+1", b"01", b".5",
                    b"[" * 33 + b"]" * 33, b"tru"]:
            with self.subTest(raw):
                self.assertMalformed(raw)

    def test_depth_32_allowed(self):
        r = evaluate(program([check("c", "json.schema", schema=True)]), b"[" * 32 + b"]" * 32)
        self.assertEqual(r["verdict"], "PASS")

    def test_bom(self):
        p = program([check("c", "json.equals", path="/a", equals=1)])
        self.assertEqual(evaluate(p, b'\xef\xbb\xbf{"a":1}')["verdict"], "PASS")
        self.assertEqual(evaluate(p, b'\xef\xbb\xbf\xef\xbb\xbf{"a":1}')["reason_code"], "OUTPUT_MALFORMED")

    def test_absent_and_oversize(self):
        p = program([check("c", "json.required", paths=[""])])
        self.assertEqual(evaluate(p, None)["reason_code"], "OUTPUT_ABSENT")
        p = program([check("c", "json.required", paths=[""])], limits={"input_bytes": 3})
        self.assertEqual(evaluate(p, b'{"a":1}')["reason_code"], "OUTPUT_MALFORMED")
        self.assertEqual(evaluate(p, b"[1]")["verdict"], "PASS")

    def test_numbers_exact(self):
        cases = [
            ({"path": "/a", "equals": 1}, b'{"a": 1.0}', True),
            ({"path": "/a", "equals": 1}, b'{"a": 1e0}', True),
            ({"path": "/a", "equals": 0}, b'{"a": -0}', True),
            ({"path": "/a", "equals": 1}, b'{"a": true}', False),
            ({"path": "/a", "equals": True}, b'{"a": 1}', False),
            ({"path": "/a", "equals": "1"}, b'{"a": 1}', False),
            ({"path": "/a", "equals": 0.1}, b'{"a": 0.10}', True),
            ({"path": "/a", "equals": 9007199254740993}, b'{"a": 9007199254740992}', False),
            ({"path": "/a", "equals": [1, {"b": 2.0}]}, b'{"a": [1.0, {"b": 2}]}', True),
            ({"path": "/a", "equals": None}, b'{"a": null}', True),
        ]
        for params, raw, want in cases:
            with self.subTest(raw=raw, params=params):
                r = evaluate(program([check("c", "json.equals", **params)]), raw)
                self.assertEqual(r["verdict"] == "PASS", want)

    def test_jcs_numbers_match_ecmascript(self):
        node = shutil.which("node")
        vectors = {"1e30": "1e+30", "4.50": "4.5", "2e-3": "0.002", "1e-7": "1e-7", "0.000001": "0.000001",
                   "333333333.33333329": "333333333.3333333", "-0.0": "0", "1e21": "1e+21",
                   "5e-324": "5e-324", "100.0": "100", "123456789012345678901234567890": "123456789012345678901234567890"}
        for lit, want in vectors.items():
            self.assertEqual(jcs.canonicalize(jcs.loads(lit)).decode(), want, lit)
        if node:
            lits = [repr(i / 7) for i in range(1, 500)] + [f"1e{e}" for e in range(-320, 309)]
            out = subprocess.run([node, "-e", "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{"
                                  "for (const l of s.split('\\n')) if (l) console.log(JSON.stringify(Number(l)))})"],
                                 input="\n".join(lits), capture_output=True, text=True).stdout.split("\n")
            for lit, want in zip(lits, out):
                self.assertEqual(jcs.canonicalize(jcs.loads(lit)).decode(), want, lit)

    def test_jcs_key_order_utf16(self):
        doc = jcs.loads('{"\\uff01": 1, "\\ud83d\\ude00": 2, "a": 3}')
        self.assertEqual(jcs.canonicalize(doc).decode(), '{"a":3,"\U0001f600":2,"\uff01":1}')


class Pointers(unittest.TestCase):
    def result(self, path, raw):
        return evaluate(program([check("c", "json.equals", path=path, equals=1)]), raw)["verdict"]

    def test_array_indexes(self):
        raw = b'{"a": [1, 2]}'
        self.assertEqual(self.result("/a/0", raw), "PASS")
        for p in ["/a/01", "/a/-", "/a/2", "/a/-1", "/a/x"]:
            self.assertEqual(self.result(p, raw), "FAIL", p)

    def test_escapes(self):
        raw = b'{"a/b": 1, "c~d": 1, "": 1}'
        self.assertEqual(self.result("/a~1b", raw), "PASS")
        self.assertEqual(self.result("/c~0d", raw), "PASS")
        self.assertEqual(self.result("/", raw), "PASS")

    def test_bad_pointer_invalid_program(self):
        for p in ["a", "/a~", "/a~2", 3, None]:
            with self.subTest(p), self.assertRaises(ProgramInvalid):
                validate_program(program([check("c", "json.equals", path=p, equals=1)]))

    def test_traversal_like_tokens_are_names(self):
        raw = b'{"..": {"etc": 1}, "/etc/passwd": 1}'
        self.assertEqual(self.result("/../etc", raw), "PASS")
        self.assertEqual(self.result("/~1etc~1passwd", raw), "PASS")
        self.assertEqual(self.result("/etc", raw), "FAIL")

    def test_missing_and_null(self):
        r = evaluate(program([check("c", "json.required", paths=["/a", "/b"])]), b'{"a": null}')
        self.assertEqual(r["verdict"], "FAIL")
        self.assertIn("missing /b", r["rows"][0]["detail"])
        r = evaluate(program([check("c", "json.required", paths=["/a"])]), b'{"a": null}')
        self.assertEqual(r["verdict"], "PASS")
        r = evaluate(program([check("c", "json.required", paths=[""])]), b"5")
        self.assertEqual(r["verdict"], "FAIL")


class Checks(unittest.TestCase):
    def test_contains(self):
        p = program([check("c", "json.contains", text="ell")])
        self.assertEqual(evaluate(p, b'"hello"')["verdict"], "PASS")
        p = program([check("c", "json.contains", text='"a": 1')])
        self.assertEqual(evaluate(p, b'{"a": 1}')["verdict"], "PASS")
        self.assertEqual(evaluate(p, b'{"a":1}')["verdict"], "FAIL")

    def test_hash_stored_vs_jcs(self):
        pretty = b'{\n  "b": 1,\n  "a": 2\n}'
        canon = hashlib.sha256(b'{"a":2,"b":1}').hexdigest()
        stored = hashlib.sha256(pretty).hexdigest()
        self.assertNotEqual(canon, stored)
        self.assertEqual(evaluate(program([check("c", "json.sha256", equals="0x" + canon)]), pretty)["verdict"], "PASS")
        self.assertEqual(evaluate(program([check("c", "json.sha256", equals=canon, over="jcs")]), pretty)["verdict"], "PASS")
        self.assertEqual(evaluate(program([check("c", "json.sha256", equals=stored, over="stored")]), pretty)["verdict"], "PASS")
        self.assertEqual(evaluate(program([check("c", "json.sha256", equals=stored)]), pretty)["verdict"], "FAIL")
        self.assertEqual(evaluate(program([check("c", "bytes.sha256_equals", expected=stored)]), pretty)["verdict"], "PASS")
        self.assertEqual(evaluate(program([check("c", "bytes.sha256_equals", expected=canon)]), pretty)["verdict"], "FAIL")
        # A top-level string is hashed as its UTF-8 bytes, not as its JSON literal.
        s = b'"hello"'
        self.assertEqual(evaluate(program([check("c", "json.sha256", equals=hashlib.sha256(b"hello").hexdigest())]), s)["verdict"], "PASS")
        self.assertEqual(evaluate(program([check("c", "json.sha256", equals=hashlib.sha256(s).hexdigest(), over="jcs")]), s)["verdict"], "PASS")

    def test_contract_hash_is_stored_bytes(self):
        a = b'{"x":1,"y":2}'
        b = b'{ "y": 2, "x": 1 }'
        self.assertEqual(jcs.canonicalize(jcs.loads(a)), jcs.canonicalize(jcs.loads(b)))
        self.assertNotEqual(V.sha256_tag(a), V.sha256_tag(b))

    def test_evidence(self):
        p = program([check("s", "json.equals", path="/status", equals="ok"),
                     check("e", "json.evidence", path="/artifacts/report")])
        r = evaluate(p, b'{"status":"ok","artifacts":{}}')
        self.assertEqual((r["verdict"], r["reason_code"], r["missing"]), ("INDETERMINATE", "MISSING_EVIDENCE", ["e"]))
        r = evaluate(p, b'{"status":"ok","artifacts":{"report":{}}}')
        self.assertEqual(r["verdict"], "PASS")
        # A failed check wins over missing evidence.
        r = evaluate(p, b'{"status":"bad","artifacts":{}}')
        self.assertEqual((r["verdict"], r["reason_code"]), ("FAIL", "SPEC_MISMATCH"))

    def test_schema_subset(self):
        schema = {"type": "object", "required": ["n"], "additionalProperties": False,
                  "properties": {"n": {"type": "integer", "minimum": 0}, "tags": {"type": "array", "uniqueItems": True}}}
        p = program([check("c", "json.schema", schema=schema)])
        self.assertEqual(evaluate(p, b'{"n": 1.0}')["verdict"], "PASS")
        for raw in [b'{"n": 1.5}', b'{"n": -1}', b'{}', b'{"n": 1, "x": 2}', b'{"n": 1, "tags": [1, 1.0]}', b'[]']:
            self.assertEqual(evaluate(p, raw)["verdict"], "FAIL", raw)
        for bad in [{"pattern": "a"}, {"$ref": "#"}, {"allOf": []}, {"type": "numbr"}, {"minItems": -1}]:
            with self.subTest(bad), self.assertRaises(ProgramInvalid):
                validate_program(program([check("c", "json.schema", schema=bad)]))

    def test_invalid_programs(self):
        bad = [
            program([check("c", "json.unknown")]),
            program([check("c", "dataset.row_count", min_rows=1)]),
            program([check("c", "json.equals", path="/a")]),
            program([check("c", "json.equals", path="/a", equals=1, extra=2)]),
            program([check("c", "json.sha256", equals="xyz")]),
            program([check("c", "bytes.sha256_equals", expected="AB" * 32)]),
            program([check("c", "json.required", paths=[])]),
            program([check("c", "json.contains", text="")]),
            program([check("c", "json.sha256", equals="00" * 32, over="tree")]),
            program([check("a", "json.required", paths=[""]), check("a", "json.required", paths=[""])]),
            program([]),
            program([check("c", "json.required", paths=[""])], combine="any"),
            {"program_format": "tactcode-rules/1", "input": {"kind": "file", "media_type": "text/csv"},
             "checks": [check("c", "json.required", paths=[""])]},
        ]
        for p in bad:
            with self.subTest(p), self.assertRaises(ProgramInvalid):
                validate_program(p)

    def test_unknown_source_type_is_program_invalid(self):
        prog, notes = A.translate({"schema": "verify-bundle-criteria/v1",
                                   "checks": [{"id": "x", "type": "rubric"}]})
        with self.assertRaises(ProgramInvalid):
            validate_program(prog)
        self.assertIsNone(notes[0]["mapped_type"])

    def test_cli_check(self):
        with tempfile.TemporaryDirectory() as d:
            prog = Path(d) / "p.json"
            prog.write_text(json.dumps({"program_format": "tactcode-rules/1",
                                        "input": {"kind": "file", "media_type": "application/json"},
                                        "checks": [check("c", "json.equals", path="/a", equals=1)]}))
            inp = Path(d) / "d.json"
            inp.write_text('{"a": 1}')
            out = Path(d) / "v.json"
            r = run_cli("check", "--program", str(prog), "--input", str(inp),
                        "--contract-hash", "sha256:" + "00" * 32, "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("PASS / SPEC_MATCH", r.stderr)
            v = run_cli("verify-verdict", str(out))
            self.assertEqual(v.returncode, 0, v.stdout)


PINNED_BASE = "b8d6b4748fc74744f48d34ddb4fc8c7cba67acd2"
EXPECTED_V09_ADDITIONS = (
    "conformance/tree-hash/README.md",
    "conformance/tree-hash/cases.json",
    "examples/worked-vector-04/README.md",
    "examples/worked-vector-04/contract.txt",
    "examples/worked-vector-04/delivery.json",
    "examples/worked-vector-04/expected.json",
    "examples/worked-vector-04/observation.json",
    "examples/worked-vector-04/observer-seed.hex",
    "examples/worked-vector-04/program.json",
    "examples/worked-vector-04/verdict.json",
    "examples/worked-vector-04/verify.py",
)


EXPECTED_DISPUTE_EXAMPLE_ADDITIONS = (
    "examples/dispute-to-payout/README.md",
    "examples/dispute-to-payout/decision.json",
    "examples/dispute-to-payout/delivered.json",
    "examples/dispute-to-payout/dispute.json",
    "examples/dispute-to-payout/program.json",
    "examples/dispute-to-payout/public-keys.json",
    "examples/dispute-to-payout/resolution.json",
    "examples/dispute-to-payout/settlement-receipt.json",
    "examples/dispute-to-payout/verdict.json",
    "examples/dispute-to-payout/verify_standalone.py",
)


class ExistingVectorsUnchanged(unittest.TestCase):
    def test_worked_vectors(self):
        for n, count in (("worked-vector-01", "15/15"), ("worked-vector-02", "21/21")):
            d = ROOT / "examples" / n
            r = subprocess.run([sys.executable, "verify.py"], cwd=d, capture_output=True, text=True)
            if r.returncode != 0 and "cryptography" in r.stderr:
                self.skipTest("worked vector verifier needs the cryptography package")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn(count + " checks passed", r.stdout)

    def test_v08_files_unchanged_except_additions(self):
        def git(*args):
            return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)

        base = PINNED_BASE
        if git("cat-file", "-e", base + "^{commit}").returncode != 0:
            base = "main"
            if git("rev-parse", "--verify", "--quiet", "main^{commit}").returncode != 0:
                self.fail(f"cannot check existing examples and conformance files: neither commit {PINNED_BASE} "
                          f"nor a local main ref is available")

        def changes(rev, *paths):
            r = git("diff", "--no-renames", "--name-status", "-z", rev, "--", *paths)
            if r.returncode != 0:
                self.fail(f"git diff against {rev} failed: {r.stderr.strip()}")
            parts = r.stdout.split("\0")
            if parts and parts[-1] == "":
                parts.pop()
            return list(zip(parts[0::2], parts[1::2]))

        protected = ("examples/worked-vector-01", "examples/worked-vector-02", "conformance/v0")
        u = git("ls-files", "--others", "--exclude-standard", "-z", "--", "examples", "conformance")
        if u.returncode != 0:
            self.fail(f"git ls-files failed: {u.stderr.strip()}")
        untracked = [x for x in u.stdout.split("\0") if x]

        diff = changes(base, "examples", "conformance")
        changed = [f"{status} {path}" for status, path in diff if status != "A"]
        self.assertEqual(changed, [], "existing examples or conformance files were changed or removed")

        expected = set(EXPECTED_V09_ADDITIONS) | set(EXPECTED_DISPUTE_EXAMPLE_ADDITIONS)
        added = {path for status, path in diff if status == "A"} | set(untracked)
        self.assertEqual(sorted(added - expected), [], "unexpected new examples or conformance files")

        touched = [f"{status} {path}" for status, path in diff
                   if any(path == d or path.startswith(d + "/") for d in protected)]
        touched += [f"untracked {path}" for path in untracked
                    if any(path == d or path.startswith(d + "/") for d in protected)]
        self.assertEqual(touched, [], "worked vectors 01 and 02 and conformance/v0 must not change")

def resign(v: dict, seed: bytes = V.TEST_SEED) -> dict:
    """Recompute task_id_hash, receipt_id and the signature after editing a verdict."""
    import base64
    v = copy.deepcopy(v)
    ext = v["_ext"]["tactcode"]
    fields = list(V.PREIMAGE_FIELDS) + [k for k in ("x402", "sig_suite") if k in ext]
    v["task_id_hash"] = V.jcs_tag({k: ext[k] for k in fields})
    core = {k: v[k] for k in V.CORE_FIELDS}
    digest = hashlib.sha256(jcs.canonicalize(core)).digest()
    v["receipt_id"] = "sha256:" + digest.hex()
    v["sig"] = base64.urlsafe_b64encode(ed25519.sign(seed, digest)).rstrip(b"=").decode()
    return v


class ReviewRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = A.run(ARCHIVE)
        cls.failing = next(v["signed_verdict"] for v in cls.result["vectors"] if v["vector"] == "fail-status-mismatch")
        cls.passing = next(v["signed_verdict"] for v in cls.result["vectors"] if v["vector"] == "pass-mainnet-job4")

    def test_b1_control_characters_lowercase_hex(self):
        expected = {0x00: "\\u0000", 0x01: "\\u0001", 0x0b: "\\u000b", 0x0e: "\\u000e", 0x0f: "\\u000f",
                    0x1a: "\\u001a", 0x1b: "\\u001b", 0x1c: "\\u001c", 0x1d: "\\u001d", 0x1e: "\\u001e",
                    0x1f: "\\u001f", 0x08: "\\b", 0x09: "\\t", 0x0a: "\\n", 0x0c: "\\f", 0x0d: "\\r"}
        for cp in range(0x20):
            want = '"' + expected.get(cp, "\\u%04x" % cp) + '"'
            self.assertEqual(jcs.canonicalize(chr(cp)).decode(), want, hex(cp))
        for cp in (0x0b, 0x0e, 0x0f, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f):
            out = jcs.canonicalize({"k": "a" + chr(cp)}).decode()
            self.assertEqual(out, '{"k":"a\\u%04x"}' % cp)
            self.assertEqual(out, out.lower())

    def test_b2_resigned_fail_with_payout_or_bogus_hashes(self):
        self.assertEqual(V.verify_verdict(self.failing, V.TEST_PUBLIC), [])
        v = copy.deepcopy(self.failing)
        o = v["_ext"]["tactcode"]["outside_verdict"]
        o["payoutBps"] = 10000
        o["deliverableHash"] = "0x" + "00" * 32
        o["resultDigest"] = "0x" + "ff" * 32
        probs = V.verify_verdict(resign(v), V.TEST_PUBLIC)
        self.assertTrue(any("payoutBps" in p for p in probs), probs)
        self.assertTrue(any("deliverableHash" in p for p in probs), probs)
        self.assertTrue(any("resultDigest" in p for p in probs), probs)
        for field, value in (("payoutBps", 10000), ("deliverableHash", "0x" + "00" * 32),
                             ("resultDigest", "0x" + "ff" * 32)):
            v = copy.deepcopy(self.failing)
            v["_ext"]["tactcode"]["outside_verdict"][field] = value
            self.assertTrue(V.verify_verdict(resign(v), V.TEST_PUBLIC), field)
        v = copy.deepcopy(self.passing)
        v["_ext"]["tactcode"]["outside_verdict"]["payoutBps"] = 0
        self.assertTrue(V.verify_verdict(resign(v), V.TEST_PUBLIC))

    def test_b2_boolean_integers_rejected(self):
        v = copy.deepcopy(self.passing)  # confidence 1, passMask 63 -> use a verdict with passMask 1
        one = next(x["signed_verdict"] for x in self.result["vectors"] if x["vector"] == "fail-status-mismatch")
        self.assertEqual(one["_ext"]["tactcode"]["outside_verdict"]["passMask"], 1)
        v = copy.deepcopy(one)
        v["confidence"] = True
        v["_ext"]["tactcode"]["outside_verdict"]["passMask"] = True
        probs = V.verify_verdict(resign(v), V.TEST_PUBLIC)
        self.assertTrue(any("confidence" in p for p in probs), probs)
        self.assertTrue(any("passMask" in p for p in probs), probs)
        v = copy.deepcopy(self.passing)
        v["_ext"]["tactcode"]["outside_verdict"]["payoutBps"] = True
        self.assertTrue(any("payoutBps" in p for p in V.verify_verdict(resign(v), V.TEST_PUBLIC)))
        indet = next(x["signed_verdict"] for x in self.result["vectors"] if x["vector"] == "indeterminate-missing-evidence")
        v = copy.deepcopy(indet)
        v["confidence"] = False
        self.assertTrue(any("confidence" in p for p in V.verify_verdict(resign(v), V.TEST_PUBLIC)))

    def _fresh_out(self, d):
        r = run_cli("agentkoin", "run", str(ARCHIVE), "--out", d)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_b2_cli_rejects_resigned_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            self._fresh_out(d)
            p = Path(d) / "verdicts" / "fail-status-mismatch.json"
            v = json.loads(p.read_text())
            o = v["_ext"]["tactcode"]["outside_verdict"]
            o["payoutBps"] = 10000
            o["deliverableHash"] = "0x" + "00" * 32
            o["resultDigest"] = "0x" + "ff" * 32
            p.write_text(json.dumps(resign(v)))
            for extra in ([], ["--pubkey", V.TEST_PUBLIC]):
                r = run_cli("agentkoin", "verify", str(ARCHIVE), "--out", d, *extra)
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn("FAIL fail-status-mismatch", r.stdout)
            r = run_cli("verify-verdict", str(p))
            self.assertEqual(r.returncode, 1)

    def test_l1_manifest_errors_are_archive_errors(self):
        files = A.read_archive(ARCHIVE)
        base = json.loads(files["manifest.json"])
        for bad_files in (["x"], [{"sha256": "00", "bytes": 1}], [{"path": 3, "sha256": "00", "bytes": 1}],
                          [{"path": "fixtures.json", "sha256": "00", "bytes": True}],
                          [{"path": "fixtures.json", "bytes": 1}], [{"path": "./fixtures.json", "sha256": "00", "bytes": 1}]):
            m = dict(base)
            m["files"] = bad_files
            f = dict(files)
            f["manifest.json"] = json.dumps(m).encode()
            with self.subTest(bad_files), self.assertRaises(A.ArchiveError):
                A.verify_manifest(f)
        f = dict(files)
        f["manifest.json"] = b"[]"
        with self.assertRaises(A.ArchiveError):
            A.verify_manifest(f)

    def test_l1_dot_slash_member_rejected(self):
        files = A.read_archive(ARCHIVE)
        files["./extra.json"] = b"{}"
        with self.assertRaises(A.ArchiveError):
            A.read_archive(repack(files))

    def test_l1_member_count_and_total_size_caps(self):
        files = A.read_archive(ARCHIVE)
        many = dict(files)
        for i in range(A.MAX_MEMBERS + 1):
            many[f"pad/{i:05d}.bin"] = b""
        with self.assertRaises(A.ArchiveError):
            A.read_archive(repack(many))
        big = dict(files)
        chunk = b"\0" * (8 * 1024 * 1024)
        for i in range(A.MAX_TOTAL_BYTES // len(chunk) + 1):
            big[f"pad/{i}.bin"] = chunk
        with self.assertRaises(A.ArchiveError):
            A.read_archive(repack(big))
        with tempfile.TemporaryDirectory() as d:
            for name, data in files.items():
                q = Path(d) / name
                q.parent.mkdir(parents=True, exist_ok=True)
                q.write_bytes(data)
            for i in range(A.MAX_MEMBERS + 1):
                (Path(d) / f"p{i}").write_bytes(b"")
            with self.assertRaises(A.ArchiveError):
                A.read_archive(d)

    def test_l2_summary_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            self._fresh_out(d)
            p = Path(d) / "summary.json"
            s = json.loads(p.read_text())
            for v in s["vectors"]:
                if v["vector"] == "fail-status-mismatch":
                    v["stipulatio"]["verdict"] = "PASS"
                    v["stipulatio"]["payoutBps"] = 10000
            p.write_text(json.dumps(s))
            r = run_cli("agentkoin", "verify", str(ARCHIVE), "--out", d)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("FAIL fail-status-mismatch: summary", r.stdout)

    def test_l2_missing_ext_does_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            self._fresh_out(d)
            (Path(d) / "verdicts" / "fail-status-mismatch.json").write_text("{}")
            r = run_cli("agentkoin", "verify", str(ARCHIVE), "--out", d)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertNotIn("Traceback", r.stderr)
            self.assertIn("no _ext.tactcode block", r.stdout)

    def test_l2_duplicate_keys_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            self._fresh_out(d)
            p = Path(d) / "verdicts" / "fail-status-mismatch.json"
            text = p.read_text()
            p.write_text(text.replace('"verdict": "FAIL",', '"verdict": "PASS",\n  "verdict": "FAIL",', 1))
            self.assertIn('"verdict": "PASS"', p.read_text())
            r = run_cli("agentkoin", "verify", str(ARCHIVE), "--out", d)
            self.assertEqual(r.returncode, 1, r.stdout)
            r = run_cli("verify-verdict", str(p))
            self.assertEqual(r.returncode, 1, r.stdout)
            s = Path(d) / "summary.json"
            s.write_text(s.read_text().replace("{", '{"agree": false,', 1))
            r = run_cli("agentkoin", "verify", str(ARCHIVE), "--out", d)
            self.assertEqual(r.returncode, 1)

    def test_l3_large_exponent_only_matters_for_jcs_hashes(self):
        raw = b'{"ok": true, "big": 1e400}'
        p = program([check("c", "json.equals", path="/ok", equals=True)])
        self.assertEqual(evaluate(p, raw)["verdict"], "PASS")
        p = program([check("c", "bytes.sha256_equals", expected=hashlib.sha256(raw).hexdigest())])
        self.assertEqual(evaluate(p, raw)["verdict"], "PASS")
        p = program([check("c", "json.sha256", equals="00" * 32, over="stored")])
        self.assertEqual(evaluate(p, raw)["verdict"], "FAIL")
        for over in (None, "jcs"):
            params = {"equals": "00" * 32}
            if over:
                params["over"] = over
            r = evaluate(program([check("c", "json.sha256", **params)]), raw)
            self.assertEqual((r["verdict"], r["reason_code"]), ("FAIL", "SPEC_MISMATCH"))
            self.assertIn("cannot compute", r["rows"][0]["detail"])

    def test_l4_evidence_root_pointer_on_primitive(self):
        p = program([check("e", "json.evidence", path="")])
        for raw in (b'"hello"', b"5", b"null", b"{}", b"[]"):
            self.assertEqual(evaluate(p, raw)["verdict"], "PASS", raw)

    def test_l4_native_numbers_in_programs(self):
        p = {"program_format": "tactcode-rules/1", "input": {"kind": "file", "media_type": "application/json"},
             "limits": {"input_bytes": 1000},
             "checks": [check("s", "json.schema", schema={"type": "array", "minItems": 1, "items": {"type": "number", "minimum": 0.5}})]}
        self.assertEqual(evaluate(p, b"[1, 0.5]")["verdict"], "PASS")
        self.assertEqual(evaluate(p, b"[0.25]")["verdict"], "FAIL")
        self.assertEqual(evaluate(p, b"[]")["verdict"], "FAIL")
        bad = copy.deepcopy(p)
        bad["limits"]["input_bytes"] = True
        with self.assertRaises(ProgramInvalid):
            validate_program(bad)
        bad = copy.deepcopy(p)
        bad["checks"][0]["params"]["schema"]["minItems"] = True
        with self.assertRaises(ProgramInvalid):
            validate_program(bad)


if __name__ == "__main__":
    unittest.main()


WV02 = ROOT / "examples" / "worked-vector-02" / "verdict.json"


def with_binding(v: dict, payout: int | None = None) -> dict:
    """Turn a signed verdict into a valid x402 verdict and re-sign it."""
    v = copy.deepcopy(v)
    ext = v["_ext"]["tactcode"]
    x = copy.deepcopy(json.loads(WV02.read_text())["_ext"]["tactcode"]["x402"])
    rows = ext["checks"]
    x["terms"]["requiredTotal"] = max(1, len(rows))
    x["terms"]["criteriaHash"] = "0x" + ext["contract_hash"].split(":", 1)[1]
    n = x["terms"]["requiredTotal"]
    table = [10000 * k // n for k in range(n + 1)]
    x["terms"]["bpsTable"] = hex(sum(b << (16 * k) for k, b in enumerate(table)))
    th = X.terms_hash(x["terms"])
    x["paymentInfo"]["salt"] = str(X.salt_commit_v1(th, x["saltNonce"]))
    ext["x402"] = x
    ext["outside_verdict"]["termsHash"] = th
    ext["outside_verdict"]["paymentInfoHash"] = X.payment_info_hash(x["paymentInfo"], x["chainId"], x["escrow"])
    if payout is None:
        if v["verdict"] == "INDETERMINATE":
            payout = 0
        else:
            payout = table[bin(ext["outside_verdict"]["passMask"]).count("1")] if len(rows) == n else table[0]
    ext["outside_verdict"]["payoutBps"] = payout
    return resign(v)


class X402MemberValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = A.run(ARCHIVE)
        vs = {v["vector"]: v["signed_verdict"] for v in cls.result["vectors"]}
        cls.failing = vs["fail-status-mismatch"]
        cls.passing = vs["pass-mainnet-job4"]
        cls.unknown = vs["indeterminate-missing-evidence"]
        cls.wv02 = json.loads(WV02.read_text())

    def assert_rejected(self, v: dict):
        self.assertTrue(V.verify_verdict(v), "verify_verdict accepted an invalid verdict")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "v.json"
            p.write_text(json.dumps(v))
            r = run_cli("verify-verdict", str(p), "--pubkey", V.TEST_PUBLIC)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def assert_accepted(self, v: dict):
        self.assertEqual(V.verify_verdict(v), [])
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "v.json"
            p.write_text(json.dumps(v))
            r = run_cli("verify-verdict", str(p), "--pubkey", V.TEST_PUBLIC)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_invalid_x402_values_do_not_relax_payout(self):
        partial = copy.deepcopy(self.wv02["_ext"]["tactcode"]["x402"])
        del partial["paymentInfo"]
        malformed = []
        for key, value in (("binding", "other"), ("terms_profile", "unknown"), ("saltNonce", "0x12"),
                           ("chainId", "84532"), ("escrow", "0x1234"), ("terms", {}), ("paymentInfo", [])):
            m = copy.deepcopy(self.wv02["_ext"]["tactcode"]["x402"])
            m[key] = value
            malformed.append(m)
        extra = copy.deepcopy(self.wv02["_ext"]["tactcode"]["x402"])
        extra["extra"] = 1
        malformed.append(extra)
        for base in (self.failing, self.unknown):
            for x in (None, {}, "x", [], 0, partial, *malformed):
                v = copy.deepcopy(base)
                v["_ext"]["tactcode"]["x402"] = x
                v["_ext"]["tactcode"]["outside_verdict"]["payoutBps"] = 10000
                with self.subTest(verdict=base["verdict"], x402=x):
                    self.assert_rejected(resign(v))

    def test_valid_bindings_verify_with_table_payout(self):
        self.assert_accepted(self.wv02)
        for base in (self.failing, self.passing, self.unknown):
            with self.subTest(base["verdict"]):
                self.assert_accepted(with_binding(base))

    def test_valid_binding_wrong_payout_rejected(self):
        bound = with_binding(self.failing)
        self.assertNotEqual(bound["_ext"]["tactcode"]["outside_verdict"]["payoutBps"], 10000)
        for base in (self.failing, self.unknown):
            with self.subTest(base["verdict"]):
                self.assert_rejected(with_binding(base, payout=10000))
        b = with_binding(self.passing, payout=0)
        self.assert_rejected(b)

    def test_binding_hashes_and_absent_member_hashes(self):
        b = with_binding(self.failing)
        b["_ext"]["tactcode"]["outside_verdict"]["termsHash"] = "0x" + "0" * 64
        self.assert_rejected(resign(b))
        b = with_binding(self.failing)
        b["_ext"]["tactcode"]["outside_verdict"]["paymentInfoHash"] = "0x" + "0" * 64
        self.assert_rejected(resign(b))
        b = with_binding(self.failing)
        b["_ext"]["tactcode"]["x402"]["saltNonce"] = "0x" + "1" * 64
        self.assert_rejected(resign(b))
        v = copy.deepcopy(self.failing)
        v["_ext"]["tactcode"]["outside_verdict"]["termsHash"] = "0x" + "0" * 64
        self.assert_rejected(resign(v))


def rehash_rows(v: dict) -> dict:
    """Recompute reasonHash and passMask after editing check rows, then re-sign."""
    ext = v["_ext"]["tactcode"]
    rows = ext["checks"]
    ext["outside_verdict"]["reasonHash"] = "0x" + hashlib.sha256(jcs.canonicalize(rows)).hexdigest()
    mask = 0
    for row in rows:
        if row.get("passed") is True and row.get("type") != "parse":
            mask |= 1 << row["index"]
    ext["outside_verdict"]["passMask"] = mask
    return v


class VerdictConsistency(unittest.TestCase):
    setUpClass = X402MemberValidation.__dict__["setUpClass"]
    assert_rejected = X402MemberValidation.assert_rejected
    assert_accepted = X402MemberValidation.assert_accepted

    def setUp(self):
        self.wv01 = json.loads((ROOT / "examples" / "worked-vector-01" / "verdict.json").read_text())

    def resign_rows(self, v):
        return resign(rehash_rows(copy.deepcopy(v)))

    def test_repro_a_fail_relabelled_pass(self):
        v = copy.deepcopy(self.failing)
        v["verdict"], v["reason_code"] = "PASS", "SPEC_MATCH"
        v["_ext"]["tactcode"]["outside_verdict"]["payoutBps"] = 10000
        self.assert_rejected(resign(v))

    def test_repro_b_rows_disagree_with_verdict(self):
        v = copy.deepcopy(self.passing)
        v["verdict"], v["reason_code"] = "FAIL", "SPEC_MISMATCH"
        v["_ext"]["tactcode"]["outside_verdict"]["payoutBps"] = 0
        self.assert_rejected(resign(v))
        v = copy.deepcopy(self.passing)
        v["_ext"]["tactcode"]["checks"] = []
        self.assert_rejected(self.resign_rows(v))
        v = copy.deepcopy(self.wv02)
        v["verdict"], v["reason_code"] = "FAIL", "SPEC_MISMATCH"
        self.assert_rejected(resign(v))
        v = copy.deepcopy(self.wv02)
        v["_ext"]["tactcode"]["checks"][0]["passed"] = False
        v = rehash_rows(v)
        v["_ext"]["tactcode"]["outside_verdict"]["payoutBps"] = 8000
        self.assert_rejected(resign(v))
        v = copy.deepcopy(self.passing)
        v["_ext"]["tactcode"]["checks"][0]["passed"] = 1
        self.assert_rejected(self.resign_rows(v))

    def test_repro_c_reasons_indexes_ts_and_unknown_fields(self):
        v = copy.deepcopy(self.passing)
        v["reason_code"] = "OUTPUT_ABSENT"
        self.assert_rejected(resign(v))
        for verdict, reason in (("FAIL", "SPEC_MATCH"), ("INDETERMINATE", "SPEC_MISMATCH"),
                                ("PASS", "SPEC_MATCH_PARTIAL"), ("FAIL", "NOT_A_REASON")):
            v = copy.deepcopy(self.failing)
            v["verdict"], v["reason_code"] = verdict, reason
            v["confidence"] = 0 if verdict == "INDETERMINATE" else 1
            with self.subTest(pair=(verdict, reason)):
                self.assert_rejected(resign(v))
        for indexes in ([0, 0], [0, 2], [1, 0, 2], [0, 1, True]):
            v = copy.deepcopy(self.failing)
            rows = v["_ext"]["tactcode"]["checks"]
            rows = rows[:2] if len(indexes) == 2 else rows
            v["_ext"]["tactcode"]["checks"] = rows
            for row, i in zip(rows, indexes):
                row["index"] = i
            with self.subTest(indexes=indexes):
                self.assert_rejected(resign(v))
        for ts in ("yesterday", "2026-02-30T00:00:00Z", "2026-12-23T24:00:00Z", "2026-12-23T00:00:00+00:00",
                   "2026-12-23 00:00:00Z", "2026-13-01T00:00:00Z", 0):
            v = copy.deepcopy(self.passing)
            v["ts"] = ts
            with self.subTest(ts=ts):
                self.assert_rejected(resign(v))
        for ts in ("2026-12-23T00:00:00Z", "2026-12-23T00:00:00.123Z", "2024-02-29T23:59:59.000000Z"):
            v = copy.deepcopy(self.passing)
            v["ts"] = ts
            with self.subTest(ts=ts):
                self.assert_accepted(resign(v))
        v = copy.deepcopy(self.passing)
        v["extra"] = 1
        self.assert_rejected(resign(v))
        v = copy.deepcopy(self.passing)
        v["_ext"]["tactcode"]["extra"] = 1
        self.assert_rejected(resign(v))
        v = copy.deepcopy(self.passing)
        v["_ext"]["other"] = {}
        self.assert_rejected(v)

    def test_existing_signed_verdicts_still_verify(self):
        for path in (ROOT / "conformance" / "v0" / "verdicts" / "pass.json",
                     ROOT / "conformance" / "v0" / "verdicts" / "fail.json",
                     ROOT / "examples" / "worked-vector-01" / "verdict.json", WV02):
            with self.subTest(path.name):
                self.assertEqual(V.verify_verdict(json.loads(path.read_text())), [])

    def test_fail_without_rows(self):
        for reason, ok in (("OUTPUT_ABSENT", True), ("TIMEOUT", True), ("SPEC_MISMATCH", False)):
            v = copy.deepcopy(self.failing)
            v["reason_code"] = reason
            v["_ext"]["tactcode"]["checks"] = []
            v = self.resign_rows(v)
            with self.subTest(reason):
                (self.assert_accepted if ok else self.assert_rejected)(v)

    def test_schema_runtime_and_kid(self):
        v = copy.deepcopy(self.passing)
        v["_ext"]["tactcode"]["schema_id"] = "other"
        self.assert_rejected(resign(v))
        v = copy.deepcopy(self.passing)
        v["_ext"]["tactcode"]["runtime"]["version"] = "9.9.9"
        self.assert_rejected(resign(v))
        v = copy.deepcopy(self.passing)
        v["verifier_kid"] = ""
        self.assert_rejected(resign(v))
