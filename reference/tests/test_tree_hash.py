"""Conformance tests for the directory tree hash (verdict format section 2.1)."""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import unittest
import unicodedata
from pathlib import Path

REF = Path(__file__).resolve().parents[1]
ROOT = REF.parent
sys.path.insert(0, str(REF))

from stipulatio import tree  # noqa: E402

CASES = json.loads((ROOT / "conformance" / "tree-hash" / "cases.json").read_text(encoding="utf-8"))["cases"]


def raw_name(entry) -> bytes:
    if "path_hex" in entry:
        return bytes.fromhex(entry["path_hex"])
    return entry["path"].encode("utf-8")


def build(root: Path, entries) -> bool:
    """Create the entries under root. False if the filesystem cannot hold them."""
    for e in entries:
        parts = raw_name(e).split(b"/")
        target = os.path.join(os.fsencode(root), *parts)
        parent = os.path.dirname(target)
        os.makedirs(parent, exist_ok=True)
        try:
            if e["type"] == "dir":
                os.makedirs(target, exist_ok=True)
            elif e["type"] == "file":
                with open(target, "wb") as fh:
                    fh.write(base64.b64decode(e["content_b64"]))
            elif e["type"] == "symlink":
                os.symlink(e["target"], target)
            elif e["type"] == "fifo":
                os.mkfifo(target)
        except OSError:
            return False
        if e["type"] == "file" and not os.path.lexists(target):
            return False
    # A normalizing or case-insensitive filesystem may merge two entries into one.
    return True


def listed(entries):
    out = []
    for e in entries:
        if e["type"] != "file":
            continue
        name = raw_name(e)
        try:
            path = name.decode("utf-8")
        except UnicodeDecodeError:
            raise tree.TreeError("invalid_utf8_name")
        out.append((path, base64.b64decode(e["content_b64"])))
    return out


class TreeHashConformance(unittest.TestCase):
    def test_cases(self):
        for case in CASES:
            with self.subTest(case["name"]):
                entries = case["entries"]
                expect = case["expect"]
                literal = any(e.get("literal_path") for e in entries)
                outcome = None
                reason = None
                preimage = None
                if literal:
                    try:
                        preimage = tree.listed_preimage(listed(entries))
                        outcome = "ok"
                    except tree.TreeError as exc:
                        outcome, reason = "reject", exc.reason
                else:
                    with tempfile.TemporaryDirectory() as tmp:
                        root = Path(tmp) / "tree"
                        root.mkdir()
                        built = build(root, entries)
                        if built:
                            try:
                                preimage = tree.tree_preimage(root)
                                outcome = "ok"
                            except tree.TreeError as exc:
                                outcome, reason = "reject", exc.reason
                        else:
                            # The filesystem cannot store this tree; check the listed paths instead.
                            try:
                                preimage = tree.listed_preimage(listed(entries))
                                outcome = "ok"
                            except tree.TreeError as exc:
                                outcome, reason = "reject", exc.reason
                self.assertEqual(outcome, expect["outcome"])
                if expect["outcome"] == "ok":
                    self.assertEqual(preimage.hex(), expect["preimage_hex"])
                    self.assertEqual(tree.preimage_problem(preimage), None)
                    self.assertEqual(len(preimage), expect["byte_length"])
                    self.assertEqual("sha256:" + __import__("hashlib").sha256(preimage).hexdigest(),
                                     expect["tree_hash"])
                else:
                    self.assertEqual(reason, expect["reason"])

    def test_nfc_and_nfd_cases_agree(self):
        by_name = {c["name"]: c for c in CASES}
        self.assertEqual(by_name["07_nfc_path"]["expect"]["tree_hash"],
                         by_name["08_nfd_path_same_hash"]["expect"]["tree_hash"])

    def test_preimage_checks(self):
        good = bytes.fromhex(next(c for c in CASES if c["name"] == "01_example")["expect"]["preimage_hex"])
        self.assertIsNone(tree.preimage_problem(good))
        self.assertEqual(tree.preimage_problem(good + b"\n"), "trailing_newline")
        self.assertEqual(tree.preimage_problem(good.replace(b"\n", b"\r\n")), "carriage_return")
        self.assertEqual(tree.preimage_problem(b"not a tree preimage at all"), "bad_line_format")
        lines = good.split(b"\n")
        self.assertEqual(tree.preimage_problem(b"\n".join(reversed(lines))), "not_sorted_or_duplicate")
        nfd = unicodedata.normalize("NFD", "caf\u00e9.txt").encode()
        self.assertEqual(tree.preimage_problem(nfd + b"\t" + b"00" * 32), "path_not_nfc")
        self.assertEqual(tree.preimage_problem(b"../a\t" + b"00" * 32), "dot_or_empty_component")
        self.assertEqual(tree.preimage_problem(b"/a\t" + b"00" * 32), "absolute_path")

    def test_root_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"
            real.mkdir()
            link = Path(tmp) / "link"
            link.symlink_to(real)
            with self.assertRaises(tree.TreeError) as cm:
                tree.tree_preimage(link)
            self.assertEqual(cm.exception.reason, "symlink")


class TreeHashCLI(unittest.TestCase):
    def run_cli(self, *args):
        import subprocess
        return subprocess.run([sys.executable, "-m", "stipulatio", *args], cwd=REF,
                              capture_output=True, text=True)

    def test_tree_hash_command(self):
        by_name = {c["name"]: c for c in CASES}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tree"
            root.mkdir()
            self.assertTrue(build(root, by_name["01_example"]["entries"]))
            r = self.run_cli("tree-hash", str(root))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), by_name["01_example"]["expect"]["tree_hash"])
            bad = Path(tmp) / "bad"
            bad.mkdir()
            (bad / "a.txt").write_bytes(b"a")
            (bad / "link").symlink_to("a.txt")
            r = self.run_cli("tree-hash", str(bad))
            self.assertEqual(r.returncode, 2)
            self.assertIn("symlink", r.stderr)

    def test_malformed_tree_preimage_rejected(self):
        d = ROOT / "examples" / "worked-vector-04"
        with tempfile.TemporaryDirectory() as tmp:
            pre = Path(tmp) / "pre.txt"
            pre.write_bytes(b"not a tree preimage at all")
            r = self.run_cli("observe", "--verdict", str(d / "verdict.json"), "--tree-preimage", str(pre))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("not well formed", r.stderr)

class TreeHashRace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.root = base / "tree"
        self.root.mkdir()
        (self.root / "a.txt").write_bytes(b"inside")
        (self.root / "sub").mkdir()
        (self.root / "sub" / "b.txt").write_bytes(b"inside")
        self.outside = base / "outside"
        self.outside.mkdir()
        (self.outside / "secret.txt").write_bytes(b"outside")

    def swap_after_check(self, target: Path, replacement) -> str:
        """Replace target after its type was checked and before it is opened; return the rejection reason."""
        from unittest import mock
        real = os.open
        state = {"done": False}

        def fake_open(path, flags, *args, **kw):
            if path == target.name and kw.get("dir_fd") is not None and not state["done"]:
                state["done"] = True
                replacement()
            return real(path, flags, *args, **kw)

        # _require_safe_open checks membership in os.supports_dir_fd; patch only around the walk.
        with mock.patch.object(tree, "_require_safe_open", lambda: None):
            with mock.patch.object(tree.os, "open", side_effect=fake_open):
                with self.assertRaises(tree.TreeError) as cm:
                    tree.tree_preimage(self.root)
        self.assertTrue(state["done"])
        return cm.exception.reason

    def test_swap_between_type_check_and_open_is_rejected(self):
        a = self.root / "a.txt"

        def to_symlink():
            a.unlink()
            a.symlink_to(self.outside / "secret.txt")
        self.assertEqual(self.swap_after_check(a, to_symlink), "symlink")

        a.unlink()
        a.write_bytes(b"inside")
        def to_fifo():
            a.unlink()
            os.mkfifo(a)
        self.assertEqual(self.swap_after_check(a, to_fifo), "not_a_regular_file")

        a.unlink()
        a.write_bytes(b"inside")
        sub = self.root / "sub"

        def dir_to_symlink():
            sub.rename(Path(self.tmp.name) / "moved")
            sub.symlink_to(self.outside)
        self.assertEqual(self.swap_after_check(sub, dir_to_symlink), "symlink")

    def test_regular_file_replaced_by_another_is_rejected(self):
        a = self.root / "a.txt"

        def replace():
            other = Path(self.tmp.name) / "other"
            other.write_bytes(b"replaced")
            os.replace(other, a)
        self.assertEqual(self.swap_after_check(a, replace), "changed_during_read")

    def test_root_symlink_with_trailing_slash_rejected(self):
        link = Path(self.tmp.name) / "link"
        link.symlink_to(self.root)
        with self.assertRaises(tree.TreeError) as cm:
            tree.tree_preimage(str(link) + "/")
        self.assertEqual(cm.exception.reason, "symlink")

    def test_missing_nofollow_fails_closed(self):
        from unittest import mock
        with mock.patch.object(tree, "os", wraps=os) as fake:
            del fake.O_NOFOLLOW
            with self.assertRaises(tree.TreeError) as cm:
                tree.tree_preimage(self.root)
        self.assertEqual(cm.exception.reason, "unsupported_platform")
        self.assertIn("O_NOFOLLOW", str(cm.exception))

    def test_no_descriptors_leaked(self):
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("no /proc/self/fd")
        (self.root / "sub" / "link").symlink_to(self.outside)
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(5):
            with self.assertRaises(tree.TreeError):
                tree.tree_preimage(self.root)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


if __name__ == "__main__":
    unittest.main()
