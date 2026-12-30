"""Directory tree hash (verdict format section 2.1).

The tree hash covers the regular files of a directory. Each file gives one line,
<relative path> TAB <sha256 hex of the file contents>. Paths are relative to the
directory root, use "/" as the separator, and are normalized to Unicode NFC. The
lines are sorted bytewise by the UTF-8 of the NFC path and joined with LF, with no
trailing LF. The tree hash is the SHA-256 of that UTF-8 preimage.

Hidden entries (names starting with a dot), and entries named __pycache__ or
__MACOSX, are skipped with everything below them. Empty directories are not
counted. An empty tree has an empty preimage.

The tree is rejected if it holds a symlink or any other non-regular file, if a
name is not valid UTF-8 or contains a backslash, NUL or a control character, if a
path component is empty, "." or "..", or if two included paths are equal after NFC
normalization or after NFC normalization and case folding.
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
import unicodedata

SKIP_NAMES = frozenset({"__pycache__", "__MACOSX"})


class TreeError(ValueError):
    """The directory cannot be hashed. The message starts with the rejection reason."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def _skipped(name: str) -> bool:
    return name.startswith(".") or name in SKIP_NAMES


def _check_name(name: str, where: str) -> None:
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        raise TreeError("invalid_utf8_name", where) from None
    if chr(92) in name:
        raise TreeError("backslash_in_name", where)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        raise TreeError("control_character_in_name", where)
    if name in ("", ".", ".."):
        raise TreeError("dot_or_empty_component", where)


def _display(rel: str) -> str:
    return rel.encode("utf-8", "backslashreplace").decode("utf-8")


def _require_safe_open() -> None:
    needed = ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")
    missing = [n for n in needed if not hasattr(os, n)]
    if missing or os.open not in os.supports_dir_fd or os.stat not in os.supports_dir_fd \
            or os.stat not in os.supports_follow_symlinks \
            or (os.listdir not in os.supports_fd):
        raise TreeError("unsupported_platform",
                        "hashing a directory needs POSIX open with O_NOFOLLOW, O_DIRECTORY, "
                        "O_NONBLOCK and directory file descriptors; refusing to hash without them")


def _type_problem(mode: int) -> str | None:
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISDIR(mode) or stat.S_ISREG(mode):
        return None
    return "not_a_regular_file"


def _open_checked(path, where: str, flags: int, directory: bool,
                  dir_fd: int | None = None, before: os.stat_result | None = None) -> int:
    """Open without following a final symlink, and check the opened descriptor."""
    try:
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0),
                     dir_fd=dir_fd) if dir_fd is not None else \
            os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        try:
            st = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            st = None
        if st is not None:
            problem = _type_problem(st.st_mode)
            if problem:
                raise TreeError(problem, where) from None
            if directory and not stat.S_ISDIR(st.st_mode):
                raise TreeError("not_a_directory" if before is None else "changed_during_read", where) from None
            if before is not None:
                raise TreeError("changed_during_read", where) from None
        if exc.errno == errno.ELOOP:
            raise TreeError("symlink", where) from None
        raise TreeError("unreadable", f"{where}: {exc.strerror}") from None
    try:
        st = os.fstat(fd)
        problem = _type_problem(st.st_mode)
        if problem:
            raise TreeError(problem, where)
        if directory and not stat.S_ISDIR(st.st_mode):
            raise TreeError("not_a_directory", where)
        if not directory and not stat.S_ISREG(st.st_mode):
            raise TreeError("changed_during_read", where)
        if before is not None and (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino):
            raise TreeError("changed_during_read", where)
    except OSError as exc:
        os.close(fd)
        raise TreeError("unreadable", f"{where}: {exc.strerror}") from None
    except BaseException:
        os.close(fd)
        raise
    return fd


def tree_preimage(root: str | os.PathLike) -> bytes:
    """The tree-hash preimage of a directory, as bytes. Raises TreeError if the tree is rejected."""
    _require_safe_open()
    root_path = os.fspath(root)
    # A trailing slash would make the system resolve a final symlink; drop it.
    sep = os.fsencode(os.sep)
    root_bytes = os.fsencode(root_path)
    if root_bytes.strip(sep):
        root_bytes = root_bytes.rstrip(sep)
    shown_root = os.fsdecode(root_path)
    lines: list[tuple[bytes, str]] = []
    seen_nfc: dict[str, str] = {}
    seen_fold: dict[str, str] = {}

    def read_file(dir_fd: int, name: str, where: str, before: os.stat_result) -> str:
        fd = _open_checked(name, where, os.O_RDONLY, False, dir_fd, before)
        try:
            start = os.fstat(fd)
            h = hashlib.sha256()
            size = 0
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                size += len(chunk)
            end = os.fstat(fd)
            if (start.st_size, start.st_mtime_ns, start.st_ctime_ns) != \
                    (end.st_size, end.st_mtime_ns, end.st_ctime_ns) or size != end.st_size:
                raise TreeError("changed_during_read", where)
            return h.hexdigest()
        except OSError as exc:
            raise TreeError("unreadable", f"{where}: {exc.strerror}") from None
        finally:
            os.close(fd)

    def walk(dir_fd: int, prefix: str, excluded: bool) -> None:
        try:
            entries = sorted(os.listdir(dir_fd))
        except OSError as exc:
            raise TreeError("unreadable", f"{_display(prefix) or '.'}: {exc.strerror}") from None
        for name in entries:
            rel = f"{prefix}/{name}" if prefix else name
            where = _display(rel)
            skip = excluded or _skipped(name)
            if not excluded:
                _check_name(name, where)
            try:
                st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except OSError as exc:
                raise TreeError("unreadable", f"{where}: {exc.strerror}") from None
            problem = _type_problem(st.st_mode)
            if problem:
                raise TreeError(problem, where)
            if stat.S_ISDIR(st.st_mode):
                child = _open_checked(name, where, os.O_RDONLY | os.O_DIRECTORY, True, dir_fd, st)
                try:
                    walk(child, rel, skip)
                finally:
                    os.close(child)
                continue
            if skip:
                continue
            nfc = unicodedata.normalize("NFC", rel)
            if nfc in seen_nfc:
                raise TreeError("nfc_collision", nfc)
            folded = nfc.casefold()
            if folded in seen_fold:
                raise TreeError("case_fold_collision", nfc)
            seen_nfc[nfc] = rel
            seen_fold[folded] = rel
            digest = read_file(dir_fd, name, where, st)
            lines.append((nfc.encode("utf-8"), nfc + "\t" + digest))

    root_fd = _open_checked(root_bytes, shown_root, os.O_RDONLY | os.O_DIRECTORY, True)
    try:
        walk(root_fd, "", False)
    finally:
        os.close(root_fd)
    lines.sort(key=lambda item: item[0])
    return "\n".join(line for _, line in lines).encode("utf-8")


def tree_hash(root: str | os.PathLike) -> str:
    """\"sha256:\" + the SHA-256 of the tree-hash preimage of a directory."""
    return "sha256:" + hashlib.sha256(tree_preimage(root)).hexdigest()


def preimage_problem(preimage: bytes) -> str | None:
    """Check that bytes are a well-formed tree-hash preimage (section 2.1). None if they are."""
    if preimage == b"":
        return None
    try:
        text = preimage.decode("utf-8")
    except UnicodeDecodeError:
        return "invalid_utf8_name"
    if text.endswith("\n"):
        return "trailing_newline"
    previous = None
    seen_fold: set[str] = set()
    for line in text.split("\n"):
        if "\r" in line:
            return "carriage_return"
        parts = line.split("\t")
        if len(parts) != 2:
            return "bad_line_format"
        path, digest = parts
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            return "bad_digest"
        if path.startswith("/"):
            return "absolute_path"
        for comp in path.split("/"):
            if comp in ("", ".", ".."):
                return "dot_or_empty_component"
            if "\\" in comp:
                return "backslash_in_name"
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in comp):
                return "control_character_in_name"
            if _skipped(comp):
                return "skipped_name_in_preimage"
        if unicodedata.normalize("NFC", path) != path:
            return "path_not_nfc"
        key = path.encode("utf-8")
        if previous is not None and key <= previous:
            return "not_sorted_or_duplicate"
        previous = key
        folded = path.casefold()
        if folded in seen_fold:
            return "case_fold_collision"
        seen_fold.add(folded)
    return None


def listed_preimage(paths: list[tuple[str, bytes]]) -> bytes:
    """Tree-hash preimage of listed (relative path, file contents) pairs.

    Applies the section 2.1 path rules to paths that a directory walk cannot produce,
    such as absolute paths or paths with a ".." component. Raises TreeError if rejected.
    """
    lines: list[tuple[bytes, str]] = []
    seen_nfc: dict[str, str] = {}
    seen_fold: dict[str, str] = {}
    for rel, data in paths:
        if rel.startswith("/"):
            raise TreeError("absolute_path", rel)
        for comp in rel.split("/"):
            _check_name(comp, rel)
            if _skipped(comp):
                break
        else:
            nfc = unicodedata.normalize("NFC", rel)
            if nfc in seen_nfc:
                raise TreeError("nfc_collision", nfc)
            folded = nfc.casefold()
            if folded in seen_fold:
                raise TreeError("case_fold_collision", nfc)
            seen_nfc[nfc] = rel
            seen_fold[folded] = rel
            lines.append((nfc.encode("utf-8"), nfc + "\t" + hashlib.sha256(data).hexdigest()))
    lines.sort(key=lambda item: item[0])
    return "\n".join(line for _, line in lines).encode("utf-8")
