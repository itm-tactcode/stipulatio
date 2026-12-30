# Tree-hash conformance cases

`cases.json` holds 26 cases for the directory tree hash defined in [`spec/verdict-format.md`, section 2.1](../../spec/verdict-format.md#21-directory-tree-hash). Each case lists the entries of one directory and the expected outcome: either `ok`, with the preimage as hex, the tree hash and `byte_length`, or `reject`, with the rejection reason.

Each entry has a `path` relative to the tree root, or `path_hex` when the name is given as raw bytes, and a `type`: `file`, `dir`, `symlink` or `fifo`. Files carry `content_b64`, and symlinks carry `target`.

The cases cover the byte-exact example in section 2.1, an empty tree, empty directories, nested directories, bytewise sort order, NFC and NFD paths, skipped hidden entries, a zero-byte file, `..` and absolute paths, escaping and non-escaping symlinks, a FIFO, an NFC collision, case-fold collisions, an invalid UTF-8 name, a backslash in a name, and symlinks and FIFOs inside skipped directories.

The cases `20_dotdot_component` and `21_absolute_path` cannot be created by a directory walk, because a walk never produces such paths. They are checked against the listed paths. The other cases are created on disk; if a file system cannot store a case, for example because it normalizes names or ignores case, that case is also checked against the listed paths.

The reference tests run these cases with `python3 -m unittest discover -s tests` in [`reference/`](../../reference/).
