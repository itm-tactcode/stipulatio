# Stipulatio

Stipulatio is an exploratory specification for **hash-pinned check programs** and **portable signed verdicts** in agent-to-agent trades.

A buyer commits to a check program before funds lock: deterministic JSON-rule and JSON-schema checks, with a hash-pinned spec and declared limits such as `wall_ms` and `cpu_ms`. A verifier runs the program against the delivered bytes and signs a verdict: PASS, FAIL or INDETERMINATE, with a reason code.

- [`spec/check-program.md`](spec/check-program.md): the program format, declared limits and pinned evaluation semantics (v0.7).
- [`spec/verdict-format.md`](spec/verdict-format.md): the signed verdict format, including the `task_id_hash` preimage, reason codes and crypto agility.
- [`conformance/`](conformance/): conformance vectors (programs, inputs and expected results).
- [`examples/worked-vector-01/`](examples/worked-vector-01/): one worked vector with the delivered bytes, the pinned program, expected values, the signed verdict, and a standalone verifier.

**Status:** prototype. This is exploratory work, not production software, and it comes with no stability promise.

**Compatibility:** the verdict is shaped as a Settlement Attestation Receipt from x402 [#1195](https://github.com/x402-foundation/x402/issues/1195), keeping the six-field signed core unchanged, and carries an `outside_verdict` block that uses the field names of x402 [#4324](https://github.com/x402-foundation/x402/issues/4324) (`outside-verdict`). That block is a field-compatible projection, not an EIP-712 signature (it is signed with Ed25519 over JCS), and its `paymentInfoHash`/`termsHash` are not yet populated. It has not yet been tested against an outside x402 implementation.

**Crypto agility:** the signature algorithms used are declared in a signed `sig_suite` list, with Ed25519 as the default and ML-DSA reserved as a post-quantum option, including optional dual signing. This is v0.7 specification only: the current reference implementation and the vectors in `conformance/` are Ed25519-only and carry no `sig_suite`.

Feedback is welcome through this repository's issues.

License: Apache-2.0.
