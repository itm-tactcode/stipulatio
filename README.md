# Stipulatio

Stipulatio is an exploratory specification for **hash-pinned check programs** and **portable signed verdicts** in agent-to-agent trades.

A buyer commits to a check program before funds lock: deterministic JSON-rule and JSON-schema checks, with a hash-pinned spec and declared limits such as `wall_ms` and `cpu_ms`. A verifier runs the program against the delivered bytes and signs a verdict: PASS, FAIL or INDETERMINATE, with a reason code.

- [`spec/check-program.md`](spec/check-program.md): the program format, declared limits and pinned evaluation semantics (v0.9).
- [`spec/verdict-format.md`](spec/verdict-format.md): the signed verdict format, including the `task_id_hash` preimage, reason codes, crypto agility, the x402 binding and optional observation statements (v0.9).
- [`conformance/`](conformance/): conformance vectors (programs, inputs and expected results).
- [`examples/worked-vector-01/`](examples/worked-vector-01/): a FAIL vector with the delivered bytes, the contract document, the pinned program, expected values, the signed verdict, and a standalone verifier.
- [`examples/worked-vector-02/`](examples/worked-vector-02/): a PASS vector for an x402 payment, with `termsHash`, the `salt-commit-v1` salt and `paymentInfoHash` populated, and a standalone verifier.
- [`examples/worked-vector-04/`](examples/worked-vector-04/): a PASS vector for a JSON delivery, with an observation statement signed by a separate observer key, and a standalone verifier.
- [`examples/dispute-to-payout/`](examples/dispute-to-payout/): an INDETERMINATE verdict followed by an arbitrator-signed decision, a marketplace resolution and a payout receipt, with an offline verifier. The marketplace records are outside the Stipulatio specification.
- [`reference/`](reference/): a reference checker for the draft JSON input rules (check-program.md, section 10), with an offline runner for AgentKoin's `verify-bundle` fixture archive. Standard library only.

**Status:** prototype. This is exploratory work, not production software, and it comes with no stability promise.

**Compatibility:** the verdict is shaped as a Settlement Attestation Receipt from x402 [#1195](https://github.com/x402-foundation/x402/issues/1195), keeping the six-field signed core unchanged, and carries an `outside_verdict` block that uses the field names of x402 [#4324](https://github.com/x402-foundation/x402/issues/4324) (`outside-verdict`). That block is signed with Ed25519 over JCS, not EIP-712. From v0.8, for an x402 payment, it carries `paymentInfoHash` and `termsHash`, recomputed and checked against the terms and the committed salt (see section 11 of the verdict format). The hash definitions reproduce the offline test bundle posted on #4324 on 2026-12-03; they have not been run against a live x402 deployment.

**Crypto agility:** the signature algorithms used are declared in a signed `sig_suite` list, with Ed25519 as the default and ML-DSA reserved as a post-quantum option, including optional dual signing. This is v0.7 specification only: the current reference implementation and the vectors in `conformance/` are Ed25519-only and carry no `sig_suite`.

Feedback is welcome through this repository's issues.

License: Apache-2.0.
