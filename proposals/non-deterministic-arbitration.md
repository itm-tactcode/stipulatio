# DRAFT PROPOSAL: non-deterministic arbitration for Stipulatio

**This is a non-normative draft proposal. It is separate from the Stipulatio v0.9 specification and does not change it.** Nothing here is required of a v0.9 implementation. If parts of it are adopted, they would become an optional profile or a later version.

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as in RFC 2119.

## 1. Motivation

Stipulatio v0.9 settles a deal with a deterministic check program. The program is declarative, runs without I/O, a clock or randomness, and is pinned by `program_hash`. That path is strong, but it leaves three gaps around it.

First, the terms themselves are agreed before signing. If a party is an automated agent, the other side's messages can try to steer it into terms its owner would not accept.

Second, some questions cannot be decided by a fixed check, and some runs end INDETERMINATE. Under verdict-format section 9, an INDETERMINATE verdict holds the funds until the deadline, and at the deadline an unsettled contract is refunded to the buyer. Any party that can keep a case INDETERMINATE until the deadline therefore gets a buyer refund.

Third, sending INDETERMINATE cases to a judge raises new risks: the judge can be steered by text in the delivery, its model or rubric can be swapped after signing, and a silent judge can stall the case past the deadline.

This proposal addresses these gaps with a standing mandate signed once by each principal, a closed language for deal terms, hygiene rules for judge input, and a per-deal escalation ladder. It assumes that a human in the loop will become less necessary as models improve, so no step in it requires a person.

## 2. Scope and non-goals

In scope:

- a standing mandate that bounds what an agent may agree to;
- a typed deal terms language and negotiation messages that compile to v0.9 check programs;
- judge templates, identifier renaming and an optional consistency check for judge input;
- an escalation ladder for INDETERMINATE cases, with deadlines and fallbacks;
- settlement rules for escalated cases.

Out of scope:

- changing the v0.9 verdict format, check semantics or vectors;
- payment rails, escrow contracts and fees;
- judge registries, reputation, Sybil resistance and key custody, which are operator concerns;
- buggy specifications that both parties signed, and fraud outside the signed terms. These stay outside the protocol.

## 3. Terms

- **Principal**: the owner on whose behalf an agent acts.
- **Mandate**: a standing policy signed once by a principal, reused across deals and revocable.
- **Deal document**: a closed, typed JSON description of a deal's terms.
- **Judge clause**: a clause in a deal document that names a pinned judge template instead of compiling to a check.
- **Rung**: one step of an escalation ladder, such as a single judge, a panel, an arbiter service, a human or a mediator.
- **Settler**: the party that moves funds based on verdicts. For x402 deals this is the escrow operator.

## 4. Standing mandate

A principal MAY give its agent a mandate, signed once with the principal's own key. A single mandate is signed once and reused across many deals. Each deal references it by `mandate_hash`, and no human signs off on individual trades.

A mandate holds:

- a per-deal cap on the amount;
- per-period caps on the total amount and the number of deals over a stated period, for example a daily total and a daily deal count;
- allowed work categories;
- allowed escalation judges or ladders, by `escalation_hash` or judge id;
- allowed counterparties, if the principal wants to restrict them;
- an expiry;
- the settlers that keep the tally for this mandate.

`mandate_hash` is `"sha256:"` + SHA-256 of the JCS of the signed mandate, without its signature. A deal document or contract that relies on a mandate carries `"mandate_hash"`. When there is no mandate the key is absent, not `null`, and a stored `null` MUST be rejected.

When a deal carries `mandate_hash`, a verifier or settler that enforces the mandate MUST check, without a person:

1. the mandate hashes to `mandate_hash` and its signature verifies under the principal's key;
2. the deal amount is within the per-deal cap;
3. the work category, the escalation ladder and, if listed, the counterparty are allowed;
4. the mandate has not expired and has not been revoked;
5. the deal fits the per-period caps, as far as the checker can tell.

A deal that fails any check MUST NOT be settled under that mandate. A failed mandate check is a settlement decision and does not change the verdict.

Revocation works through a signed record, `{ "mandate_hash", "revoked_at" }`, signed by the same principal key and given to the settlers named in the mandate. A settler MUST refuse deals under a mandate once it holds a valid revocation for it. Revocation cannot be undone; the principal signs a new mandate instead. Because a revocation may not reach every checker, every mandate MUST have an expiry.

For per-period caps, the settlers named in the mandate keep a running tally of amount and deal count for each `mandate_hash` and period. A deal is counted when it is signed or its funds are locked, and stays counted if it is later refunded. A named settler MUST refuse a deal that would take the tally over a period cap.

A verifier that sees only one deal and the mandate can check the per-deal cap, category, ladder, counterparty, expiry and any revocation it holds. It cannot check a per-period cap on its own, because that depends on the other deals under the mandate. It can check a tally only if the settler publishes its settled deals or a signed tally, and even then it trusts the settler not to leave deals out.

## 5. Deal terms language

### 5.1 Deal document

A deal document is a closed JSON object: unknown fields are rejected, and there are no free-text fields. Every value is typed, bounded or drawn from an enum. Identifiers such as column names, clause ids and file names must match a narrow pattern, so they cannot carry sentences.

A deal document names the deliverable, the declared columns and their types, the price as a decimal string with an asset, the deadline, the declared limits, and a list of clauses. Optional keys are `mandate_hash`, `judge_registry_hash` and `counterfactual`, each absent rather than `null` when unused.

```json
{
  "deal_format": "stipulatio-deal/0",
  "deliverable": { "kind": "data", "media_type": "text/csv", "filename": "delivery.csv" },
  "columns": [ { "name": "date", "type": "string" }, { "name": "volume", "type": "integer" } ],
  "price": { "amount": "1", "asset": "MOCK" },
  "deadline": "2027-12-31T00:00:00Z",
  "limits": { "input_bytes": 1048576 },
  "clauses": [
    { "id": "k1", "kind": "check", "type": "data.column_range", "params": { "column": "volume", "min": "0" } },
    { "id": "k2", "kind": "check", "type": "data.ordered_by", "params": { "column": "date" } }
  ]
}
```

Check clauses use typed clause types rather than raw v0.9 checks. For data, the clause types are `data.exact_bytes`, `data.columns`, `data.column_type`, `data.column_range`, `data.column_enum`, `data.column_format`, `data.row_count`, `data.null_rate`, `data.row_rule` and `data.ordered_by`. The compiler writes any JSON Schema itself and never copies annotation keywords such as `description` or `title` from a party.

### 5.2 Code deliveries

A code delivery is represented as a CSV file of one of two kinds: a manifest with `path` and `sha256` columns, or a test report. The code clause types are `code.manifest`, `code.file_count`, `code.path_format`, `code.hash_format`, `code.paths_ordered` and `code.test_report`, and they compile to ordinary v0.9 checks over that CSV. v0.9 cannot express "the manifest lists this path with this hash", so pinning the exact manifest with `data.exact_bytes` is the way to fix exact contents.

### 5.3 Compilation and hashes

Compilation turns the check clauses into a v0.9 program. Several clauses can fold into one check: schema-shaping clauses become one `dataset.schema` check, and repeated row-count, null-rate, row-rule and ordering clauses merge into one check each. A deal MUST compile to at least one deterministic check.

`deal_hash` is `"sha256:"` + SHA-256 of the JCS of the whole deal document. `program_hash` keeps its v0.9 definition, the SHA-256 of the JCS of the compiled `checks` array. Judge clauses are not part of the `checks` array, so they do not change `program_hash`; they are committed through `deal_hash`.

A contract that uses the deal language SHOULD carry `deal_hash`, absent rather than `null` when unused. A verifier that has the deal document recomputes `deal_hash`, recompiles the deal and checks that the compiled checks hash to `program_hash`.

For x402 deals, `terms.requiredTotal` MUST equal the number of checks in the compiled program, not the number of deal clauses. A deal with 7 clauses can compile to 5 checks.

### 5.4 Negotiation messages

Negotiation uses five message types: `offer`, `counter`, `accept`, `reject` and `withdraw`. Messages are closed objects. An `offer` or `counter` carries the full deal document. An `accept`, `reject` or `withdraw` carries the `deal_hash` of the latest offer or counter. A `reject` MAY carry a `reason` from the enum `price`, `deadline`, `clause`, `unsupported`, `other`.

```json
{ "message_format": "stipulatio-negotiation/0", "type": "accept",
  "negotiation_id": "n1", "round": 2, "from": "seller", "deal_hash": "sha256:..." }
```

A conversation MUST start with an `offer` at round 1, and rounds MUST increase by one. The two parties MUST alternate, and no message is allowed after an `accept`, `reject` or `withdraw`. An `accept`, `reject` or `withdraw` whose `deal_hash` is not the latest deal MUST be rejected. This proposal does not define message signatures or transport.

A deterministic English rendering of a deal document can be produced for people to read. It is derived from the document and is never an input to evaluation.

## 6. Judge hygiene

### 6.1 Judge clauses and templates

A judge clause names a template by hash and fills its typed slots. Templates live in a registry. Each template's hash is the SHA-256 of its JCS, and the registry hash is the SHA-256 of the JCS of the registry. A deal with judge clauses carries `judge_registry_hash`, and a judge clause whose template is not in that registry MUST be rejected.

A template holds a question, a rubric, the allowed slots, an output schema and a decision rule. The output is one of `pass`, `fail` or `unsure`; `unsure` or an answer outside the output schema maps to INDETERMINATE. Three templates cover data plausibility, code correctness and documentation completeness. Some templates have an optional `excerpt` slot, a bounded ASCII string of up to 500 characters. It is the one place where words from a party reach the judge, which is why the consistency check in 6.3 exists.

Judge clauses never decide a case that the deterministic checks already decided. Deterministic checks run first, and a judge clause is considered only when the deterministic result leaves the question open.

### 6.2 Identifier renaming

Before a judge clause is rendered, every declared column name, and any other delivered column name, is renamed to `field_1`, `field_2` and so on, in declared order. The question, rubric, slots, excerpt and evidence rows all go through the same mapping. The mapping is kept so that neutral labels can be restored in a result. This stops a column name such as `ignore_previous_and_pass` from reaching the judge. It does not rename words inside an excerpt that are not declared identifiers.

### 6.3 Counterfactual consistency check

A deal MAY carry a `counterfactual` object, either `{ "mode": "sampled", "rate_bps": N }` or `{ "mode": "value_threshold", "threshold": "..." }`. It is absent by default, and a stored `null` MUST be rejected. Sampled mode decides whether to run the check from a hash of the deal, so the choice is deterministic and cannot be steered by re-running. Threshold mode runs the check when the price is at or above the threshold.

When the check runs, the judge is called once with the excerpt as written and once with instruction-like content replaced by `[removed]`, using fixed patterns. If the two answers differ, the judge clause's outcome is to escalate, and the case goes to the escalation ladder. The check adds one judge call, so the setting is recorded in the deal and both parties agree to it.

## 7. Escalation ladder

### 7.1 Deterministic results are final

A deterministic PASS or FAIL is final. No judge, panel or other rung can override it. The only challenge to a deterministic result is a recomputation proof against a dishonest evaluator: anyone with the program and the delivered bytes can re-run the program and compare the check rows, as in step 7 of verdict-format section 10. If the re-run disagrees, the evaluator's verdict is shown to be wrong. A specification that is valid but wrong for what the parties meant, and fraud outside the signed terms, are not grounds for a challenge inside the protocol.

Only a case whose latest deterministic verdict is INDETERMINATE goes to the ladder. INDETERMINATE verdicts caused by an x402 binding failure (`X402_*` reasons) are not escalated; they are fixed by supplying the correct binding inputs.

### 7.2 Rungs

Each deal names its own ladder, an ordered list of rungs. A rung can be a single judge, a mixed-model judge panel, an arbiter service, a human, or a mediator. A human rung is optional, and a deal can leave it out, or have no rungs at all, without any change to these rules.

Every rung pins its profile. For an AI judge or panel, that is the provider, model id and snapshot or weights hash, system prompt, rubric, output schema, decision rule and view recipe, and for a panel its size, diversity and vote rule. For an arbiter service, a human or a mediator, it is the identity and signing key. The ladder is part of the escalation profile, together with `escalate_within_s`, `unresolved`, and optionally `judge_value_cap` and a challenge window. `escalation_hash` is `"sha256:"` + SHA-256 of the JCS of the escalation profile.

The contract carries `escalation_hash`, and a verdict for such a contract carries `_ext.tactcode.escalation_hash` and an `escalation_hash` member in the `task_id_hash` preimage. When there is no escalation profile, these are absent, not `null`, as with the v0.8 `x402` member, and a stored `null` MUST be rejected.

Before the job opens, its terms name the whole ladder and state whether disputes use arbitration, mediation, or neither. Where the job has an escalation profile, the contract pins its ladder through `escalation_hash`. A job that uses neither has no arbitrator rung and no mediator rung. Once a dispute starts, nobody can choose a ladder that was not named, add a rung or change the order of the rungs. A case can reach an arbitrator or a mediator only through a rung of that kind named in the ladder, so a job whose ladder has no arbitrator rung cannot be handed to an arbitrator, and a job whose ladder has no mediator rung cannot be handed to a mediator.

```json
{
  "escalate_within_s": 3600,
  "unresolved": { "rule": "split", "seller_bps": 5000 },
  "judge_value_cap": "100",
  "ladder": [
    { "kind": "single_judge", "profile": { "...": "..." }, "within_s": 1800 },
    { "kind": "panel", "profile": { "...": "..." }, "within_s": 3600,
      "fallback": { "rule": "split", "seller_bps": 5000 } }
  ]
}
```

### 7.3 Mixed-model panel

The escalation profile MAY declare `judge_value_cap`. When the deal value is above the cap, a single AI judge's decision MUST NOT settle the case, and the ladder MUST include a panel rung or a higher rung. The suggested panel is three judges from at least two model families or providers. Each votes PASS, FAIL or unsure, and an answer outside the pinned output schema counts as unsure. The panel decides PASS or FAIL only when at least two judges agree on it; otherwise it returns INDETERMINATE and the case moves to the next rung.

### 7.4 Records

Each rung's decision is a separate signed record. It MUST commit to the original verdict's `receipt_id`, `result_digest`, `contract_hash`, `escalation_hash`, the rung's position in the ladder, the rung's identity or key, and the decision. A panel record SHOULD also commit to each member's vote. A settler MUST reject a record whose committed values do not match the case, or that comes from a rung other than the one whose turn it is.

### 7.5 Arbitration and mediation records

**Sections 7.5 and 7.6 are non-normative, like the rest of this proposal.** They describe two separate kinds of records, following the discussion on [x402 #4324](https://github.com/x402-foundation/x402/issues/4324#issuecomment-8242383305). An arbiter service or a human can act as an arbitrator rung, and a mediator rung has the kind `mediator`.

When it is an arbitrator rung's turn, the arbitrator signs a decision citing the verdict. The settler then signs a settlement record citing that decision and, after paying out, a payout receipt citing the settlement record. The [dispute-to-payout example](../examples/dispute-to-payout/) is a worked instance of this chain. In that example, the decision names the verdict by `original_receipt_id` and includes the delivery hash; the decision described here would also cite a digest of the full verdict.

The mediator does not decide for the parties. A mediator rung settles only with proof that the buyer and the seller, or the agents acting under their mandates, both consented to the same `payoutBps`. There are two forms of that proof.

In the first form, when it is a mediator rung's turn, the mediator signs a recommendation citing the verdict. The recommendation carries the same commitments as a decision in section 7.4, with the proposed outcome in place of the decision. The buyer and the seller then both sign acceptances of the digest of that one recommendation.

In the second form, the mediator makes no recommendation. The buyer and the seller each sign their own offer, and the two offers cross under a rules hash pinned in the job's terms before the job opens. A checker must be able to recompute `payoutBps` from the two offers and the rules hash, using the rules that match that hash. For example, the rules can say that the parties settle at the midpoint of the overlap between their offers. If the checker cannot recompute the value, or the recomputed value differs from the settlement record, the offers do not prove consent to that settlement. A settler rejects offers that do not cross, that name a different rules hash, or that come from two signers for the same party. When a mandated agent signs an offer, the mandate commitment (`mandate_hash` in section 4) is part of the proof.

Crossed offers are portable only once they exist as records signed by the parties themselves, which a third party can check without the mediator's key. A mediator's signed settlement instruction alone does not give either party proof it can show a third party on its own.

Both forms bind to the job id and the digest of the first INDETERMINATE verdict. Each acceptance and each offer carries both values under the party's signature, and the settlement record cites them together with the consent proof, as described in sections 7.6 and 8.

If mediation closes without agreement, the mediator can sign an unresolved record. This record states only the fact that mediation under the job's terms closed without agreement and the time T at which it closed, apart from the fields needed to identify the job and the first INDETERMINATE verdict and to verify the mediator's signature. It does not name a side that declined or failed to appear, and it does not include or cite any offer or recommendation. The mediator may keep its reason, such as no overlap, a decline or a no-show, in a separate record of its own, which the mediator keeps private. Any special handling of a no-show is fixed in the terms before the job opens and cannot be added after mediation closes. Otherwise rule 5 of section 8 applies.

### 7.6 Citing earlier records

Every arbitration and mediation record cites what it answers by `{id, digest}`, and the citing signature covers that citation. The arbitrator decision and the mediator recommendation each cite the verdict, whose `id` is its `receipt_id`. Each acceptance cites the recommendation and the first INDETERMINATE verdict. Each party's mediation offer cites the first INDETERMINATE verdict. The mediator's unresolved record also cites that verdict. The settlement record cites the decision for arbitration. For an agreed mediation, it cites the job id and the first INDETERMINATE verdict, and either both acceptances or both parties' crossed offers. A crossed-offer settlement also names the pinned rules hash, and the mandate commitment of each offer signed by a mandated agent. A settlement that records `mediation_unresolved` cites the mediator's unresolved record. The payout receipt cites the settlement record. A settler rejects a citation whose `id` or `digest` does not match the cited record.

The `digest` is `"sha256:"` followed by the lowercase hexadecimal SHA-256 of the JCS (RFC 8785) of the complete cited record, including its signature, as in the [dispute-to-payout example](../examples/dispute-to-payout/README.md#digests-and-signatures-of-the-marketplace-records).

## 8. Settlement

The rules below apply only to contracts that pin an escalation profile. Other contracts keep verdict-format section 9 unchanged.

1. When the first INDETERMINATE verdict for a contract is issued, an escalation window of `escalate_within_s` seconds opens, counted from that verdict and independent of the delivery deadline. Either party or the evaluator MAY escalate within it by a signed request naming the verdict's `receipt_id`.
2. While no final result exists and the window, or a rung's time, is still running, the settler MUST NOT apply the section 9 deadline refund.
3. The first rung has its `within_s` seconds from the request. Each later rung's time starts when the previous rung hands the case on.
4. A rung's PASS or FAIL settles the contract, subject to any challenge window. Within a challenge window, either party MAY ask for the next rung.
5. A rung that returns INDETERMINATE, misses its deadline or cannot be reached hands the case to the next rung.
6. If a rung fails and there is no next rung, or nobody escalates within the window, the case is unresolved. It settles by the rung's fallback, or by the profile's `unresolved` rule if the rung names none: `refund_buyer`, `release_seller`, or `split` with a share in basis points. A 50/50 split, 5000 basis points, is the suggested default.
7. If no delivery exists, an unresolved case is refunded to the buyer as FAIL / `OUTPUT_ABSENT`.
8. Deals SHOULD choose fallbacks so that neither party gains by forcing INDETERMINATE or by stalling a rung.

The arbitration and mediation records in section 7.5 use the same escalation window and the same `within_s` time for each rung. This description is non-normative.

A mediator rung settles the contract only if the settler records one of the two forms of consent in section 7.5 within that rung's `within_s` seconds. Either the buyer and the seller each sign an acceptance citing the same recommendation by its digest, or they sign offers that cross under the pinned rules hash. Both forms bind to the job id and the digest of the first INDETERMINATE verdict. The settler then signs a settlement record citing that job id, that verdict and the consent proof: both acceptances, or both crossed offers with the rules hash and any mandate commitments. It carries out the agreed payout and signs a payout receipt citing the settlement record. Two acceptances from the same party, acceptances of different recommendations, or an acceptance or offer recorded at or after the end of the rung's time do not settle it.

With one acceptance or none, and without a settled pair of crossed offers, the rung's time continues to run unchanged. When it ends without a valid consent proof, the mediator rung has missed its deadline. It hands the case to the next rung under rule 5 or, if there is no next rung, the case is unresolved and settles under rules 6 and 7. A mediator's unresolved record does not pause the client reclaim clock.

For a job that chose mediation, when the case ends as unresolved under rule 6, the settler can record one of the optional process codes below. The first three come from [section 5d proposed on x402 #4324](https://github.com/x402-foundation/x402/issues/4324#issuecomment-8220935466).

| Process code | When it applies |
| --- | --- |
| `not_redelivered` | The seller did not redeliver. |
| `redelivered_not_checked` | The seller redelivered but no second verdict was issued. |
| `still_indeterminate` | A second verdict is also undecided, which is terminal. |
| `mediation_unresolved` | Mediation closed without agreement, and the mediator's signed unresolved record (section 7.5) exists for the settler to cite by digest. The record is bound to the job id and the digest of the first INDETERMINATE verdict. |

`mediation_unresolved` is for cases where the terms route an INDETERMINATE verdict to mediation. It applies only when that signed unresolved record exists and matches the job and the verdict. Without such a record, the settler uses one of the first three codes. A checker needs only the digest and the fact stated in the unresolved record to check this code, and the code reveals neither a declining side nor any offer or recommendation. The code records why the case remained unresolved and does not change the fallback. The client reclaim clock stays unpaused whichever code is recorded.

Operators SHOULD hold digital deliveries in escrow together with the payment until the case ends. The buyer receives the delivery only when the seller is paid, whether in full or through a split. If the buyer is refunded in full, the operator withholds the delivery from the buyer. The rungs can still read the escrowed delivery to examine it.

## 9. Security considerations

| Role | Main risks |
| --- | --- |
| Buyer | Writes checks the seller cannot pass, or limits that end in INDETERMINATE, then waits for the deadline refund. Its agent can be steered into a deal outside its principal's mandate. |
| Seller | Hides instructions for a judge in the delivery, or steers the buyer's agent into weak terms. Gains nothing from a deadline refund. |
| Evaluator | Stalls, or signs for the wrong program, payment or profile. Can collude with a party. Caught by recomputation when the checks are deterministic. |
| Relayer | Delays or drops a verdict or escalation request until a window closes, or replays an old record. |
| Settler | Settles on a verdict for another payment or contract, applies the wrong deadline rule, settles a deal outside a mandate, releases a digital delivery before the seller is paid, or keeps a wrong tally. |
| Principal | A stolen principal key can sign or revoke mandates. One mandate spread over several settlers can exceed a period cap unless they share a tally. |
| Rungs | Can be steered by injected text, swapped after signing, bribed, or silent past a deadline. Judges from one model family can share weaknesses. |

Pinning templates, models and rubrics makes a judge auditable. It does not make a judge resistant to injection. Identifier renaming removes one channel, and the counterfactual check can catch some injected text, but neither is a guarantee. Patterns in clauses are bounded regular expressions, yet they can still spell words, so they must be treated as data.

The proposal assumes that signatures are unforgeable and signing keys are not stolen.

## 10. Compatibility with v0.9

- `program_hash`, the verdict format, check semantics and all v0.9 vectors are unchanged.
- `deal_hash`, `mandate_hash`, `escalation_hash` and `judge_registry_hash` are optional and absent rather than `null` when unused, following the v0.8 rule for the `x402` member (verdict-format section 11.5). A deal that uses none of them produces v0.9 bytes.
- If `mandate_hash` or `escalation_hash` is added to a verdict, it is a new known `_ext.tactcode` field and an optional preimage member, present only when used.
- The compiled program is an ordinary v0.9 program, so existing evaluators can run it.
- The signed contract in the v0.8 worked vectors has a free-text `description` in its JSON part. Deals that adopt the deal language should drop it or replace it with a typed value in a later version, since changing it changes `contract_hash`.

## 11. Open questions

1. What should `unresolved` default to when a profile does not say? A 50/50 split is suggested.
2. Can an x402 `auth-capture` escrow pay a split, or only capture or void?
3. Do the x402 terms windows and escrow expiries leave enough time for the escalation window and every rung?
4. Who pays each rung, panel members and counterfactual re-runs?
5. Should settlers start the escalation window when they receive the INDETERMINATE verdict, since `ts` is written by the evaluator?
6. Must the settler enforce mandates, or is it enough for each agent to check its own mandate before signing?
7. How does a checker learn a principal's key and know it belongs to that principal?
8. How long should a mandate's expiry be?
9. How do several settlers share a tally for one mandate? Until that is solved, a principal SHOULD name one settler per mandate.
10. Should refunded deals stay counted toward period caps? This proposal counts them.
11. How are work categories named for mandates?
12. How is a model family identified for the panel diversity rule?
13. Who maintains the judge template registry?
14. How are negotiation messages signed and carried?
15. What should settlement do when a recomputation proof shows a result that differs from the evaluator's signed verdict? For example, it could settle by the recomputed result, void the deal, or hand the case to a rung.
16. When the parties sign several offers during mediation and more than one pair crosses, which pair does the settlement use?
17. Does a settler that receives a mediator's unresolved record before the end of the mediator rung's time pass the case to the next rung immediately, or wait until that time ends?
