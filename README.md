# Binary TDF v13 (`L1M`)

The normative specification, ratified decisions, and conformance vector suite for
**Binary TDF v13** — a compact, self-describing container format for
policy-bound encrypted objects.

v13 is a **clean-slate merger of nanoTDF and DSP's Binary TDF (`L2L`)**. It is
deliberately wire-incompatible with both: the magic, the salt, the binding
construction and the policy encoding all changed, because the defects the merger
exists to fix live in exactly those places. There is no installed base to
migrate; there are two predecessor formats to replace.

**This repository is the contract.** It is published so that anyone can implement
v13 — completely, and without access to any implementation. If you cannot build a
conforming implementation from these documents alone, that is a defect in these
documents, and it is worth reporting as one.

## What is here

| path | what it is |
|---|---|
| [`SPEC-v13.md`](SPEC-v13.md) | the normative wire specification |
| [`DECISIONS.md`](DECISIONS.md) | the ratified decisions that **bind** the spec |
| [`vectors/`](vectors/) | the conformance suite — data, in no language |
| [`design/`](design/) | design rationale and runnable spikes; non-normative |

**`DECISIONS.md` wins.** Where a decision and the specification prose disagree,
the decision is authoritative and the prose is stale.

**The vectors win over both.** Where the suite and the prose disagree about
bytes, the vector is correct and the prose is a defect (SPEC-v13 §12.1).

## Status — stated plainly

**DRAFT-NORMATIVE. Pre-freeze, post-review.** §1–§10 are implementable today.

Two things you must know before building anything:

1. **§11, the bare/FPE profile, is BLOCKED and MUST NOT SHIP.** It is pending an
   open standards question (SP 800-38G Rev 1 status). Implement §1–§10; do not
   implement §11.
2. **The vector suite is incomplete, and says so in its own manifest.** The
   specification requires **186** vectors; **4** exist; the remaining **182** are
   *declared holes*, enumerated in `vectors/MANIFEST.json` rather than quietly
   absent. A harness that passes today's suite has verified a fraction of the
   format. Closing those holes is active work.

That second point is the honest limitation of this release. It is documented in
the manifest, machine-readably, precisely so that no implementer mistakes
"the suite passes" for "the implementation conforms."

## Implementing v13

Read in this order:

1. **`SPEC-v13.md` §1–§10** — framing, header, key schedule, policy, binding.
   Requirement ids are stable and indexed in its Appendix A: `OF-n` (framing and
   header), `KS-n` (key schedule), `PB-n` (policy and binding), `SN-n`
   (standard/nano), `ANG-n` (angstrom), `CONF-n` (conformance).
2. **`DECISIONS.md`** — for anything that reads as surprising in the prose. The
   surprising thing is usually deliberate and the decision says why.
3. **`vectors/FORMAT.md`** — the suite's file format, specified completely and in
   no programming language. A Java, Rust, C#, Swift or Python harness can run the
   whole suite without reading a line of anyone's implementation. If it ever
   cannot, that is a bug in `FORMAT.md` (SPEC-v13 CONF-10).

Suite **0 (P-256)** is mandatory to implement. Suite 1 (P-384) is reserved in
this revision — not emitted, and rejected by name — and is intended to become
mandatory to implement once its conformance vectors are published. Suite 2
(ML-KEM hybrid) is reserved and **not adopted**; an implementation MUST NOT
represent it as FIPS-enforced.

## Reporting a defect

Defects in the specification are welcome and expected — this document has been
through a five-lens red-team, and the review found 46. Open an issue. The most
useful reports, in order:

1. **A byte disagreement** between the prose and a vector — one of them is wrong.
2. **Anything in `FORMAT.md` that forced you to look at an implementation.**
   That is a CONF-10 violation and the whole point of publishing this.
3. **Ambiguity that two good-faith implementers could resolve differently.**
   Predecessor formats carried several of these for years.

## Governance and provenance

The format was designed and first implemented as a standalone body of work; its
design rationale is published under [`design/`](design/).

**Maintenance and design authority for v13 now sit with the TDFLite project**,
which implements it, maintains this specification, and owns the conformance
suite. That arrangement is deliberate, and so is this repository: a format
maintained inside one distribution and readable only there would not be a merger
of nanoTDF and Binary TDF — it would be an absorption. **The published,
independently implementable contract is what keeps it a merger.** Ownership was
accepted on that condition.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
