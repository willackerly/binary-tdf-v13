# Binary TDF v13 — the conformance vector suite

This directory is the normative definition of v13's observable behaviour.
**Where this suite and the specification prose disagree about bytes, the vector
wins** and the prose is a defect (SPEC-v13 §12.1).

It is data. `FORMAT.md` specifies it completely, in no language. A Java, Rust,
C#, Swift or Python implementation can run the whole suite without reading a line
of Go or TypeScript, and if it ever cannot, that is a bug in `FORMAT.md`.

---

## Current state, stated plainly

| | |
|---|---|
| vectors the specification requires | **188** |
| vector files that exist | **79** |
| declared holes (`MANIFEST.missing`) | **109** |
| behavioural entries (`MANIFEST.behavioural`) | 32 |
| error tokens raised by no vector (CONF-45) | 45 of 72 (27 covered) |
| suite hash | see `MANIFEST.json` |

The 79 emitted vectors cover the deterministic-CBOR anchors (`encode`), Tier 1
immediate-interop vectors (key schedule, header framing and fail-closed
refusal order, standard-mode S1/S2 plaintext and sealed policies, binding and
CBOR/schema rejections, and nano-mode N1/N3 collections), Tier 2 Angstrom and
short-tag safety vectors (`ANG-21` counter-block high-bit pin, `ANG-26`/`ANG-26a`
bounds, `ANG-5b`/`ANG-5d`, `ANG-35`, tag truncation, and binary sniff-trap), and
verify-only writer-signature vectors (`D1` / `KS-37` / `CONF-43`). Remaining
unminted rows remain *countable holes* in `MANIFEST.missing` with a `blocked_on`.
That is CONF-28 working as designed — a hole is an element of an array that can
be diffed, counted and failed — and `genvectors13 -publication` fails while any
hole outside `U3` and `OPEN-9` remains.

The holes break down as:

| `blocked_on` | count | meaning |
|---|---|---|
| `IMPL-CORE-NOT-YET-BUILT` | 77 | remaining unminted rows. **Not permitted at publication.** |
| `U3` | 28 | §11's bare profile, gated on SP 800-38G Rev 1 |
| `OPEN-9` | 4 | angstrom string vectors, while the base64 alphabet is undecided |

---

## Running the suite as a third implementation

You need `MANIFEST.json`, `ERRORS.json` and `v/`. You do not need this
repository's code.

1. **Read `MANIFEST.json`.** Recompute `suite_sha256` from the files on disk by
   the three steps of `FORMAT.md` §7.3 and **stop if it differs**. A suite whose
   hash you did not verify is a suite you cannot cite.
2. **Recompute each entry's `sha256`** from its file's bytes and stop on a
   mismatch. The manifest agreeing with itself proves nothing about the files it
   indexes.
3. **Expose the seven operations** of `FORMAT.md` §14: `seal`, `open`, `derive`,
   `encode`, `decode`, `marshal`, `counters`. Reset `counters` before each
   vector.
4. **Run every vector in `MANIFEST.vectors`.** Skip only where the vector's
   `classes` are disjoint from the class you claim, and report those as
   `skipped` **with the class that caused it — never as `passed`**.
5. **Honour the kind-specific assertions.** In particular:
   - `seal`: compare each present `expect` member for byte equality, assert
     `must_not_equal` **by name**, assert `sizes.overhead == sizes.total −
     len(plaintext)`, then **re-open the produced bytes and assert the plaintext
     round-trips**, then `marshal` them.
   - `reject`: assert the token, assert **no output of any kind**, and run the
     `stage` differential re-run of `FORMAT.md` §10.3. Skipping the re-run makes
     the stage assertion vacuous: a reader that decrypts first and checks the
     binding afterwards returns exactly the same token.
   - `open`: assert `plaintext_hex` and every member of `fields`, then `marshal`.
6. **Emit the report** of `FORMAT.md` §17 and the claim string of §7.4. A claim
   without a suite hash is not a claim: it names no evidence.

### What a conformance claim looks like

```
BTDFv13 core-r+core-w+nano-r suites=0 suite-hash=9f2c…
```

Reader and writer are **different properties, and reader vectors do not test the
writer.** A reader-only implementation reports `reader-conformant`, never
`conformant`. Writer conformance additionally requires a **second
implementation** sealing from the pinned recipe and producing identical bytes
across at least 100 configurations — and a vector file exported *from* an
implementation must never be cited as evidence that that implementation is
writer-conformant (CONF-38).

---

## Running the generator in this repository

```
go run ./cmd/genvectors13              # regenerate the suite into ./vectors13
go run ./cmd/genvectors13 -check       # regenerate and diff; non-zero on drift
go run ./cmd/genvectors13 -report      # print the coverage report
go run ./cmd/genvectors13 -publication # additionally apply §B.1's publication gate
go test ./vectors13/...                # the harness's own property tests
```

`-check` is the CI gate and is why the vectors are **byte-pinned**. Without it a
change to the encoder, a recipe or the schema is absorbed silently into the next
regeneration, and the suite stops being evidence about anything — which is
exactly what happened upstream: the predecessor's vectors were regenerated from
the implementation they were meant to constrain, so they agreed with it by
construction.

`-check` catches a same-length single-byte edit. It is not a size comparison.

---

## The seam

Every byte in a `seal`, `open`, `derive` or `marshal` vector comes from an
implementation of the `Backend` interface in `backend.go` — the seven operations
of `FORMAT.md` §14 and nothing else. The generator is written entirely against
that interface and imports no v13 core.

Today the generator runs against `RefEncodeBackend`, which implements `encode`
and returns "unsupported" for everything else. The Wire phase replaces one line
in `cmd/genvectors13/main.go`:

```go
backend := &vectors13.RefEncodeBackend{}   // becomes the v13 core's backend
```

and 152 holes become vectors. Nothing else in the harness changes.

`RefEncodeBackend` stays useful after that. CONF-38 forbids citing an
implementation's own export as evidence about that implementation; two
independent encoders agreeing on `a218186161206162` is evidence, one encoder
agreeing with itself is not.

---

## Why four vectors is not zero

The four that exist are the ones that need no cryptography, and one of them is
the single most load-bearing vector in the suite.

**`cbor-det-24-neg1`** carries a CBOR map with both key `24` and key `-1`,
authored out of order. RFC 8949 §4.2.1 (bytewise on the encoded key, which v13
mandates) and §4.2.3 (length-first, which many libraries ship under the name
"canonical") produce **different bytes** for it:

```
§4.2.1   a2 1818 6161 20 6162      ← cbor_hex
§4.2.3   a2 20 6162 1818 6161      ← reject_hex
```

An implementation that reaches for its library's `canonical` encoder passes every
other vector in this suite while minting objects every conforming reader rejects.
No round-trip test can see it: such an implementation is perfectly consistent
with itself.

**`policy-cip1-byte-pinned`** encodes the CIP-1 policy to exactly the 49 bytes
SPEC-v13 §6.6 states — reproduced independently by the reference encoder, not
transcribed. It is the writer-conformance anchor for §6 and the figure §9.4.3's
159-byte standard header is built from.

The other two, `cbor-det-empty-text-24` and `cbor-det-cose-shaped`, catch the two
obvious partial fixes: special-casing negative keys (there are none in the first)
and assuming a COSE-shaped label set stays out of the divergent region (it does
not).

---

## What is in this directory

| file | what it is |
|---|---|
| `FORMAT.md` | **the specification of this format.** Language-independent, complete |
| `MANIFEST.json` | the index, the digests, the declared holes, the behavioural register |
| `ERRORS.json` | §13's closed error-token registry and OF-40's precedence, mirrored |
| `INDEX.json` | every vector the specification requires, with what it proves and what wrong implementation it catches |
| `BEHAVIOURAL.json` | §12.3's closed register of requirements no byte vector can pin |
| `v/` | the vector files |
| `*.go` | the harness. A third implementation does not need it and must not need it |

---

## Known gaps in this suite, declared rather than discovered

1. **152 holes blocked on the core.** Enumerated individually in
   `MANIFEST.missing`; the publication gate fails while any remains.
2. **106 index entries carry `appendix-b:<id>` in `covers`** instead of a
   requirement id, because Appendix B's prose for those rows names none.
   CONF-37's reverse mapping — every normative requirement to a vector or a
   behavioural entry — cannot be claimed until that count is zero. Inventing ids
   would have been worse than counting the gap.
3. **All 72 error tokens are raised by no vector** (CONF-45), because every
   `reject` vector is blocked on the core. `ErrAtomIntegrity` is the reason this
   is checked at all: it was registered upstream and raised by nothing, and an
   angstrom reader that computed no tag whatsoever passed every vector, every
   seal and every round trip.
4. **Group L is 28 vectors, not the 26 §B.1 states.** Appendix B names 25 by
   name; CONF-45 separately names three tokens — `ErrBareSidecarUnresolvable`,
   `ErrBareDomainNotExactPower`, `ErrBareFIPSClaimRefused` — as having no Group L
   vector at all and requiring one before U3 closes. Those three are indexed with
   ids coined here, marked as such. §B.1's count and Appendix B's list disagree
   with each other by one independently of that.
5. **Two Appendix B ids are respelled** because they do not satisfy CONF-15's own
   id pattern. See `FORMAT.md` §3.1. Both are specification defects.
6. **`×N` rows are not yet expanded into individual ids.** `INDEX.json` records
   the multiplicity as `cases`; the sub-id convention is specified in
   `FORMAT.md` §3.1 and applies when the vectors are minted.
