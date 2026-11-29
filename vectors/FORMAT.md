# The Binary TDF v13 conformance vector file format

**Version 1.** Normative for `schema: "btdf-vector/1"` and
`schema: "btdf-manifest/1"`.

This document specifies the suite's file format completely. **You can implement a
conforming harness in Java, Rust, C#, Python or anything else from this document
alone.** It names no function, no package, no struct and no source path in any
language, and it will not start doing so — that prohibition is SPEC-v13 CONF-10,
and its absence upstream is defect **D10**: neither nanoTDF v12 nor DSP Binary
TDF ever shipped cross-SDK byte vectors, and several defects survived for years
inside that gap.

Where this document and `docs/btdf/SPEC-v13.md` §12 disagree, **§12 wins** and this
document has a bug. Where §12 and the *bytes in a vector file* disagree, **the
vector wins** (§12.1) and the prose is a defect.

---

## 1. Layout

```
<suite root>/
  MANIFEST.json           the index, the digests, and the declared holes
  ERRORS.json             the closed error-token registry, mirrored from §13
  BEHAVIOURAL.json        the requirements no byte vector can pin
  INDEX.json              every vector the specification requires, as data
  v/<id>.json             one vector per file; the filename stem IS the id
  v/bitflip-exemptions.json   CONF-48's structural exemption list
```

`v/` is a tree, not a flat directory: an id may contain `/`, so
`angstrom/counterblock-adjacent` lives at
`v/angstrom/counterblock-adjacent.json`.

`MANIFEST.json` is the only file a harness must read first. Everything else is
reachable from it.

`INDEX.json` and `BEHAVIOURAL.json` are additions of this suite, not of §12.
They exist because CONF-28 says "a required vector in neither `vectors` nor
`missing` is a suite defect", and *required* has to be readable from somewhere or
the rule is unfalsifiable and the manifest degenerates into a description of
whatever happens to exist. See §7.

---

## 2. Encoding rules — all files

These are CONF-11, CONF-12, CONF-13 and CONF-14. A harness **MUST** fail a file
that violates any of them, and **MUST** report it as a *suite defect*, distinct
from a conformance failure.

| rule | requirement |
|---|---|
| CONF-11 | Strict RFC 8259 JSON. UTF-8, **no BOM**. LF line endings. Two-space indentation. Exactly one trailing LF. No comments, no trailing commas, no `NaN`, no `Infinity`. |
| CONF-12 | Every number is a JSON **integer** in `[0, 2⁵³−1]`. No floats, no exponent notation. Any non-integer quantity is a hex string. |
| CONF-13 | Every byte string is **lowercase hexadecimal**, even length, no `0x` prefix, no separators. The empty byte string is `""`. A member whose name ends `_hex` holds such a string; a byte-valued member whose name does not end `_hex` does not exist. |
| CONF-14 | Object member order follows the schema tables below. |

CONF-14 is not cosmetic. It keeps a one-field change to a one-line diff, and a
vector nobody can review is a vector nobody does review.

**Two encoder details that are easy to get wrong and change file bytes:**

- Do **not** HTML-escape. `<` is `<`, never `<`. Both are RFC 8259;
  only one is the file, and CONF-30's digest is over file bytes.
- Emit exactly one trailing LF. Two is a violation; zero is a violation.

---

## 3. `v/<id>.json` — the vector document

Members, in emission order (CONF-14):

| # | member | type | required | meaning |
|---|---|---|---|---|
| 1 | `schema` | string | MUST | Exactly `"btdf-vector/1"` |
| 2 | `id` | string | MUST | Matches `^[a-z0-9]+([-/][a-z0-9]+)*$` and equals the filename stem |
| 3 | `kind` | string | MUST | One of the six in §4 |
| 4 | `description` | string | MUST | One sentence: what this vector pins |
| 5 | `classes` | array of string | MUST | ≥1 class token from §5 |
| 6 | `covers` | array of string | MUST | ≥1 requirement id (§6) |
| 7 | `entropy` | array | seal only | Ordered, named, explicit random draws (§8) |
| 8 | `input` | object | MUST | Kind-specific (§9) |
| 9 | `expect` | object | MUST | Kind-specific (§10) |
| 10 | `notes` | string | MAY | Prose for a human. **Never load-bearing.** |

> **There is no `provisional` member and there is no way to add one.** CONF-15
> forbids it and a harness MUST fail a file that carries one. The predecessor's
> vectors were marked provisional at creation and stayed provisional for the life
> of the format: a per-file escape hatch converts "we have not finished" into a
> property of a file nobody re-reads. Holes go in `MANIFEST.missing`, where they
> are countable, greppable, diffable and failable.

### 3.1 Id spelling and multiplicity

Several rows of SPEC-v13 Appendix B carry a `kind` of the form `reject ×4`. That
is one **row** describing **four vectors**, and §12.5 gives one id per file. This
suite resolves it as follows, and a third implementation may rely on it:

> A row whose kind carries `×N` becomes `N` vectors whose ids are
> `<row-id>/<case>`, where `<case>` is a lowercase kebab-case discriminator
> naming the case — for example `reject-enc-invalid/len-32`,
> `reject-enc-invalid/prefix-00`. `INDEX.json` records the row and its `cases`
> count; `MANIFEST.json` records the individual vectors.

Two ids in Appendix B do not satisfy CONF-15's own pattern and are respelled
here. Both are recorded as specification defects in `INDEX.json`'s `notes`:

| Appendix B | this suite | why |
|---|---|---|
| `angstrom/overhead-CIP-A` | `angstrom/overhead-cip-a` | uppercase; the id pattern is lowercase-only |
| `reject-reserved-binding-config-bit-6/-7` | `reject-reserved-binding-config-bit-6`, `…-7` | not a legal id, and not a legal filename stem, and it is two vectors |

---

## 4. `kind` — the six

| kind | inputs | asserts | needs crypto |
|---|---|---|---|
| `seal` | full recipe + entropy | exact object bytes, sizes, derived keys | yes |
| `open` | pinned bytes + private key | exact plaintext + exact parsed fields | yes |
| `reject` | pinned bytes | exact error token, and the **stage** at which it fires | partly |
| `derive` | key-schedule inputs | exact key/keystream bytes, and distinctness | KDF only |
| `encode` | a CBOR value model | exact encoded bytes, and rejected alternates | **no** |
| `behavioural` | a named harness scenario | ordered events and operation counts, **never bytes** | varies |

`derive` and `encode` exist so the two most defect-prone constructions — the key
schedule and the deterministic encoder — are testable **before** an
implementation can seal anything. Finding an encoder bug from an eight-byte
comparison is worth more than finding it from a 184-byte object mismatch.

---

## 5. `classes` — the closed set

`core-r`, `core-w`, `nano-r`, `nano-w`, `angstrom-r`, `angstrom-w`,
`angstrom-zeroauth-r`, `angstrom-zeroauth-w`, `bundle-r`, `bundle-w`,
`bare-r`, `bare-w`.

`-r` is reader, `-w` is writer. **They are different properties and reader
vectors do not test the writer.** A harness skips a vector only when its
`classes` are disjoint from the claim, and a skipped vector is reported as
`skipped` **with the class that caused it — never as `passed`** (CONF-31).

`core-r` is mandatory for every claim (CONF-2).

---

## 6. `covers`

Each element is one of:

- a requirement id: `OF-n`, `KS-n`, `PB-n`, `SN-n`, `ANG-n`, `BARE-n`, `CONF-n`
  (optionally with a trailing letter, e.g. `ANG-29a`);
- an overhead-table token: `overhead-table:<row-id>`, where `<row-id>` is
  verbatim from the first column of SPEC-v13 §9.4.3;
- **this suite's addition:** `appendix-b:<id>`, meaning *"required by Appendix B
  row `<id>`; the Appendix A requirement mapping for this vector is not yet
  established."* It is a declared gap, not a requirement id. `INDEX.json`
  carries the count in `covers_fallback_count` so it is countable rather than
  invisible, and it must reach zero before the suite can claim CONF-37.

---

## 7. `MANIFEST.json`

```json
{
  "schema": "btdf-manifest/1",
  "suite_version": 1,
  "format": "BTDFv13",
  "suite_sha256": "<64 lowercase hex>",
  "vectors": [
    { "id": "…", "file": "v/….json", "kind": "…",
      "classes": ["…"], "sha256": "<64 lowercase hex>" }
  ],
  "missing": [
    { "id": "…", "blocks": ["bare-r"], "blocked_on": "U3",
      "why": "SP 800-38G Rev 1 finalisation unconfirmed" }
  ],
  "behavioural": [
    { "id": "CONF-7", "why": "write-side state machine",
      "asserted_by": "cross-container DEK reuse harness" }
  ]
}
```

### 7.1 `missing` is load-bearing

CONF-28: **every required vector that does not exist MUST appear here**, with a
`blocked_on` naming a register entry or open-item id. A required vector in
neither `vectors` nor `missing` is a suite defect and the harness **MUST fail the
run**.

The absent-artifact defect is invisible to every test that exists. Making the
hole an element of an array makes it countable, greppable, diffable and failable.
§12.6 calls this "the single structural change that distinguishes this suite from
the ones that preceded it".

At publication, exactly two `blocked_on` values are permitted (§B.1):

| blocked_on | covers |
|---|---|
| `U3` | `bare/*` — §11's bare profile, gated on SP 800-38G Rev 1 |
| `OPEN-9` | angstrom **string** vectors, while the base64 alphabet is undecided |

**No other hole is permitted at publication.** This suite additionally uses the
value `IMPL-CORE-NOT-YET-BUILT` for vectors whose bytes cannot be produced
because the v13 core does not exist yet. That value is *deliberately* not a
plausible register id: it is greppable, and the harness's publication gate fails
while any of them remain. It must not appear in a published suite.

### 7.2 `behavioural` is load-bearing

CONF-29: every conformance requirement that no byte vector can pin appears here
with the assertion that does cover it. **Silence about a gap is forbidden; a
listed gap is acceptable.** `BEHAVIOURAL.json` in this suite is the same data in
its source form, extracted from §12.3's closed register.

### 7.3 `suite_sha256` — CONF-30, exactly

A harness **MUST** recompute this from the files on disk and **MUST** fail the run
if it differs. The steps are spelled out because raw-versus-hex and
id-versus-path are each a silent fork: two conformant harnesses over the
identical vector set would emit claims that do not match, defeating the only
mechanism CONF-6 offers for comparing implementations.

1. Sort the `vectors` array by the `id` member, **bytewise ascending over its
   UTF-8 octets**. The `file` member takes no part in the sort.
2. For each entry in that order, emit
   `id_utf8 ‖ 0x00 ‖ digest`
   where `id_utf8` is the `id` member's UTF-8 octets **with no path prefix** and
   no terminator beyond the single `0x00`, and `digest` is the **32 raw octets**
   of `SHA-256(vector file bytes)` — **not its hex spelling**.
3. `suite_sha256 = SHA-256(concatenation of step 2)`, rendered as 64 lowercase
   hex characters.

`missing` and `behavioural` take no part: adding a vector must change the hash,
closing a hole must change the hash, and rewording a rationale must not.

Worked check, for a two-entry suite with ids `alpha` and `zulu`:

```
SHA-256( "alpha" ‖ 00 ‖ SHA-256(bytes of v/alpha.json)
       ‖ "zulu"  ‖ 00 ‖ SHA-256(bytes of v/zulu.json) )
```

### 7.4 The conformance claim — CONF-6

```
BTDFv13 <class>[+<class>...] suites=<n>[,<n>...] suite-hash=<64 hex>
```

Example: `BTDFv13 core-r+core-w+nano-r suites=0 suite-hash=9f2c…`.

**A claim without a suite hash is not a claim: it names no evidence.** A
reader-only implementation reports `reader-conformant`, never `conformant`
(CONF-1).

---

## 8. `entropy` — explicit draws, never a seed

```json
"entropy": [ { "name": "hpke-ephemeral-scalar", "hex": "<64 hex>" } ]
```

- Present for `kind: "seal"`. Absent for every other kind. (CONF-16)
- The harness supplies these values **in array order** to the implementation's
  deterministic seam, and the implementation consumes them in that order.
  (CONF-17)
- An implementation that requests **more** draws than the array supplies **fails
  the vector** and **MUST NOT** fall back to a system entropy source. One that
  consumes **fewer** also fails. (CONF-18)

**The registry is closed at two entries:**

| name | length | consumed by |
|---|---|---|
| `hpke-ephemeral-scalar` | 32 bytes | the sender-side `Encap` of SPEC-v13 §3.5 for suite 0 (P-256) |
| `hpke-ephemeral-scalar-p384` | 48 bytes | the sender-side `Encap` of SPEC-v13 §3.5 for suite 1 (P-384) |

A `seal` vector for a standard-mode object carries **exactly one** entropy entry
(`hpke-ephemeral-scalar` for suite 0; `hpke-ephemeral-scalar-p384` for suite 1)
(CONF-19). A seed is only meaningful together with its expansion
function and draw order, and both live in code — which is exactly what CONF-10
forbids a vector from depending on. Pinning the draws directly also turns the
draw *count* into an assertion: v13 uses the deterministic IV construction
everywhere and the RBG construction nowhere, so an implementation needing a
second draw to fill a payload IV is non-conformant and fails here rather than
silently.

There is no `kek-wrap-nonce-*`: v13 defines no symmetric-KEK path. Angstrom adds
none, because identifier allocation is sequential — which is precisely what makes
angstrom byte-pinnable.

---

## 9. `input`, by kind

`input` is an object. Member names are stable; a harness MUST ignore no member it
does not recognise — an unrecognised member is a suite defect, because a vector
carrying an input the harness drops is a vector that tests something else.

| kind | members |
|---|---|
| `seal` | `mode` (`"standard"`\|`"nano"`\|`"angstrom"`\|`"bundle"`), `recipe` (object), `plaintext_hex` |
| `open` | `object_hex` or (`header_hex` + `frames_hex`) or (`header_hex` + `atoms_hex`); `recipient_private_hex` |
| `reject` | `object_hex`, plus the dependants the stage re-run needs (§10.3) |
| `derive` | `recipe` (object) |
| `encode` | `model` (a §11 CBOR value model) |
| `behavioural` | `scenario` (a name from §12.3's register), plus scenario parameters |

---

## 10. `expect`, by kind

### 10.1 `seal`

| member | required | meaning |
|---|---|---|
| `object_hex` | standalone object | every byte |
| `header_hex`, `frames_hex` | collection | header, then frames in order |
| `atoms_hex` | angstrom | container header, then atoms in emission order |
| `sizes` | MUST | `{ "header": n, "overhead": n, "total": n }` |
| `info_hex` | MUST | the reconstructed purpose statement |
| `binding_input_hex` | MUST | `HeaderPrefixAndSections`, exactly as emitted |
| `binding_hex` | MUST | the 16-byte tag |
| `derived_keys` | MAY | `[ { "label": …, "ctx_hex": …, "length": n, "key_hex": … } ]` |
| `must_not_equal` | MAY | `[ { "field": …, "hex": …, "why": … } ]` |

**CONF-20.** `sizes.overhead` **MUST** equal `sizes.total − len(plaintext)`, and
the harness MUST assert it. An arithmetic inconsistency *inside a vector file* is
a suite defect and fails the run.

**CONF-21.** Where `must_not_equal` is present the harness MUST assert inequality
against every entry and MUST report a match as a distinct, **named** failure —
never as a generic mismatch.

> `must_not_equal` is the most valuable field in this schema, and a harness that
> treats it as optional decoration has thrown away most of the suite's
> diagnostic power. Several of this format's worst failure modes produce output
> that is *self-consistent and round-trips perfectly*: the naive angstrom counter
> block; sealing three sections under one key; folding the policy into `info`;
> compressing `enc` on both sides. Against those, "your bytes differ from ours"
> is a dead end. This field carries **the exact bytes the known-wrong
> construction produces**, so the harness can say *"you implemented the naive
> counter block"* instead of *"byte 41 differs"*.

**A `seal` vector is not finished when the bytes match.** The harness MUST then
re-open the produced bytes with `recipient_private_hex` and assert the plaintext
round-trips, and MUST run `marshal` on the produced bytes. A vector that seals
correctly but does not re-open is a suite defect.

### 10.2 `open`

| member | required | meaning |
|---|---|---|
| `plaintext_hex` | MUST | exact plaintext |
| `fields` | MUST | flat map of parsed header field name → value |

`fields` uses **only** the closed vocabulary below, and a harness **MUST fail a
vector that uses a name outside it** (CONF-49). Byte-valued members end `_hex`;
enumerations are the integer wire value; booleans are `0` / `1`.

```
suite  has_metadata  has_key_access  has_writer_signature  profile
angstrom_profile_word  container_id_hex
locator_scheme  locator_key_id_class  locator_body_hex  locator_key_id_hex
policy_disposition  policy_encoding  policy_body_hex
metadata_disposition  metadata_encoding  metadata_body_hex
key_access_disposition  key_access_encoding  key_access_body_hex
binding_hex  enc_hex
signer_class  signer_identity_hex  signature_hex
policy_fqns  authenticated  policy_encrypted  nonce_hex
```

An implementation exposes the mapping from its own representation to these
names. **The names are the suite's, not any implementation's** — without a closed
vocabulary the first implementation to author an `open` vector freezes its own
struct names into the normative suite, which is the defect CONF-10 exists to
prevent.

### 10.3 `reject`

| member | required | meaning |
|---|---|---|
| `error` | MUST | exactly one token from `ERRORS.json` |
| `error_detail_contains` | MAY | a substring the diagnostic MUST contain |
| `stage` | MUST | `parse`, `binding`, or `decrypt` |
| `by_class` | MAY | token overrides keyed by class token |

**CONF-22.** The harness MUST assert the implementation returned **no plaintext,
no partial plaintext, no stream prefix and no unwrapped key**. A non-empty output
alongside an error fails the vector *regardless of the token*.

**CONF-23 — `stage` is verified by differential re-run, not by trust:**

- `parse` — re-run with `recipient_private_hex` **withheld**; the identical error
  token MUST be observed. *A parse-stage rejection that needs the private key is
  not a parse-stage rejection.*
- `binding` — re-run with **all ciphertext the object governs** replaced by an
  equal-length run of `0x00`; the identical error token MUST be observed.
  "Ciphertext the object governs" is: the payload, for a standard object; **every
  frame body supplied to the harness**, for a collection header; **every atom
  body supplied**, for an angstrom container header; and the **sealed-section
  bodies** for a bundle — with the re-run additionally asserting that no sealed
  section was decrypted and no dictionary entry was returned.
- `decrypt` — no re-run.

For a collection header, an angstrom container header or a bundle, the vector
MUST supply the dependent frames, atoms or dictionary consumers in `input`, so
the binding-stage re-run has something to zero and the harness can assert that
**zero of them were opened**.

> Validation *order* is invisible in a single-run result: an implementation that
> decrypts first and checks the binding afterwards returns exactly the same
> token. The re-runs are the only external view of the verify-before-decrypt
> property, which is the entire value of the binding to a policy enforcement
> point.

### 10.4 `derive`

```json
"expect": {
  "outputs": [ { "name": "k_policy", "hex": "…" } ],
  "distinct": [ ["k_policy", "k_metadata", "k_keyaccess"] ],
  "must_not_equal": [ { "field": "…", "hex": "…", "why": "…" } ]
}
```

**CONF-24.** Where `distinct` is present the harness MUST assert pairwise
inequality across each group and MUST report a collision as a **named** failure.

### 10.5 `encode`

```json
"expect": {
  "cbor_hex": "a218186161206162",
  "reject_hex": [ { "hex": "a220616218186161", "why": "…" } ]
}
```

`cbor_hex` is the **one** correct encoding. `reject_hex` carries encodings of the
**same logical value** a conforming decoder MUST refuse.

### 10.6 `behavioural`

```json
"expect": {
  "scenario": "cross-container DEK reuse harness",
  "events": ["reserve", "seal", "…"],
  "counters": { "asymmetric_ops": 1, "key_service_calls": 1, "…": 0 }
}
```

It **MUST NOT** assert bytes.

---

## 11. The CBOR value model

JSON cannot express a CBOR map keyed by `-1`, and a vector that cannot express
`{24: …, -1: …}` cannot test the one thing SPEC-v13 §6.3 requires. The model is a
**closed tagged union**: exactly one member per object.

| model | CBOR produced |
|---|---|
| `{"int": n}` | major type 0 if `n ≥ 0`, else major type 1 |
| `{"bytes": "<hex>"}` | major type 2 |
| `{"text": "…"}` | major type 3 (UTF-8) |
| `{"array": [ item, … ]}` | major type 4 |
| `{"map": [[k, v], …]}` | major type 5 |
| `{"tag": [n, item]}` | major type 6 — **encode-side only, for `reject_hex`** |
| `{"simple": n}` | major type 7 — **encode-side only, for `reject_hex`** |
| `{"raw": "<hex>"}` | *this suite's addition:* pre-built CBOR bytes, spliced verbatim. **Encode-side only, for `reject_hex`**, so that an alternate the model cannot otherwise express — an indefinite-length string, a non-shortest head — can still be pinned. It is never a valid model value. |

**CONF-25.** `map` is an array of two-element `[key, value]` arrays **in the
author's order, and that order MUST NOT be the §4.2.1 order.** The encoder is what
sorts. *A model that arrives pre-sorted cannot distinguish an implementation that
sorts correctly from one that does not sort at all.*

**CONF-26 / CONF-27.** Floating-point and indefinite-length items MUST NOT appear
as *valid* model values and MUST be rejected on parse. They exist in the model
only so `reject_hex` can carry them.

### 11.1 The encoding rules a harness must implement

To encode a model to CBOR:

1. **Heads are shortest-form.** `0..23` in the initial byte; else `24` + one
   byte; `25` + two; `26` + four; `27` + eight. Big-endian throughout. A
   non-shortest head is unreachable except through `raw`.
2. **Negative integers** are major type 1 with argument `-1 − n`.
3. **Maps sort on the ENCODED KEY, bytewise ascending** — RFC 8949 **§4.2.1**.
   Compare the encoded key byte strings with an unsigned byte comparison. **Do
   not** compare length first.
4. Two equal encoded keys is a duplicate and is refused, not emitted.

**Rule 3 is the one that decides interoperability, and it is why this suite
exists.** RFC 8949 §4.2.3 defines a *different* rule — shorter encoded key first,
then bytewise — and many CBOR libraries ship it under the name "canonical". The
two rules produce different bytes:

| model, authored out of order | §4.2.1 (correct) | §4.2.3 (refused) |
|---|---|---|
| `{"map":[[{"int":-1},{"text":"b"}],[{"int":24},{"text":"a"}]]}` | `a218186161206162` | `a220616218186161` |
| `{"map":[[{"text":""},{"text":"a"}],[{"int":24},{"text":"b"}]]}` | `a218186162606161` | `a260616118186162` |

Key `24` encodes to `1818` (two bytes) and key `-1` to `20` (one byte). Bytewise
puts `24` first because `0x18 < 0x20`; length-first puts `-1` first because it is
shorter. **An implementation that picks §4.2.3 passes every other vector in this
suite while minting objects every conforming reader rejects.** That is why
`cbor-det-24-neg1` exists and why the wrong encoding is pinned in `reject_hex`
rather than merely described.

---

## 12. `ERRORS.json`

```json
{
  "schema": "btdf-errors/1",
  "format": "BTDFv13",
  "of40_precedence": [ { "rank": 1, "tokens": ["ErrLegacyFormatUnsupported", "…"] } ],
  "count": 72,
  "tokens": [ { "token": "ErrTruncated", "raised_when": "…", "of40_precedence": 2 } ]
}
```

The registry is **closed**: a token named differently in an implementation
invalidates every `reject` vector that references it.

**CONF-45.** Every token here MUST be raised by at least one vector, or appear in
`MANIFEST.behavioural` with the assertion that raises it. **A token raised by
nothing is an untested rejection path and is a suite defect.** `ErrAtomIntegrity`
is the worked example: it was registered and raised by no vector, and an
implementation that treated angstrom tag profiles 1, 2 and 3 as *zero-auth* —
decrypting and returning plaintext without computing or comparing any tag —
passed every vector in its group, every seal vector and every round trip.

`of40_precedence` is the normative error precedence of §13.0. Where one input
violates more than one requirement, a reader returns the token of the **earliest**
violated check. Without it the angstrom profile-word sweep alone is
indeterminate: most of the 65,424 rejected patterns violate several rules at
once — `0x8601` sets a reserved bit, sets `CIPHER = 1` **and** sets
`PERMUTED_ALLOC = 1` — and three separate requirements name a different token for
it.

---

## 13. `INDEX.json` — this suite's addition

One entry per vector the specification requires, whether or not it exists yet.

```json
{
  "schema": "btdf-vector-index/1",
  "count": 188,
  "covers_fallback_count": 106,
  "vectors": [
    { "id": "cbor-det-24-neg1", "group": "C", "group_title": "deterministic CBOR",
      "kind": "encode", "also_kinds": [], "cases": 1, "stage": null,
      "classes": ["core-r", "core-w"], "covers": ["CONF-3", "CONF-25", "PB-26"],
      "proves": "…", "catches": "…",
      "blocked_on": "U3", "notes": "…",
      "overhead_row": { "row_id": "std-s1-ref-ref", "header": 93, "framing": 15,
                        "total": 108, "payload_sweep": true,
                        "sweep_sizes": [0, 11, 32, 64, 1048576] } }
  ]
}
```

`proves` and `catches` are both mandatory and both come verbatim from SPEC-v13
Appendix B. `catches` is not decoration: §12.1 states that *a vector suite that
does not contain a discriminating input is not evidence*, and the only way to
tell a discriminating vector from a decorative one is to be able to name the
wrong implementation it rejects.

`cases` is the `×N` multiplicity of the Appendix B row (§3.1).

`overhead_row` is present exactly on the vectors that reproduce an **absolute**
row of §9.4.3. CONF-35's gate is **bidirectional**: the run fails if the table
has a row id no vector covers, *or* a vector covers a row id the table does not
have. The additive-modifiers table carries no row ids and CONF-35 does not apply
to it.

---

## 14. The seven harness operations

An implementation under test exposes exactly these. Nothing else is needed to run
the suite.

| operation | input | output |
|---|---|---|
| `seal` | `input`, `entropy` (ordered) | bytes, sizes, derived keys, `info`, binding input, binding |
| `open` | bytes, `recipient_private_hex` | plaintext, parsed fields (§10.2), or an error token |
| `derive` | `input` | named byte strings |
| `encode` | a CBOR value model | bytes |
| `decode` | bytes | accepted, or an error token |
| `marshal` | bytes | the object re-emitted from its parsed form, or an error token |
| `counters` | — | `{asymmetric_ops, key_service_calls, kdf_calls, aead_ops, aead_open_attempts, cbor_decodes, network_calls, durable_writes}`, monotonic since the last reset |

**`marshal`** — parse `object_hex`, re-emit from the parsed representation, assert
byte equality with the input. A harness MUST run it on every `open` vector and on
the produced bytes of every `seal` vector, and MUST report a difference as the
distinct named failure `ErrMarshalNotByteIdentical`, never as a generic mismatch.

> **CONF-47.** An implementation with no re-emission path MUST report `marshal`
> as unsupported and MUST NOT claim any `*-w` class. OF-12 is unmeasurable
> without it: `open` returns plaintext and parsed fields and `decode` returns
> accepted-or-error, so a reader that lowercases the locator body or NUL-trims
> the key identifier on re-emission passes every other vector, and the failure
> surfaces as a binding mismatch at some later consumer.

**CONF-46.** Any class claim requires `counters`, reset at the start of each
vector. Without it a `behavioural` vector has no channel to travel on.

---

## 15. The two harness gates that are not vectors

Neither can be a file, and both are among the highest-value artifacts in the
suite.

| gate | rule | why not a vector |
|---|---|---|
| enum and reserved-bit coverage | **CONF-33** | Enumerate the implementation's registered parser tables **at run time**; fail if any registered value or reserved bit position has no vector whose `covers` names it. A hand-maintained list only catches someone who adds to the list and forgets the vector — a tautology. Deriving from the parser catches someone who adds to the *parser*, which is the actual event. A file whose content is a function of the implementation under test is the exact opposite of CONF-10. |
| single-bit-flip sweep | **CONF-48** | For one canonical object per mode, flip every bit in turn and assert each flip either fails to parse, fails to open, or derives a different key. Exemptions live in `v/bitflip-exemptions.json`, named **structurally** — field name plus bit index *within that field*, **never an absolute offset** — each with a `why`. An exempt bit with no `why` fails the run. It is addressed by bit position, which is the byte-offset addressing CONF-41 forbids inside a vector. |

---

## 16. Vector construction rules

- **CONF-39.** Every key, scalar and identity is test-only and is labelled so in
  the file.
- **CONF-40.** Every vector is a **pure function of its file**: no clock, no
  ambient randomness, no filesystem, no network, no environment.
- **CONF-41.** A `reject` vector applies **exactly one named mutation** to a
  named base vector, and names the field **structurally** — `policy_body`,
  `binding`, `binding_config`, `locator_body` — **never a raw byte offset**.
  Regions are resolved against the **pristine** object before the mutation.
- **CONF-42.** A region capture appearing more than once in the object is
  rejected by the generator, not guessed at.
- **CONF-43.** A vector whose expected bytes cannot be reproduced
  deterministically **MUST NOT** be a `seal` vector. It is an `open` vector plus a
  `derive` vector, or it does not exist. The one known case is the ECDSA writer
  signature, whose signer hedges its per-signature nonce.

> A mutation naming "byte 118" silently starts hitting a different field the day
> the locator grows a key identifier, and the test stays green while testing
> nothing.

---

## 17. The report a harness emits

```json
{ "schema": "btdf-report/1",
  "claim": "BTDFv13 core-r suites=0 suite-hash=…",
  "suite_sha256": "…",
  "results": [ { "id": "…", "verdict": "passed|failed|skipped", "detail": "…" } ] }
```

Every vector in the manifest is run and gets a verdict. Skipping is permitted
only for a vector whose `classes` are disjoint from the claim, and a skipped
vector is reported as `skipped` with the class that caused it — **never as
`passed`** (CONF-31, CONF-32).

---

## 18. Known divergences from SPEC-v13 §12, declared

Everything this suite does that §12 does not literally say. Each is here so it is
reviewable rather than discovered.

| # | divergence | why |
|---|---|---|
| 1 | `INDEX.json` and `BEHAVIOURAL.json` are additional files | CONF-28 is unfalsifiable without a machine-readable statement of what is required; §12.6's manifest alone cannot express it |
| 2 | `covers` admits an `appendix-b:<id>` token | Appendix B's prose names no requirement id for 106 of its rows; inventing ids would be worse than declaring the gap |
| 3 | The model admits a `raw` arm | `reject_hex` must be able to carry an indefinite-length item and a non-shortest head, which the seven closed arms cannot express |
| 4 | `blocked_on: "IMPL-CORE-NOT-YET-BUILT"` | a pre-publication state §B.1 does not contemplate; spelled to be greppable and gated |
| 5 | Two Appendix B ids respelled (§3.1) | they do not satisfy CONF-15's own id pattern |
| 6 | `×N` rows expand to `<row-id>/<case>` ids (§3.1) | §12.5 requires one id per file and Appendix B does not give sub-ids |

Divergences 1, 2, 4 and 6 are gaps in §12 and should be folded back into it.
Divergence 5 is a defect in Appendix B.
