# Binary TDF v13 — README concept inventory (working draft)

**What this is.** A working inventory of the concepts, tables and facts a new
reader needs, gathered before we restructure the `binary-tdf-v13` README. It is
not the README and has no narrative order yet. Non-normative; where it and
`SPEC-v13.md` disagree, the spec is right and this file is stale.

**What is wanted next.** (1) The section 7.6 decision applied to the spec. (2) The figures in
section 13, built as SVG. (3) A README restructure that uses this material.
Section 14 lists the work.

**Source.** `SPEC-v13.md` at `9798b9e` (2026-11-26). Section numbers and
requirement ids point at that revision. Figures marked *(derived here)* are my
arithmetic from the spec's formulas and are not printed in the spec.

**Settled 2026-11-27.** Section 7.6: angstrom-64 under class keys is capped at
65,536 atoms per key. The spec change is pending with the TDFLite seat.

---

## 1. What a new reader cannot learn from today's README

The current README covers status, reading order, governance and how to report a
defect. It does not say:

- what problem the format solves, or for whom
- that there are three ways to carry a payload, and how to choose between them
- how big anything is (header, per-payload overhead, maximum sizes)
- what the header contains
- what "angstrom" is, which is the most novel part of the format
- what cryptography is used, in one place
- what is deliberately not protected

Everything below is raw material for filling those gaps.

---

## 2. Vocabulary

| term | meaning | spec |
|---|---|---|
| object | a header plus whatever that header's mode says follows it | §1 |
| header | the self-describing part: who can unwrap the key, the policy, the binding, the key agreement value. Same structure in every mode | §2.1 |
| profile id | one byte at offset 4 that selects the mode and every field width that varies with it | §2.4 |
| mode | standard, nano or angstrom: how payload bytes are carried | §1.3 |
| payload | the single encrypted body of a standard object | §7.2 |
| frame | one encrypted unit in a nano stream | §7.2 |
| collection | one nano header plus all the frames sealed under it | §1.3 |
| atom | one encrypted value (4 B to 64 KiB) living inside someone else's file format | §8 |
| container | the file or message that holds the angstrom header and its atoms (parquet file, JSON document, CoT message, PDF) | §8.1 |
| context | one angstrom header and everything sealed under it. Every angstrom parameter is fixed per context, never per atom | OF-15 |
| class | a partition of the atom identifier space. Under class keys, the set of atoms that share one key | §8.6 |
| bundle | a header with no payload, used as a lookup table for references | §9.3 |
| reference | a short id in a header that stands in for a KAS locator or a policy held in a bundle | §9.2 |
| KAS locator | where and under which key id the key service can be reached | §2.6 |
| policy section | the attribute policy, as deterministic CBOR; plaintext, sealed, or a 32-byte reference | §4, §6 |
| policy binding | a 16-byte keyed MAC over the header up to the end of the sections | §5 |
| encapsulated key | the 33-byte compressed ephemeral public point from HPKE | §3.4 |
| suite | the HPKE parameter set, selected by 3 bits of the binding config byte | §3.2 |
| tag profile | angstrom's tag length choice: 0, 32, 64 or 96 bits | §8.2 |
| sigil | an optional 2-byte marker (`t:` or `T:`) that helps find an atom in text | §8.3.5 |

---

## 3. The modes at a glance

| | standard | nano | angstrom | bundle |
|---|---|---|---|---|
| profile ids | `0x10`, `0x11` | `0x20`–`0x23` | `0x30` | `0x40` |
| what follows the header | exactly one payload | N frames, detached | nothing; atoms are in the container | nothing |
| header sent | with every object | once per collection | once per container | standalone |
| unit carries | length, ciphertext, tag | length, counter, ciphertext, tag | identifier, ciphertext, optional tag | n/a |
| self-delimiting | yes | per frame | no; the container supplies the extent | yes |
| stands alone | yes | a frame never does | an atom never does | yes |
| built for | one object in a blob column or a file | streams and many small messages under one policy | cells and fields inside an existing format | shared policies, locators, signer keys |

Two things that are not modes:

- **The bare profile** (§11): format-preserving encryption, zero expansion, zero
  integrity. Blocked; must not ship.
- **"Collection item"** (every frame carrying a full header): deleted. Its job
  is done by standard mode with references into a bundle (the PEP shape).

---

## 4. The header

Same field order in every mode (§2.1).

| offset | width | field | present |
|---:|---:|---|---|
| 0 | 3 B | magic + version, `L1M` | always |
| 3 | 1 B | binding config (suite, optional-section bits) | always |
| 4 | 1 B | payload config (profile id) | always |
| 5 | 2 B | angstrom profile word | angstrom only |
| 7 | 1 B + 1..255 B | container id length, container id | angstrom only |
| – | var | KAS locator | always |
| – | var | policy section | always |
| – | var | metadata section | optional |
| – | var | key-access section | optional |
| – | 16 B | policy binding | always |
| – | 33 B | encapsulated key | always |
| – | var | writer signature | optional |

Measured header sizes for the pinned example input (27-byte KAS URL, 8-byte key
id, 49-byte policy, suite 0, no optional sections; §9.4):

| shape | header |
|---|---:|
| inline locator, sealed policy | 159 B |
| inline locator, plaintext policy | 143 B |
| locator and policy both by reference (PEP shape) | 93 B |
| angstrom, inline + sealed, 16-byte container id | 178 B |
| angstrom, both by reference, 16-byte container id | 112 B |
| bundle with one 64-byte dictionary entry | 210 B |

Additive: metadata `+3 + M`; key-access `+3 + K`; writer signature `+67`
(signer key in bundle) or `+98` (inline key).

Caveat the spec insists on: the 93 B and 112 B shapes depend on a bundle, so
the honest cost is that figure plus bundle bytes divided by objects sharing it.

---

## 5. Profile registry (standard and nano)

| id | name | mode | length field | counter on wire | tag | overhead per payload/frame |
|---|---|---|---:|---:|---:|---:|
| `0x10` | `S1` | standard | 3 B | none | 12 B | 15 B |
| `0x11` | `S2` | standard | 8 B | none | 16 B | 24 B |
| `0x20` | `N1` tight | nano | 3 B | 3 B | 12 B | 18 B |
| `0x21` | `N2` large-object | nano | 8 B | 3 B | 12 B | 23 B |
| `0x22` | `N3` long-stream | nano | 3 B | 8 B | 16 B | 27 B |
| `0x23` | `N4` wide | nano | 8 B | 8 B | 16 B | 32 B |

Why four nano profiles: frame size and frame count are independent needs
(§2.4.1). Why tag length is not a free knob: NIST and RFC 5116 both require one
fixed tag length per key, so a different tag length is a different profile.

---

## 6. Capacity: standard and nano

| profile | max per payload/frame | max frames per header | total per header |
|---|---:|---:|---:|
| `S1` | ~16 MiB | 1 | ~16 MiB |
| `S2` | ~64 GiB | 1 | ~64 GiB |
| `N1` | ~16 MiB | 2²⁴ − 1 | ~256 TiB |
| `N2` | ~64 GiB | 2²⁴ − 1 | 2⁵² B (4 PiB), then rotate |
| `N3` | ~16 MiB | 2³² − 1 | 2⁵² B, then rotate |
| `N4` | ~64 GiB | 2³² − 1 | 2⁵² B, then rotate |

- 16 MiB is the 3-byte length field, which also counts the counter and tag.
- 64 GiB is AES-GCM's single-invocation limit, 68,719,476,704 B (SN-37).
- 2⁵² B per key is SN-38.
- A reader's configured maximum should default to at most 2²⁴ B (SN-5), so in
  practice that binds first.

---

## 7. Angstrom

### 7.1 The idea in three sentences

The container already knows where each field is and how long it is, so an atom
carries only what the container cannot supply: a 4- or 8-byte identifier and,
optionally, a short tag. Policy, key locator and key agreement are carried once
in the container header. The comparison that matters is not another v13 mode;
it is format-preserving encryption with no integrity, or plaintext.

### 7.1a The identifier does three jobs

This is the central trick and the README should say it early. Every atom
starts with one small identifier, and that identifier is:

1. **the key selector**: which key group ("class") the atom belongs to;
2. **the item counter**: which atom it is within that group;
3. **the encryption nonce**: the same bytes, padded with zeros, are the AES-GCM
   nonce (ANG-20), so no separate nonce is ever sent.

That is how an authenticated value fits in 8 bytes of overhead: 4 for an
identifier that would be needed anyway to say which key applies, and 4 for the
tag. Nothing else is on the wire.

**Narrow** is a 4-byte identifier. One number, split once per header into
group bits (high) and counter bits (low): 24 + 8, 16 + 16, or 8 + 24.
About 4.3 billion atoms per header however it is split.

**Wide** is an 8-byte identifier: a 4-byte group number, then a 4-byte item
number. No split to choose; about 4.3 billion groups of about 4.3 billion
atoms. It costs 4 more bytes per atom and exists for scale.

Each has a binary form (raw bytes, for parquet or protobuf) and a text form
(base64, for JSON or XML).

Worked example, narrow, 16 + 16 split, group 3, item 7:

```
identifier (on the wire)   00 03 00 07
                           └─┬─┘ └─┬─┘
                          group 3  item 7
nonce (never sent)         00 03 00 07 00 00 00 00 00 00 00 00
```

Rules that keep this safe: identifiers count up from 1 and never repeat or
wrap; value 0 is reserved, so the all-zero nonce cannot occur; the split is
fixed for the life of the header; a key is never reused across containers
(ANG-14 to ANG-19). With per-atom keys the identifier still feeds the nonce,
so an implementation that wrongly collapses to one key gets wrong answers
rather than keystream reuse (§8.7).

### 7.2 The choices a context makes (the profile word, §8.2)

| choice | options | what it trades |
|---|---|---|
| encoding | narrow or wide; binary or string | narrow = 4-byte identifier; wide = 8 bytes. String = base64 inside text formats |
| tag profile | zero-auth, 32, 64, 96 bits | bytes per atom against forgery resistance and operating conditions |
| key mode | per-atom key, or one key per class | per-atom is safest; class keys avoid one derivation per atom at columnar scale |
| class/counter split (narrow only) | 2²⁴ × 256, 65,536 × 65,536, or 256 × 2²⁴ | many small classes against few large ones |
| sigil | present or absent | 2 bytes for findability in mixed content |

112 of the 65,536 possible profile words are registered; everything else is
rejected before key material is touched.

### 7.3 The four tag profiles

| | zero-auth | angstrom-32 | angstrom-64 | angstrom-96 |
|---|---|---|---|---|
| tag bytes | 0 | 4 | 8 | 12 |
| atom size | 4 B – 65,536 B | 4 B – 32 B | 4 B – 32,768 B | 4 B – 65,536 B |
| forgery chance per attempt, at the size ceiling | no integrity | ~2⁻³¹ | ~2⁻⁵³ | ~2⁻⁸⁴ |
| class keys allowed | yes | **no** (ANG-5b) | yes, with a 2³² decryption budget per class key (ANG-5c) | yes |
| failed-verification budget per context | n/a | 2²² | 2³² | none |
| writer needs | proof that a signed container supplies integrity (ANG-28) | a named component that counts failures and rotates (ANG-27) | same as angstrom-32 | nothing extra |
| reader needs | verify the container signature first (ANG-28c); explicit opt-in | count failures | count failures | nothing extra |
| in v1 | withheld (NG-14, ANG-35) | yes | yes | yes |

Where no failure-counting component exists, angstrom-96 is the only admissible
authenticated profile (ANG-27).

### 7.4 Bytes per atom

Overhead per atom, binary shapes (constant, independent of value size; §8.9):

| shape | zero-auth | angstrom-32 | angstrom-64 | angstrom-96 |
|---|---:|---:|---:|---:|
| narrow binary | 4 B | 8 B | 12 B | 16 B |
| narrow binary + sigil | 6 B | 10 B | 14 B | 18 B |
| wide binary | 8 B | 12 B | 16 B | 20 B |
| wide binary + sigil | 10 B | 14 B | 18 B | 22 B |

String shapes are not constant, because base64 adds about a third. Narrow
string with sigil and a small identifier, overhead by value size
*(derived here from §8.3.3; the P = 10 row matches §8.9.3)*:

| value size | zero-auth | angstrom-32 | angstrom-64 | angstrom-96 |
|---:|---:|---:|---:|---:|
| 4 B | 6 B | 11 B | 16 B | 22 B |
| 10 B | 8 B | 13 B | 18 B | 24 B |
| 32 B | 15 B | 20 B | 26 B | 31 B |
| 100 B | 38 B | n/a | 48 B | 54 B |
| 1,000 B | 338 B | n/a | 348 B | 354 B |

The string prefix also grows with the identifier's magnitude (§8.4.1): 4 B for
identifiers 1–63, 5 B up to 4,095, 6 B up to 262,143, up to 9 B at 2³².

Smallest value that stays within 2× its own size (§8.9.6):

| profile | narrow binary | wide binary | narrow string |
|---|---:|---:|---:|
| zero-auth | 4 B | 8 B | 6 B |
| angstrom-32 | **8 B** | 12 B | 14 B |
| angstrom-64 | 12 B | 16 B | 22 B |
| angstrom-96 | 16 B | 20 B | 30 B |

The deployment rule the spec draws from that: a binary column of 8 bytes or
more gets real integrity inside a 2× budget; a text column needs 14.

### 7.5 How much one header can cover

Atoms per context and per class (§8.2, §8.3):

| encoding | split | classes | atoms per class | atoms per context |
|---|---|---:|---:|---:|
| narrow | 8-bit counter | 2²⁴ | 256 | 2³² − 1 |
| narrow | 16-bit counter | 65,536 | 65,536 | 2³² − 1 |
| narrow | 24-bit counter | 256 | 2²⁴ | 2³² − 1 |
| wide | fixed | 2³² − 1 | 2³² − 1 | ~2⁶⁴ |

Maximum plaintext per context *(derived here: atoms × size ceiling)*:

| | zero-auth | angstrom-32 | angstrom-64 | angstrom-96 |
|---|---:|---:|---:|---:|
| narrow | 256 TiB | 128 GiB | 128 TiB | 256 TiB |
| wide | effectively unbounded | effectively unbounded | effectively unbounded | effectively unbounded |

Identifier space is allocate-once: the split is fixed for the life of the
context, counters never wrap, and exhausting a class is an error (ANG-16,
ANG-19). Running out means a new container header.

So the storage ceiling is rarely the constraint. The constraints that bite are:

1. **Narrow has 2³² atoms total.** The parquet example in the spec (100 M rows
   × 5 columns = 500 M atoms) uses an eighth of it. That is why wide exists,
   at +4 B per atom.
2. **Text identifiers get longer as the context fills.** One extra byte per
   atom past 63, another past 4,095, and so on.
3. **Short-tag budgets are per context or per key, and under class keys reading
   counts against them.** See 7.6.

### 7.6 Angstrom-64 with class keys — decided 2026-11-27: cap the class

**Decision (Will, 2026-11-27): option A below.** Under class keys with
angstrom-64, one key covers at most 65,536 atoms. Not yet in the spec; the
TDFLite seat has the change. The rest of this section is the reasoning.

How to describe the result in the README: a class key is a lightweight key
derivation in front of the cipher. The header's root secret is never used to
encrypt; it is fed, with the group number, into a KDF, and the output encrypts
at most 65,536 atoms. Per-atom keys are the same idea with the whole identifier
as input and one atom per key. So class keys with the cap are the middle
setting: one derivation per 65,536 atoms, fast to seal and open, and every
per-key limit stays out of reach. No new key mode is needed for this; it is
what `KEY_MODE = 1` becomes once the cap exists.

Under class keys with angstrom-64, the spec bounds decryptions per class key
at 2³² (ANG-5c). NIST's limit counts every decryption under the key, including
ordinary reads. So the number of full read passes over a class is 2³² divided
by the class size *(derived here)*:

| atoms in the class | full read passes before rotation |
|---:|---:|
| 256 (narrow, 8-bit counter) | 16,777,216 |
| 65,536 (narrow, 16-bit counter) | 65,536 |
| 2²⁰ (about one parquet row group) | 4,096 |
| 2²⁴ (narrow, 24-bit counter) | 256 |
| 2²⁹ (the 500 M-atom column) | 8 |
| 2³² (a full wide class) | 1 |

Eight reads of a column is not a usable lifetime for an analytics file, and
the count has to hold across every reader of every copy, which no single
reader can enforce for an offline file.

Writing is never the constraint. Independent of reads, the items one shared
key can cover are fixed by the layout *(max data derived here: items × 32,768
B)*:

| layout | keys per header | items per key | max data per key |
|---|---:|---:|---:|
| narrow, 8-bit counter | 16.7 million | 256 | 8 MiB |
| narrow, 16-bit counter | 65,536 | 65,536 | 2 GiB |
| narrow, 24-bit counter | 256 | 16.7 million | 512 GiB |
| wide | 4.3 billion | 4.3 billion | 128 TiB |

Nonces are unique by construction and these volumes are far below AES-GCM's
per-key limits. With per-atom keys (the default) each key covers one atom, so
the 2³² decryption budget is per atom and is irrelevant in practice; the cost
there is one key derivation per atom, which the spec says is not viable in a
browser at hundreds of millions of atoms (§8.7.3). That is the reason shared
keys exist, and large classes are exactly where angstrom-64 runs out of reads.

What angstrom-64 buys over angstrom-96 is 4 bytes per atom (about 2 GB on a
500 M-atom column). What it costs: a 32,768 B size cap, a writer-side
requirement to name a failure-counting component, reader bookkeeping, and
under shared keys the read budget above.

Three ways to resolve it:

- **A. Cap atoms per class key for this combination** (for example 65,536).
  A reader can enforce it structurally by rejecting a counter above the cap,
  the same way it enforces size ceilings. 500 M atoms becomes about 7,600
  class keys, one cheap derivation each. No wire change. Read budget becomes
  65,536 passes.
- **B. Forbid the combination**, as the spec already does for angstrom-32.
  Short tags then always mean per-atom keys, the decryption counter goes
  away, and registered profile words drop from 112 to 96. Authenticated
  columnar data at scale uses angstrom-96 at +4 B per atom.
- **C. Leave it and document the table above** as writer guidance.

Recommendation: A. It keeps the 12-byte columnar case, makes the budget hard
to reach in practice, and is the same kind of zero-wire-cost tightening as the
angstrom-64 size cap. B is the fallback if a simpler rule is preferred.

### 7.7 Are the four tag profiles the right four?

- **angstrom-32**: leave alone. 32 B cap, per-atom keys only, 8 B overhead in
  narrow binary. It is the only authenticated profile that fits a 10-byte value
  in 2×.
- **angstrom-64**: size cap settled at 32,768 B. Open only on 7.6.
- **angstrom-96**: no change needed, but the README should be honest that its
  byte advantage over nano is small. Narrow binary is 16 B per atom against 18
  B for an `N1` frame; wide binary is 20 B, more than an `N1` frame. Its
  reasons to exist are placement inside a foreign format, access by identifier,
  text encoding and no failure-counting requirement, not size.
- **zero-auth**: withheld from v1. Smallest of all, and only safe inside a
  signed container.

---

## 8. Total overhead, and which mode wins when

Overhead per 10-byte value including the amortised header, both locator and
policy by reference (93 B header for standard and nano, 112 B for angstrom)
*(derived here)*:

| values under one header | `S1` object each | `N1` frame | angstrom-32 narrow binary | angstrom-96 narrow binary |
|---:|---:|---:|---:|---:|
| 1 | 108 B | 111 B | 120 B | 128 B |
| 2 | 108 B | 64.5 B | 64 B | 72 B |
| 10 | 108 B | 27.3 B | 19.2 B | 27.2 B |
| 100 | 108 B | 18.9 B | 9.1 B | 17.1 B |
| 1,000 | 108 B | 18.1 B | 8.1 B | 16.1 B |

Break-even points *(derived here)*:

- A nano collection beats separate standard objects from 2 frames (§7.7).
- Angstrom at 8 B per atom beats `N1` from 2 atoms; at 12 B from 4; at 16 B
  from 10; at 18 B or more, never on bytes.
- For a single value, standard mode is smallest.

A first cut at a chooser:

| situation | use |
|---|---|
| one object, stored or sent on its own | standard `S1` (`S2` above 16 MiB) |
| many objects, one policy, your own framing or transport | nano |
| values that must stay inside someone else's format | angstrom |
| many objects, many policies, tiny headers | standard with references + a bundle |

---

## 9. Cryptography in one place

| job | mechanism | spec |
|---|---|---|
| key agreement | HPKE base mode, export-only; suite 0 = DHKEM(P-256, HKDF-SHA256) | §3.2 |
| on-wire ephemeral key | 33 B compressed point | §3.4 |
| payload, frame, atom encryption | AES-256-GCM | §7, §8.7.2 |
| key separation | seven exporter labels, 32-byte keys each: payload, policy, metadata, key-access, binding, atom root, bare (blocked) | §3.6.1 |
| angstrom keys | atom root bound to container id and profile word; then a per-atom key or a per-class key | §3.7.3 |
| policy binding | HMAC-SHA256 truncated to 16 B over the header prefix and sections | §5 |
| policy encoding | deterministic CBOR (RFC 8949 §4.2.1) | §6 |
| nonces | deterministic everywhere: constant for standard, frame counter for nano, atom identifier for angstrom | §3.7, §7.3, §8.7 |
| writer authentication | optional signature, last field of the header | §10.1 |

Suites: 0 mandatory; 1 (P-384) reserved in this revision; 2 (ML-KEM hybrid)
reserved, not adopted.

What it does not protect, stated in the spec (§3.1, §8.6.3): no key-commitment
guarantee from the key schedule (the binding is a partial answer); traffic
analysis; in angstrom, sequential identifiers reveal class membership, counts
and write order.

---

## 10. Design properties worth a sentence each in a README

- One parser, one header, one key schedule, one policy encoding, one binding.
- Fixed preamble first: format, suite and profile are known after a 5-byte read,
  before any variable-length field.
- Closed registries: unknown profile, suite or profile word is rejected by name
  before key material is touched.
- Reclassification is a header rewrite; the payload is not re-encrypted (§5.1).
- A nano collection costs one key agreement and one key-service round trip for
  the whole stream; per frame is one AEAD call (SN-39).
- Encoding is declared, never sniffed (OF-8).
- Clean break: reads and writes only v13. A probe recognises older formats so
  they are refused, not treated as plaintext (§1.2).
- Every quoted size must be pinned by a conformance vector (OF-34).

---

## 11. Status facts

- Draft-normative; §1–§10 implementable.
- §11 (bare profile) blocked.
- Conformance vectors: 186 required, 4 exist, 182 declared as holes in the
  manifest.
- Conformance is claimed by role and class: `core-r`/`core-w` mandatory, then
  `nano-*`, `angstrom-*`, `angstrom-zeroauth-*`, `bundle-*` (§12.2).
- Zero-auth angstrom is registered but withheld from v1.
- 2026-11-26 correction: angstrom-64 atoms capped at 32,768 B. The vector row
  for that cap is still owed.

---

## 12. Comparisons the spec already makes (§8.9.7)

Total size for a 10-byte value:

| mechanism | total | integrity |
|---|---:|---|
| format-preserving encryption | 10 B | none |
| angstrom zero-auth, narrow binary | 14 B | external only |
| angstrom-32, narrow binary | 18 B | ~2⁻³¹ per attempt |
| angstrom-64, narrow binary | 22 B | ~2⁻⁵³ |
| AWS DBESDK per field | 28 B | 2⁻¹²⁸ |
| v13 nano `N1` frame | 28 B | 2⁻⁹⁶ |
| Parquet Modular Encryption, one module | 42 B | 2⁻¹²⁸ |

These exclude the once-per-container header.

---

## 13. Figures to build

The goal is a reader looking at one picture and saying "that is what an
angstrom looks like." None of these exist yet.

**Conventions for all figures**

- SVG files under `design/figures/`, referenced from the README with `<img>`.
- A row of boxes, one per wire field, width proportional to byte count
  (suggest 1 byte = 12 px for atom-scale figures). Fields too long to draw to
  scale get a visible break mark and their true width in the label.
- Each box is labelled with its name and width ("identifier · 4 B"). Byte
  offsets run underneath; annotations ("group 3 | item 7") sit above.
- One colour per field kind, used identically in every figure: identifier,
  ciphertext, tag, length, counter, header, optional marker. Never rely on
  colour alone; every box has a text label.
- Legible on GitHub's light and dark themes (a `prefers-color-scheme` block
  inside the SVG, or mid-tone fills with dark text on a light box background).
- Every number must come from the spec section cited. Use byte values from a
  published vector where one exists; otherwise show widths only and do not
  invent ciphertext bytes.
- Prefer generating the SVGs from a small script with the widths in one table,
  so a spec change is a one-line edit.

**Figure 1 — one atom.** Narrow binary, angstrom-32, 10-byte value:
`identifier 4 B | ciphertext 10 B | tag 4 B` = 18 B. Above the identifier, the
group/item split from the worked example in 7.1a. Caption: 8 bytes of overhead,
and nothing else is sent. Source §8.3.1, §8.9.1.

**Figure 2 — the four tag lengths.** The same 10-byte value four times, stacked
and aligned at one scale: 14, 18, 22, 26 B (tag 0, 4, 8, 12). A fifth bar for a
nano `N1` frame (`length 3 | counter 3 | ciphertext 10 | tag 12` = 28 B) as the
comparison. Source §8.9.1, §2.4.1.

**Figure 3 — narrow and wide identifiers.** Three narrow bars showing the
24 + 8, 16 + 16 and 8 + 24 splits with "groups × items" beside each, then one
wide bar `group 4 B | item 4 B`. Source §8.2, §8.6.

**Figure 4 — identifier to nonce.** The 4-byte identifier dropping into the
left of a 12-byte nonce, the remaining 8 bytes shown as zeros, with "never
sent" on the nonce. Wide variant: 8 bytes in, 4 zero bytes. Source ANG-20.

**Figure 5 — the text form.** `t:` `B` `:` `<base64 of ciphertext+tag>` drawn
as character boxes for a 10-byte value at angstrom-32 (4-character prefix + 19
characters = 23 B), showing the optional marker, the one-character identifier
and the separator. Source §8.3.3, §8.9.3.

**Figure 6 — angstrom in a parquet file (conceptual, not to scale).** A file
outline with: the v13 header (112–178 B, once) inside the footer's key-value
metadata; one protected column drawn as a stack of cells holding atoms 1, 2, …
n, each cell shown as the Figure 1 strip in miniature; a neighbouring
unprotected column in plain cells. An arrow from the header to the column:
"policy, key agreement and settings, stated once". The spec says the header is
stored "in a sidecar, a metadata key, or a dedicated field" (§1.3) and does not
mandate the parquet footer, so the caption must say "for example".

**Figure 7 — the three modes side by side.** Standard: header then one
payload. Nano: header once, then frames. Angstrom: header in a container,
atoms scattered through it. Redraw of the ASCII in §1.3, at a shared scale for
the per-unit parts (15 B, 18 B, 8 B of overhead).

**Figure 8 — the header.** One long bar with the fields of section 4 for the
159-byte example, optional fields dashed, and a bracket over the range the
16-byte binding covers (bytes 0–109). Source §9.4.1.

Order of value: 1, 6, 2, 7 first; the rest are supporting.

---

## 14. Work list

| # | item | owner | blocked on |
|---|---|---|---|
| 1 | Decide 7.6 | Will | done 2026-11-27: cap at 65,536 atoms per class key |
| 2 | Apply that decision to `SPEC-v13.md`, `tdfv13` and TDFLite | TDFLite seat | 1 |
| 3 | Build figures 1, 6, 2, 7, then the rest | TDFLite seat | – |
| 4 | Verify every *(derived here)* table against the spec, or pin it | TDFLite seat | – |
| 5 | Close the gaps in section 15 | TDFLite seat | – |
| 6 | Propose a README outline using this material | coordinator, with Will | 1, 3 |

---

## 15. Not yet checked for this inventory

- How angstrom classes map to distinct policies (the bundle's container
  dictionary, §9.3). I did not re-read it.
- Policy size table beyond the 49-byte example (§6.6).
- KAS locator schemes and key-id classes (§2.6).
- Writer signature and keyless inspection details (§10).
