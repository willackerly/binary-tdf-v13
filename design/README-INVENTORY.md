# Binary TDF v13 — README concept inventory (working draft)

**What this is.** A working inventory of the concepts, tables and facts a new
reader needs, gathered before we restructure the `binary-tdf-v13` README. It is
not the README and has no narrative order yet. Non-normative; where it and
`SPEC-v13.md` disagree, the spec is right and this file is stale.

**What is wanted next.** (1) ~~The section 7.6 decision applied to the spec~~ — **done** (`ANG-5d`, 2026-11-28). (2) ~~The figures in section 13, built as SVG~~ — **done** (all 8 SVGs + `generate.py` under `design/figures/`). (3) Review [`design/README-REDESIGN-PROPOSAL.md`](README-REDESIGN-PROPOSAL.md) with Will, then apply the agreed `README.md` restructure.
Section 14 lists the work.

**Source.** `SPEC-v13.md` (synced 2026-11-28 from TDFLite `91ddd167`, including `ANG-26`, `ANG-5d`, and `BTDF-9`). Every table previously marked *(derived here)* was independently verified against `SPEC-v13.md` on 2026-11-28; notes and ANG-5d updates are inline below.

**Settled & applied (2026-11-27 / 2026-11-28).** Section 7.6 (`ANG-5d`): angstrom-64 under class keys (`KEY_MODE = 1`) is capped at 65,536 atoms per class key in `SPEC-v13.md`, TDFLite (`91ddd167`), and `tdfv13` (`ec1453c`).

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

### 4.1 KAS locator schemes and key-id classes (§2.6, OF-17–OF-20a, OF-35)

Wire layout: `locator_config (1 B: [7-4 key-id class][3-0 scheme])` ‖ `body_len (1 B, 0..255)` ‖ `body` ‖ `key_id (0/2/8/32 B)`.

| scheme (low nibble) | name | body & rules |
|---:|---|---|
| `0x0` | `https` | `host[:port][/path]` with `https://` stripped; lowercase host, no leading `/`, no `://` (OF-18). **`http` is unrepresentable by design** — transport downgrade cannot be encoded |
| `0x1` | `reference` | opaque 1–255 B id resolved offline from a signed bundle's key `1` into a full `ResolvedLocator` triple (`config`, `body`, `kid`); referencing header MUST set key-id class `0x0`, and reference chains are forbidden (OF-20, OF-20a) |
| `0x2` | `none` | key-access section is authoritative; `HAS_KEY_ACCESS` MUST be set, `body_len = 0`, key-id class `0x0`, and the key-access section MUST NOT be sealed (`0x81` rejected at parse, OF-19, OF-19b) |
| `0x3`–`0xF` | — | **reserved; MUST reject** (`ErrUnsupportedLocatorScheme`) |

| key-id class (high nibble) | width | rule |
|---:|---:|---|
| `0x0` | 0 B (absent) | required for schemes `reference` and `none` |
| `0x1` | 2 B | exact, unpadded, untrimmed (OF-17) |
| `0x2` | 8 B | exact, unpadded, untrimmed (OF-17) |
| `0x3` | 32 B | exact, unpadded, untrimmed (OF-17) |
| `0x4`–`0xF` | — | **reserved; MUST reject** (`ErrUnsupportedKeyIDClass`) |

Single-authority rule (**OF-35**): a v13 object has exactly one key authority; policies spanning multiple authorities fail at creation (`ErrMultipleKeyAuthorities`).

### 4.2 Policy sizes and marginal cost (§6.6)

Deterministic CBOR (RFC 8949 §4.2.1), lowercase strings, mandatory `rule` field (`1 = ALL_OF`, `2 = ANY_OF`, `3 = HIERARCHY` with mandatory rank-ordered key `4`). Measured `[M]` (`fxamacker/cbor` v2.9.2):

| pinned policy | bytes | notes |
|---|---:|---|
| CIP-1 (`defense.local` / `classification` / `secret` / `ALL_OF`) | **49 B** | canonical shipping shape (47 B if rule omitted — illegal in v13) |
| CIP-1 as `HIERARCHY` with 4-value ranked list | **94 B** | `+45 B` for rank-ordered key `4` |
| 3 attributes under `demo.opentdf.io` (`classification`/`secret`/`ALL_OF`, `handling`/`nofn`/`ANY_OF`, `origin`/`usa`/`ANY_OF`) | **88 B** | no `HIERARCHY` attribute (each adds ≥ 47 B, PB-18) |

Input-independent structural marginal cost (§6.6):

| adding | marginal cost |
|---|---|
| one more value under an existing attribute | `1 + len(value)` |
| one more attribute (name, one value, rule) | `8 + len(name) + len(value)` |
| one more namespace (with one attribute, one value) | `5 + len(namespace) + attribute_bytes` |
| `HIERARCHY` ranked list of `n` values (key `4`) | `2 + Σ(1 + len(vᵢ))` |

*(Add 1 byte whenever a CBOR array crosses 23 elements, and again at 255.)*

### 4.3 Resolution bundle & multi-policy containers (§9.3, OF-36–OF-37c)

A bundle (`profile 0x40`, payload-less, `ErrTrailingData` on surplus bytes) carries a deterministic-CBOR `BundleDictionary` in its **metadata** section (capped at 65,535 B; shard by scope if larger):

| dictionary key | mapping | trust / verification rule |
|---:|---|---|
| `1` | `bstr` locator ref id → `ResolvedLocator` (`{1: config, 2: body, ?3: kid}`) | **MUST carry a writer signature** verified against an out-of-band reader anchor (OF-37b); resolved scheme MUST be `https` or `none` (no chaining, OF-20a) |
| `2` | 32-byte SHA-256 content address → deterministic-CBOR section bytes | **self-verifying** on load (`ErrPolicyReferenceMismatch`); no signature required (OF-37c) |
| `3` | `uint` signer index → 33-byte compressed P-256 public key | **MUST carry a writer signature** verified against an out-of-band anchor (OF-37b); readers MUST NOT bootstrap trust from another bundle's key `3` |
| `4` | `bstr` collection/container id → complete v13 header bytes | **self-verifying** via each stored header's own 16 B binding (SN-26); no signature required (OF-37c) |

**How angstrom handles multiple policies (closing §15 gap 1):** One angstrom container header (`0x30`) carries **one** policy section and **one** `K_atomroot` (§8.1). Classes within a single header partition key derivation and counter space (`K_class = HKDF-Expand(K_atomroot, "nanotdf:v13:class" ‖ I2OSP(class_index, 4))`, §3.7.3), **not** distinct cryptographic policies. When a document or file contains fields governed by **different** policies, each distinct policy gets its own angstrom container header (stored in bundle dictionary key `4` or container metadata), so the KAS enforces policy separation by releasing only the headers the reader is entitled to open.

### 4.4 Writer signature and keyless inspection (§10, OF-28–OF-30, OF-38)

- **Writer signature (§10.1):** Optional (binding config bit 5), placed **last** in the header. Format: `signer_class (1 B)` ‖ `identity (2 B bundle key-3 index for class 0x00 → 67 B total; or 33 B inline compressed P-256 key for class 0x01 → 98 B total; 0x02–0xFF reserved)` ‖ `ECDSA-P256-SHA256 raw r ‖ s (64 B, low-S normalized: s ≤ (n−1)/2; ASN.1 DER forbidden, OF-28)`.
- **Coverage & limits:** Signs `bytes[0 .. offset(signer_class) − 1]`, which includes the 16-byte policy binding and 33-byte encapsulated key — making signatures **object-unique** (not transplantable across objects sharing a policy). Covers the **header only**, never the payload, frames, or atoms (OF-28b); verifiers MUST NOT report it as content attestation.
- **When required:** Mandatory on untrusted ingest paths (OF-29) and on bundles carrying dictionary key `1` or `3` (OF-37b); optional for trusted producers (OF-38).
- **Keyless `Inspect` (§10.2, OF-30 / PB-32):** Parses and validates encoding/determinism without key material or network I/O, always returning an explicit `Authenticated` flag:

| policy disposition | `Inspect` returns |
|---|---|
| `0x11` plaintext | full FQN list; `Authenticated: false` unless a writer signature verified |
| `0x21` sealed | `PolicyEncrypted: true`, `Policy: nil` (never infers from ciphertext) |
| `0x31` reference | resolved policy if bundle held **and** SHA-256 content address verifies (`Authenticated: false` unless writer signature verified); `ErrPolicyReferenceMismatch` on digest mismatch; `ErrUnresolvedReference` if no bundle |

*(Empty policies — zero namespaces, attributes, or values — are always malformed, never "public", PB-21.)*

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
| class keys allowed | yes | **no** (ANG-5b) | yes, capped at **65,536 atoms/class key** (ANG-5d) + 2³² decryption budget/key (ANG-5c) | yes |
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
*(verified 2026-11-28 against §8.3.3 `4 + ceil(4*(P+T)/3) − P`; the P = 10 row matches §8.9.3)*:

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

Atoms per context and per class (§8.2, §8.3, §8.6):

| encoding | split | classes | atoms per class | atoms per context |
|---|---|---:|---:|---:|
| narrow | 8-bit counter | 2²⁴ (16.8 M) | 256† | 2³² − 1 |
| narrow | 16-bit counter | 65,536 | 65,536† | 2³² − 1 |
| narrow | 24-bit counter | 256 | 2²⁴† *(capped at 65,536 under `KEY_MODE=1` + angstrom-64, ANG-5d)* | 2³² − 1 *(16,777,215 under ANG-5d)* |
| wide | fixed | 2³² − 1 | 2³² − 1 *(capped at 65,536 under `KEY_MODE=1` + angstrom-64, ANG-5d)* | (2³² − 1)² ≈ 2⁶⁴ *(≈ 2⁴⁸ under ANG-5d)* |

*†In narrow encoding, class `0` skips counter `0` (identifier `0` is reserved by ANG-15), so class `0` holds `2ᵃ − 1` atoms while classes `1 .. 2^(32−a)−1` hold `2ᵃ` atoms each.*

Maximum plaintext per context *(verified 2026-11-28 against `(2³² − 1) × ANG-26 ceiling`)*:

| | zero-auth | angstrom-32 | angstrom-64 | angstrom-96 |
|---|---:|---:|---:|---:|
| narrow | ~256 TiB | ~128 GiB | ~128 TiB* | ~256 TiB |
| wide | effectively unbounded | effectively unbounded | effectively unbounded | effectively unbounded |

*\*Under `KEY_MODE = 1` with `ALLOC_MASK = 2` (24-bit counter), ANG-5d caps narrow angstrom-64 at `16,777,215 × 32,768 B ≈ 512 GiB`; `ALLOC_MASK ∈ {0, 1}` and `KEY_MODE = 0` reach the full `~128 TiB`.*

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

### 7.6 Angstrom-64 with class keys — settled & applied (`ANG-5d`, 2026-11-28)

**Decision (Will, 2026-11-27) & implementation (2026-11-28): option A below is now normative `ANG-5d`.** Under `KEY_MODE = 1` with `TAG_PROFILE = 2` (angstrom-64), one class key covers at most **65,536 (2¹⁶) atoms** (narrow `0 ≤ counter ≤ 65535`; wide `1 ≤ IV ≤ 65536`). Shipped in `SPEC-v13.md`, TDFLite (`91ddd167`), and `tdfv13` (`ec1453c`), returning `ErrAtomSpaceExhausted` at seal and at open before key derivation.

How to describe the result in the README: a class key is a lightweight key
derivation in front of the cipher. The header's root secret is never used to
encrypt; it is fed, with the group number, into a KDF, and the output encrypts
at most 65,536 atoms. Per-atom keys are the same idea with the whole identifier
as input and one atom per key. So class keys with the cap are the middle
setting: one derivation per 65,536 atoms, fast to seal and open, and every
per-key limit stays out of reach. No new key mode is needed for this; it is
what `KEY_MODE = 1` becomes with `ANG-5d`.

**Enforced per-class-key bounds for `KEY_MODE = 1` + angstrom-64 (post-`ANG-5d`, verified 2026-11-28):**

| layout | keys per header | max atoms per key (ANG-5d) | max data per key (`× 32,768 B`) | full read passes before 2³² rotation |
|---|---:|---:|---:|---:|
| narrow, 8-bit counter (`ALLOC_MASK = 0`) | 2²⁴ (16.8 M) | 256 | 8 MiB | 16,777,216 |
| narrow, 16-bit counter (`ALLOC_MASK = 1`) | 65,536 | 65,536 | 2 GiB | 65,536 |
| narrow, 24-bit counter (`ALLOC_MASK = 2`) | 256 | **65,536** *(capped from 2²⁴)* | **2 GiB** *(was 512 GiB)* | **65,536** *(was 256)* |
| wide (`ALLOC_MASK = 3`) | 2³² − 1 (4.29 B) | **65,536** *(capped from 2³² − 1)* | **2 GiB** *(was 128 TiB)* | **65,536** *(was 1)* |

**Why `ANG-5d` was needed (historical derivation, verified 2026-11-28):** Under class keys with angstrom-64, `ANG-5c` bounds decryptions per class key at 2³² (SP 800-38D Appendix C Table 2, 2¹⁵-byte row). NIST's limit counts every decryption under the key, including ordinary reads. Without a cap, full read passes per class key = `⌊2³² / class_size⌋`:

| uncapped atoms in the class | full read passes before rotation |
|---:|---:|
| 256 (narrow, 8-bit counter) | 16,777,216 |
| 65,536 (narrow, 16-bit counter / **ANG-5d cap**) | **65,536** |
| 2²⁰ (about one parquet row group) | 4,096 |
| 2²⁴ (narrow, 24-bit counter, uncapped) | 256 |
| 500 M (≈ 2²⁹, the parquet column example; `2³²/500M = 8.59`) | 8 |
| 2³² − 1 (a full wide class, uncapped) | 1 |

Eight reads of a column is not a usable lifetime for an analytics file, and
the count has to hold across every reader of every copy, which no single
reader can enforce for an offline file. With `ANG-5d`'s 65,536-atom cap, a 500 M-atom column uses **7,630 class keys** (`⌈500,000,000 / 65,536⌉`), one cheap HKDF-Expand each, zero extra wire bytes, and **65,536 full read passes** per class key.

*(For reference, uncapped layout ceilings — still applicable to angstrom-96 and zero-auth, which carry no SP 800-38D Appendix C invocation budget — are: narrow 8-bit = 16.8 M keys × 256 atoms; narrow 16-bit = 65,536 × 65,536; narrow 24-bit = 256 × 16.8 M [2²⁴ = 16,777,216]; wide = 4.29 B × 4.29 B.)*

With per-atom keys (`KEY_MODE = 0`, the default) each key covers one atom, so
the 2³² decryption budget is per atom and is irrelevant in practice; the cost
there is one key derivation per atom, which the spec says is not viable in a
browser at hundreds of millions of atoms (§8.7.3). That is the reason shared
keys exist.

What angstrom-64 buys over angstrom-96 is 4 bytes per atom (about 2 GB on a
500 M-atom column). What it costs: a 32,768 B size cap, a writer-side
requirement to name a failure-counting component, reader bookkeeping, and
under shared keys the 65,536-atom class-key cap above (`ANG-5d`).

### 7.7 Are the four tag profiles the right four?

- **angstrom-32**: leave alone. 32 B cap, per-atom keys only, 8 B overhead in
  narrow binary. It is the only authenticated profile that fits a 10-byte value
  in 2×.
- **angstrom-64**: settled on both bounds — 32,768 B ciphertext cap (`ANG-26`)
  and 65,536 atoms per class key under `KEY_MODE = 1` (`ANG-5d`).
- **angstrom-96**: no change needed, but the README should be honest that its
  byte advantage over nano is small. Narrow binary is 16 B per atom against 18
  B for an `N1` frame; wide binary is 20 B, more than an `N1` frame. Its
  reasons to exist are placement inside a foreign format, access by identifier,
  text encoding and no failure-counting requirement, not size.
- **zero-auth**: withheld from v1. Smallest of all, and only safe inside a
  signed container.

---

## 8. Total overhead, and which mode wins when

Overhead per value including the amortised header, both locator and policy by
reference (93 B header for standard and nano, 112 B for angstrom with 16-byte
`container_id`; for binary shapes these figures are **independent of value
size** within each profile's ceiling) *(verified 2026-11-28 against §7.7, §8.9.1, §9.4.3)*:

| values under one header | `S1` object each | `N1` frame | angstrom-32 narrow binary | angstrom-64 narrow binary | angstrom-96 narrow binary |
|---:|---:|---:|---:|---:|---:|
| 1 | 108 B | 111 B | 120 B | 124 B | 128 B |
| 2 | 108 B | 64.5 B | 64 B | 68 B | 72 B |
| 10 | 108 B | 27.3 B | 19.2 B | 23.2 B | 27.2 B |
| 100 | 108 B | 18.9 B | 9.1 B | 13.1 B | 17.1 B |
| 1,000 | 108 B | 18.1 B | 8.1 B | 12.1 B | 16.1 B |

Break-even points *(verified 2026-11-28; angstrom header delta over nano is `3 + c = 19 B` for ANG-29b's 16-byte `container_id`, identical for inline and reference headers; general threshold vs `N1` is `N > (3 + c) / (18 − f)`)*:

- A nano collection beats separate standard objects from **2 frames** (§7.7).
- Angstrom at `8 B/atom` beats `N1` from **2 atoms** (`19/10 = 1.9`); at `12 B/atom` from **4** (`19/6 = 3.17`); at `16 B/atom` from **10** (`19/2 = 9.5`); at `18 B/atom` or more, **never on bytes**.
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
- 2026-11-26 correction (`ANG-26`): angstrom-64 atoms capped at 32,768 B.
- 2026-11-27 / 2026-11-28 correction (`ANG-5d`): under `KEY_MODE = 1`, angstrom-64 class keys capped at 65,536 atoms per key. Vector rows for both caps are declared in Appendix B (`angstrom/angstrom64-length-cap`, `angstrom/angstrom64-class-atom-cap`) and pending generation.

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

## 13. Figures (built 2026-11-28)

The goal is a reader looking at one picture and saying "that is what an
angstrom looks like." All eight figures are generated from one spec-pinned table
in [`design/figures/generate.py`](figures/generate.py) and live under
`design/figures/` (uniform 760 px width, consistent semantic colour palette,
GitHub light + dark theme safe via rounded card + `prefers-color-scheme`,
validated XML, no invented ciphertext bytes):

| # | file | what it shows | spec source |
|---:|---|---|---|
| **1** | [`design/figures/fig1-one-atom.svg`](figures/fig1-one-atom.svg) | One narrow-binary angstrom-32 atom on a 10 B value (`4 + 10 + 4 = 18 B`, group 3 \| item 7) | §8.3.1, §8.6, §8.9.1 |
| **2** | [`design/figures/fig2-tag-profiles.svg`](figures/fig2-tag-profiles.svg) | Four angstrom tag lengths (14, 18, 22, 26 B) + nano `N1` (28 B) at shared scale with `2×` budget line | §8.9.1, §8.9.6, §2.4.1 |
| **3** | [`design/figures/fig3-narrow-wide-ids.svg`](figures/fig3-narrow-wide-ids.svg) | Narrow 24+8 / 16+16 / 8+24 splits vs. wide 32+32 (`KID \| IV`), annotated with `ANG-5d` cap | §8.2, §8.6 |
| **4** | [`design/figures/fig4-id-to-nonce.svg`](figures/fig4-id-to-nonce.svg) | Wire identifier (4 B narrow / 8 B wide) zero-extending to the 12-byte never-sent AES-GCM nonce | §8.7 (ANG-15, ANG-20, ANG-21) |
| **5** | [`design/figures/fig5-text-form.svg`](figures/fig5-text-form.svg) | Narrow string angstrom-32 (`t:B:<19 unpadded b64 chars>` = 23 B) as character boxes | §8.3.3, §8.4.1, §8.9.3 |
| **6** | [`design/figures/fig6-parquet-container.svg`](figures/fig6-parquet-container.svg) | Conceptual Parquet file with one footer header (`112–178 B`) + protected/unprotected columns | §1.3, §8.1 |
| **7** | [`design/figures/fig7-three-modes.svg`](figures/fig7-three-modes.svg) | Standard `S1` (+15 B), Nano `N1` (+18 B), and Angstrom (+8 B) side by side at shared unit scale | §1.3, §7.7, §8.9, §9.4 |
| **8** | [`design/figures/fig8-header-layout.svg`](figures/fig8-header-layout.svg) | 159-byte CIP-1 header with optional dashed sections, 0–109 B binding bracket, and 0–158 B signature bracket | §2.1, §5.2, §9.4.1, §10.1 |

Order of value for the README: **1, 6, 2, 7** first (see [`design/README-REDESIGN-PROPOSAL.md`](README-REDESIGN-PROPOSAL.md)); **3, 4, 5, 8** support deep-dive sections or the visual gallery.

---

## 14. Work list

| # | item | owner | status |
|---|---|---|---|
| 1 | Decide 7.6 | Will | **done** 2026-11-27: cap at 65,536 atoms per class key |
| 2 | Apply that decision to `SPEC-v13.md`, `tdfv13` and TDFLite | TDFLite seat | **done** 2026-11-28 (`ANG-5d` in TDFLite `91ddd167`, `tdfv13` `ec1453c`, republished here) |
| 3 | Build figures 1, 6, 2, 7, then the rest | TDFLite seat | **done** 2026-11-28 (all 8 SVGs + `design/figures/generate.py`) |
| 4 | Verify every *(derived here)* table against the spec, or pin it | TDFLite seat | **done** 2026-11-28 (all verified; `ANG-5d` updates & `16.8 M` rounding applied inline) |
| 5 | Close the gaps in section 15 | TDFLite seat | **done** 2026-11-28 (added §4.1–§4.4) |
| 6 | Propose a README outline using this material | TDFLite seat + Will | **proposal ready** at [`design/README-REDESIGN-PROPOSAL.md`](README-REDESIGN-PROPOSAL.md) — awaiting Will's sign-off before editing `README.md` |

---

## 15. Gaps closed (2026-11-28)

All four previously unchecked items have been verified against `SPEC-v13.md` and incorporated above:

- **How angstrom handles multiple policies & the bundle dictionary (§9.3)** → **closed in §4.3** (one container header = one policy + one `K_atomroot`; classes partition keys/counters, while distinct policies use distinct container headers stored in bundle dictionary key `4`).
- **Policy size table beyond the 49-byte example (§6.6)** → **closed in §4.2** (49 B / 94 B / 88 B pinned sizes + 4-row input-independent marginal cost table).
- **KAS locator schemes and key-id classes (§2.6)** → **closed in §4.1** (`https` / `reference` / `none`, `http` unrepresentable, exact 0/2/8/32 B key-id widths, OF-19b / OF-20a / OF-35).
- **Writer signature and keyless inspection details (§10)** → **closed in §4.4** (67 B indexed / 98 B inline, raw 64 B low-S ECDSA, header-only OF-28b, OF-29/OF-37b mandatory cases, `Inspect` disposition table).
