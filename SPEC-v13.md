# Binary TDF v13 — normative wire specification

**Magic `L1M` · version 13 · 2026-08-02 · Will Ackerly**

**Status: DRAFT-NORMATIVE, pre-freeze, post-review.** The wire layout in §1–§10 is
normative and implementable. §11 (the bare profile) is **BLOCKED and MUST NOT
SHIP** pending register entry U3.

This document is the authority for the wire bytes. It is merged from seven
specialist drafts; where any of them disagreed, §16 records the conflict and the
resolution. There is no second reading.

**Revision note.** This text incorporates five adversarial reviews. Six blocking
defects were closed, of which one — a nonce formula parameterised on the wire IV
width, which at `W = 0` produced an all-zero invocation field and contradicted
both its own diagram and SN-22 — would have made every standard-mode object
mutually unopenable between two conforming implementations. Findings that were
**not** applied are recorded at §16.52 with the reason. Requirement ids added in
this revision: OF-19b, OF-20a, OF-28b, OF-37b/c, OF-39, OF-40, OF-41; KS-24a,
KS-36, KS-37, KS-38; PB-14a, PB-26a/b, PB-29a, PB-35; SN-11c, SN-11d; ANG-2c,
ANG-5b/5c, ANG-26a, ANG-27b, ANG-28b/28c/28d, ANG-29a/29b, ANG-32 … ANG-36;
CONF-45 … CONF-49.

**Correction, 2026-11-26.** ANG-26 gains a 32,768-byte ceiling for angstrom-64,
so that the 2³² budget of ANG-5c and ANG-27b is the row of SP 800-38D Appendix C
Table 2 that actually applies. No wire byte changes. Recorded at §16.53.1.

**Correction, 2026-11-27.** ANG-5d caps each angstrom-64 class key under
`KEY_MODE = 1` at 65,536 (2¹⁶) atoms (`counter < 2¹⁶` narrow; `1 ≤ IV ≤ 65536`
wide), refusing at seal and rejecting at open with `ErrAtomSpaceExhausted`. No
wire byte changes; ANG-5c's 2³² invocation bound remains in force. Recorded at
§16.53.2.

---

## 0. Front matter

### 0.1 What this supersedes

| document | disposition |
|---|---|
| `design/DECISIONS.md` (2026-08-02) | **Ratified and binding.** Where this specification deviates, the deviation is marked `DEV-n`, justified inline, and listed in §15. There are three. |
| `design/SCOPE.md` | Goals, non-goals, use cases and accepted risks remain live. Superseded in detail: **G6** and **CF6** (header fold into the key schedule — removed by D3), **G23** (keyed-permutation allocation — removed by D6), **NG-19** (records "Decided: no" for format-preserving encryption — superseded by D9), **G22**'s seventh zero-auth precondition (restated in §8.8 as a constraint on short tags, where it is not vacuous), **G18**'s "≤4 B string prefix" (holds only for identifiers 1–63; §8.4.1 tabulates), **G3**'s 82,191 B figure (§16.34), **G2**'s payload-independence (holds for standard, nano and the two **binary** angstrom shapes; the two **string** angstrom shapes have overhead that grows with `P`, restated per shape at §8.9.6). |
| `design/PRIOR-ART.md` | The seven standards decisions remain the reasoning of record. Superseded in detail: **§3.1** (policy folded into `info` — removed by D1), **§3.2** (length-prefixed exporter context — adopted only for the one context-bearing label, §3.6), **§3.3** (profile-selected binding length — fixed at 16 B by D1), **§4.2** (`base_nonce` — not adopted, §16.12; and its 2⁶⁴ nano ceiling — §16.42), **§4.4** (string-mode ratios assuming padded base64 — §8.9), **§5** (lazy Fisher–Yates allocation — removed by D6), **§6.4** (flat policy encoding — §16.17). Its **§8 register** is live; every `[U]` entry stays `[U]`. |
| `design/ATOM-MODES-DRAFT.md` | Superseded as a source of conclusions. **MUST-SPEC #1 survives** (§8.7.2). **MUST-SPEC #2 is deleted** (D6). Its §9 single-key section sealing is a **blocking defect and MUST NOT be implemented as written** (§3.7.1). Its overhead tables are void (§8.9.5). |
| `impl/SPEC.md` | **Superseded in full.** Describes v12/v13-as-was: little-endian counter IV, unkeyed `SHA-256(policy)[24:32]` binding, encoding `0x0` = policy JSON, NUL-padded key identifiers, the version floor. Every one of those is inverted here. Useful only as a model of house style. |
| `design/KAS-COMPAT.md`, `design/MIGRATION-PG-PROXY.md` | **Superseded** (D0, NG-17). MUST NOT be quoted. |

### 0.2 Confidence labels

Every load-bearing claim carries one. An unlabelled load-bearing claim is a defect
in this document.

| label | meaning |
|---|---|
| **[M]** | measured in this tree |
| **[V]** | verified from source we hold |
| **[S]** | quoted from a primary standard, section cited |
| **[D]** | derived by arithmetic from labelled inputs |
| **[R]** | reported, not re-checked here |
| **[U]** | unverified — **MUST NOT be stated as fact anywhere** |

Figures marked **[M]** against the *superseded* tree have been struck throughout.
They are not comparable to this layout and no v13 figure may be quoted from them
(D7). Every overhead figure below is **[D]** from the layouts in §2 and §7, and
none may ship without a vector that produces exactly those bytes (**OF-34**).

### 0.3 RFC 2119

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as
in RFC 2119.

### 0.4 Numbering

Sections are `§N.M`. Normative requirements keep a stable prefixed id — `OF-n`
framing and header, `KS-n` key schedule, `PB-n` binding and policy, `SN-n`
standard and nano, `ANG-n` angstrom, `BARE-n` bare profile, `CONF-n` conformance.
The prefixes are disjoint and the ids are stable across this document's life;
§Appendix A indexes every one of them. Deliberate deviations from ratified
decisions are `DEV-n`. Open items are `OPEN-n`.

### 0.5 Two properties stated once, relied on everywhere

> **OF-1.** All multi-byte integers in the header and in payload framing are
> **big-endian**, without exception. There is no little-endian field anywhere in
> v13.

The predecessor's little-endian COMPACT counter IV existed solely for byte
compatibility with a platform SDK, and its own spec said "do not fix it" [V]. The
clean break (D0.1) deletes the reason and this specification deletes the field
encoding. Two integer encodings in one frame layout is a port bug that agrees on
counters 1..255 and diverges at 256 — past every hand-written unit test and
inside every real stream.

> **OF-2.** Bit 7 is the most significant bit of a byte and bit 0 the least. A
> "mask" column in a bit table is the byte or word value with exactly that
> field's bits set.

---

## 1. What a Binary TDF v13 object is

Binary TDF v13 is a **clean-slate** wire format. It reads and writes nothing but
itself. There is no v12 (`L1L`) compatibility in either direction, no Binary TDF
v1 (`L2L`) compatibility, no version-floor predicate, and no unkeyed policy
binding. Old objects stay with old SDKs.

One parser. One header structure. One key schedule. One policy encoding. One
binding construction. The **profile identifier** (§2.4) is the single
wire-visible field that selects the mode and every width that varies with it.

### 1.1 Magic and version

| offset | width | bytes | ASCII |
|---:|---:|---|---|
| 0 | 3 | `4C 31 4D` | `L1M` |

Read as a packed field, `packed = b[0]<<16 | b[1]<<8 | b[2]` = `0x4C314D`, which
decomposes into an 18-bit family magic `packed >> 6` = `0x130C5` and a 6-bit
version `packed & 0x3F` = **13** [M]. The decomposition is **documentary**: it
records why a v14 does not need a fourth byte. It is not a parsing instruction.

> **OF-3.** A reader MUST classify the format by comparing **all three bytes**
> for equality against `4C 31 4D`. A reader MUST NOT extract the 6-bit version
> field and dispatch on it, and MUST NOT compare a two-byte prefix.

The reason is concrete. `L1M` and v12's `L1L` share their first two bytes [M],
and operator documentation in the shipping deployment teaches recognition by the
`\x4c31…` prefix [V]. Two bytes no longer discriminate. Extracting the version
field is worse: `L1L` and `L1M` share the 18-bit family magic `0x130C5` [M], so a
version-dispatching reader would accept a v12 object into the v13 path and then
disagree with it about the binding construction, the salt and the policy
encoding.

### 1.2 The probe

A conforming implementation exposes a format probe that performs no structured
parsing, allocates nothing, and returns one of three verdicts from a fixed-length
prefix.

| prefix | verdict |
|---|---|
| `4C 31 4D` (`L1M`) | **BINARY-TDF-V13** |
| `4C 31 4C` (`L1L`) | **PROTECTED-BUT-UNSUPPORTED** — nanoTDF v12 |
| `4C 32 4C` (`L2L`) | **PROTECTED-BUT-UNSUPPORTED** — Binary TDF v1 |
| `50 4B 03 04` (`PK\x03\x04`) | **PROTECTED-BUT-UNSUPPORTED** — ZTDF |
| anything else | **UNPROTECTED** |

> **OF-4.** Any write path that receives a **PROTECTED-BUT-UNSUPPORTED** input
> MUST fail closed with `ErrLegacyFormatUnsupported`. It MUST NOT treat the input
> as plaintext.

This costs a four-row table and prevents a silent policy downgrade. A v13-only
probe that answered only "is v13 / is not v13" would classify a v1 `L2L` blob as
plaintext, encrypt it under session-default attributes, and destroy the caller's
data with no error [V]. **BINARY-TDF-V13** means only "plausibly this format"; it
is not a validity claim.

### 1.3 The object shapes

#### standard — a self-contained, self-delimiting object

```
+---------------------------+
|          header           |   §2
+---------------------------+
|  payload length   3 or 8B |   §7.2
+---------------------------+
|  ciphertext || tag        |
+---------------------------+
```

A standard object is complete on its own. It survives an opaque `BYTEA` column
and a hex round trip with no reliance on surrounding framing, because the payload
length field says where the object ends.

> **OF-5.** A standard-mode object carries **exactly one** payload. A reader MUST
> reject any byte after the end of the declared payload with `ErrTrailingData`.

> **OF-6.** A standard-mode header MUST NOT be reused to seal a second payload.
> Standard profiles carry **no IV on the wire** (§7.2); the invocation counter is
> reconstructed as `1`, so a second payload under the same header is nonce reuse
> under `K_payload`. A writer with more than one payload uses a nano profile.

OF-6 is what buys the elision of the predecessor's 3-byte payload IV field. Under
the deterministic IV construction of SP 800-38D §8.2.1 [S], a single-payload
object with a freshly derived key has a constant invocation field, so those three
bytes carry no information. Removing them also makes the non-conformant
construction — a random sub-96-bit IV, outside **both** approved constructions
[S] — unrepresentable rather than merely forbidden.

#### nano — one header, N detached frames

```
+---------------------------+
|          header           |   sent once
+---------------------------+

+--------+--------+---------+
| length |   IV   | ct||tag |   frame 1     §7.2
+--------+--------+---------+
| length |   IV   | ct||tag |   frame 2
+--------+--------+---------+
                                ...
```

One key agreement and one key-service round trip amortise across the whole
collection; per-frame work is symmetric AEAD only. The IV travels with every
frame, so frames open statelessly, out of order, and with losses.

> **OF-7 / SN-1.** A nano **frame** is valid only inside a collection and is
> **never** a standalone object. A reader MUST NOT accept a bare frame as an
> object, and a writer MUST NOT store one where a standard object is expected.

The shape the predecessor called a "collection item" — every frame carrying its
own full header — is **deleted**. It is expressed as standard mode with a
reference locator and a policy reference resolved from a bundle (§9), which is
the PEP profile.

#### angstrom — a container-borne header and identifier-bearing atoms

```
   the container (PDF, parquet file, CoT message, JSON document)
+-------------------------------------------------------------+
|  header (profile = 0x30), carried by the container           |
|  ...                                                         |
|  ... atom ... atom ...            atom ...                   |
+-------------------------------------------------------------+
```

Atoms carry no header, no length field, no policy and no key locator. The header
is stored by the enclosing container — in a sidecar, a metadata key, or a
dedicated field — and is **authoritative for parsing**.

> **OF-8 / ANG-1.** An angstrom **atom** in isolation is not a conforming object
> and MUST fail closed with `ErrAtomContainerMissing`. A reader MUST determine
> the atom encoding from the header and MUST NOT infer it from an atom's leading
> bytes. A sigil, where present, is a detection hint only and carries **no
> authority**.

The reason is measured. Narrow-binary and narrow-string atoms are not
structurally separable: a uniformly random 4-byte identifier lies entirely inside
the base64 alphabet `(64/256)⁴` = **0.390625 %** of the time and contains `0x3A`
(`:`) `1 − (255/256)⁴` = **1.5534 %** of the time [M]. At a million atoms that is
3,906 and 15,534 respectively — thousands of silent misparses with no tag to
catch them in zero-authentication mode. The same rule is what makes the one-bit
Hamming distance between `t:` (`0x74`) and `T:` (`0x54`) survivable: a flipped
bit costs a missed detection, never a misparse.

#### bundle — a detached, payload-less artifact

A bundle is a header with profile `0x40` and no payload: the reference-resolution
scope for policy references and reference locators, the collection-header store,
and the angstrom container dictionary. §9.

#### the bare profile — not a mode

Format-preserving encryption in place, zero expansion, **zero integrity**. It is
a ciphertext plus a mandatory sidecar, neither half meaningful alone. It is not a
mode and MUST NOT be presented as one. §11. **Blocked.**

---

## 2. The header

### 2.1 Field order

Every field, in wire order. Offsets are relative to the first byte of the object.

```
  off  width   field                                  present when
  ---  -----   ------------------------------------   ---------------------------
    0    3 B   magic + version          "L1M"         always            §1.1
    3    1 B   binding config                         always            §2.3
    4    1 B   payload config (profile id)            always            §2.4
    5    2 B   angstrom profile word                  profile = 0x30    §8.2
    7    1 B   container id length      1..255        profile = 0x30    §3.7.3
    8  var     container id                           profile = 0x30    §3.7.3
    -  var     KAS locator                            always            §2.6
    -  var     policy section                         always            §4     ─┐
    -  var     metadata section                       binding cfg bit 3 §4     ├ bound
    -  var     key-access section                     binding cfg bit 4 §4    ─┘
    -   16 B   policy binding                         always            §5
    -   33 B   encapsulated key                       always            §3.4
    -  var     writer signature                       binding cfg bit 5 §10.1
```

Five ordering properties are normative and each exists for a reason.

**1. The fixed preamble comes first, before anything variable-length.** Bytes 0–4
(and 5–6, plus the length-prefixed container id at 7+, for angstrom) are at
constant offsets in every object of every mode. A
reader therefore learns the format identity, the HPKE suite and the profile — and
can reject an unimplemented suite or an unregistered profile — after a
constant-size, trivially bounds-checked read, before it parses one
variable-length field. This inverts the predecessor's order, which placed the KAS
locator ahead of both configuration bytes and forced a parser to walk a
caller-supplied variable-length field before it knew what it was reading.

**2. Every presence bit precedes the field whose presence it declares.**

> **OF-9.** A bit that declares whether an optional field is present MUST appear
> earlier in the byte stream than that field.

Violating this in the predecessor cost 21 bytes and forced a two-byte sentinel
where a clean omission was wanted [V].

**3. The three sections are contiguous, and the binding tag immediately follows
them.**

> **OF-10.** The policy, metadata and key-access sections MUST occupy one
> contiguous byte range, and the policy binding field MUST immediately follow the
> last present section. Absent sections occupy **zero bytes**; they are not
> zero-length sections and not null markers.

**4. Offsets 0 through the end of the last present section are one contiguous
range.** This specification names that range `HeaderPrefixAndSections`. It is the
binding input (§5.2).

**5. The writer signature is last**, so its input can be every byte that precedes
it — including the binding tag, which is what makes the signature object-unique
rather than transplantable between objects sharing a policy.

### 2.2 Bounds checking and byte fidelity

> **OF-11.** Before consuming any length-prefixed field, a reader MUST verify
> that the declared length fits within the bytes remaining in the buffer, and
> MUST fail with `ErrTruncated` if it does not. A reader MUST NOT allocate a
> buffer sized from an unvalidated length field.

> **OF-12.** A reader MUST NOT mutate, normalize, re-case or re-encode any header
> byte it has read. Parse → marshal MUST be byte-identical for every valid
> object. No bit in a valid object may be silently zeroed on marshal or ignored
> on parse.

The wire bytes are the cryptographic input. Any reader-side normalization creates
a second spelling of one object and a binding that verifies against bytes other
than those received.

### 2.3 Binding config byte — offset 3

```
 bit    7     6     5     4     3     2     1     0
     +-----+-----+-----+-----+-----+-----+-----+-----+
     | rsv | rsv | SIG |  KA | META|   suite selector |
     +-----+-----+-----+-----+-----+-----+-----+-----+
```

| bits | mask | field |
|---|---|---|
| 2–0 | `0x07` | **HPKE suite selector** (§3.2) |
| 3 | `0x08` | `HAS_METADATA` — a metadata section is present |
| 4 | `0x10` | `HAS_KEY_ACCESS` — a key-access section is present |
| 5 | `0x20` | `HAS_WRITER_SIGNATURE` — a writer signature field is present |
| 6 | `0x40` | reserved — writers MUST clear; readers MUST reject if set |
| 7 | `0x80` | reserved — writers MUST clear; readers MUST reject if set |

Three fields that existed in the predecessor's binding config are **deleted**,
not reserved-with-meaning, and an implementer porting code should delete them
too:

- **ECDSA policy binding (old bit 7).** v13 has exactly one policy-binding
  construction (§5). A selectable binding algorithm is a downgrade surface for no
  benefit, and a live algorithm identifier in the object is the JOSE `alg`
  structural error.
- **Symmetric-KEK key wrap (old bit 3).** v13 is HPKE **base mode** only. There
  is no PSK mode, no sender-auth mode, and no symmetric-KEK trailer.
  Independently, the symmetric-KEK path measured **+63 bytes larger** than the
  asymmetric path in two independent codebases [M], so nothing was traded away
  for size.
- **The ephemeral curve enum (old bits 2–0).** Superseded by the suite selector,
  which occupies the same bits.

### 2.4 Payload config byte — offset 4

The whole byte is a single **profile identifier**.

```
 bit    7     6     5     4     3     2     1     0
     +-----------------------------------------------+
     |            profile id  (8 bits)               |
     +-----------------------------------------------+
```

The predecessor split this byte into a 4-bit profile nibble and a 4-bit cipher
enum. v13 does not. The profile names the mode, the length width, the IV width
and the tag length as **one validated bit pattern**, so a separate cipher field
would be a second, independently flippable axis over the same choice — precisely
the free cross-product a closed registry exists to prevent (CF5, CF12).

#### 2.4.1 The profile registry

| id | name | alias | mode | length | IV | tag | framing overhead |
|---:|---|---|---|---:|---:|---:|---:|
| `0x00` | — | — | — | — | — | — | **reserved; MUST reject** |
| `0x10` | `S1` | — | standard | 3 B | 0 B | 12 B | **15 B** |
| `0x11` | `S2` | — | standard | 8 B | 0 B | 16 B | **24 B** |
| `0x20` | `N1` | tight | nano | 3 B | 3 B | 12 B | **18 B** |
| `0x21` | `N2` | large-object | nano | 8 B | 3 B | 12 B | **23 B** |
| `0x22` | `N3` | long-stream | nano | 3 B | 8 B | 16 B | **27 B** |
| `0x23` | `N4` | wide / both | nano | 8 B | 8 B | 16 B | **32 B** |
| `0x30` | `A` | — | angstrom | — | — | §8.2 | §8.9 |
| `0x40` | `B` | — | bundle | — | — | — | no payload |
| all others | — | — | — | — | — | — | **reserved; MUST reject** |

Every framing-overhead figure is arithmetic from the widths in its own row [D],
and every one is subject to **OF-34**.

**`0x00` is deliberately invalid.** An all-zero byte is what a truncated read, a
zeroed buffer or an uninitialised struct produces. Making the most likely
accident an immediate `ErrUnregisteredProfile` costs one codepoint out of 256.

**Why four nano profiles and no more.** The length ceiling and the nonce-space
ceiling are genuinely independent needs: coupling them makes a 50-million-frame
telemetry stream pay 5 bytes per frame — 250 MB [D] — for a length field it does
not need. Splitting them into free axes multiplies the parse matrix, which is the
attack surface the closed registry exists to remove. Four validated bit patterns
reach every combination a writer plausibly needs (CF12).

**Why the tag length is not a separate axis.** SP 800-38D §5.2.1.2: *"A single,
fixed value for t from among the supported choices shall be associated with each
key"* [S]; RFC 5116 §4 requires that the plaintext-to-ciphertext relation *"MUST
NOT depend on external parameters, such as an authentication tag length"* [S]. A
selectable tag length is therefore not a parameter of one algorithm — it is a
different registered profile.

The two 8-byte-IV profiles carry the 128-bit tag because they are the profiles
designed for the highest invocation counts under one key. At `N3`/`N4`'s ceiling
of 2³²−1 frames, a 96-bit tag gives a cumulative forgery bound of
`2³² · 2⁻⁹⁶` = **2⁻⁶⁴** [D]; a 128-bit tag gives 2⁻⁹⁶. Matching the forgery
budget to the invocation budget inside one codepoint is what keeps a writer from
choosing the wide nonce space and the short tag together.

**SP 800-38D Appendix C is not the reason and does not apply here.** Appendix C
is *"Requirements and Guidelines for Using Short Tags"* and governs tag lengths
of 32 and 64 bits [S]; no standard or nano profile uses one — `N1`/`N2` and
`S1` use t = 96, `N3`/`N4` and `S2` use t = 128. Appendix C is load-bearing only
for angstrom-32 and angstrom-64 (§8.8). This document is otherwise scrupulous
about which NIST clause governs what — §7.3.1 spends a paragraph correcting
exactly this class of misattribution for §8.3 — so the citation is corrected
rather than left for a reviewer to look up an invocation budget that does not
apply and derive a ceiling from it.

**Why only two standard profiles.** The two registered rows are the two the
use-case set evidences: a small per-cell object, and a large single object. The
unregistered combinations are each reachable at ≤ 5 bytes of waste on an object
already ≥ 100 bytes, which does not justify two more parse paths.

> **OF-14 / SN-7.** A reader MUST reject any payload-config byte not present in
> the registry above, with `ErrUnregisteredProfile`, **before** touching key
> material.

> **OF-15 / ANG-25.** Tag length is a property of the profile and therefore of
> the context. It MUST NOT be selectable per payload, per frame or per atom.

### 2.5 Header, mode by mode

The header structure does not vary by mode. Exactly one field's **value** does.

| | standard | nano | angstrom | bundle |
|---|---|---|---|---|
| header structure | §2.1 | §2.1 | §2.1 | §2.1 |
| profile id | `0x10`, `0x11` | `0x20`–`0x23` | `0x30` | `0x40` |
| angstrom profile word | absent | absent | **present, 2 B** | absent |
| what follows the header | one payload | N frames, detached | nothing (atoms are in the container) | nothing |
| header sent | with the object | once per collection | once per container | standalone |

> **SN-2.** The collection header MUST be byte-for-byte the same header a
> standard object carries, with no collection-specific field of any kind — same
> magic, same sections, same binding tag, same encapsulated key, no payload
> appended.

Note that a standard object is **not** byte-identical to a one-frame collection:
a standard profile carries no wire IV (OF-6) and a nano frame does, so an `S1`
object is 3 bytes shorter than an `N1` collection header plus one frame. They are
different shapes with different profile ids and OF-5/OF-7 keep them apart.

### 2.6 KAS locator

The locator names the key authority for the object.

```
  off  width  field
  ---  -----  -------------------------------------------------
   +0    1 B  locator config   [7-4 key-id class][3-0 scheme]
   +1    1 B  body length      0..255
   +2  var    body             `body length` bytes
   +N  0/2/8/32 B  key identifier, width from the class nibble
```

#### 2.6.1 Scheme — low nibble

| value | scheme | body |
|---:|---|---|
| `0x0` | `https` | authority and path with the scheme prefix removed: `host[:port][/path]` |
| `0x1` | `reference` | an opaque identifier resolved from a self-contained scope (§9) |
| `0x2` | `none` | the key-access section is authoritative; body length MUST be `0` |
| `0x3`–`0xF` | — | **reserved; MUST reject** |

**`http` is not representable, and that is the point.** With exactly one
transport scheme registered, a transport downgrade is **unrepresentable rather
than undetectable**. Development deployments use `https` with a locally trusted
certificate. The remaining reachable corruptions fail closed rather than
redirect: `0x0 → 0x1` reinterprets an `https` authority as an opaque reference,
which resolves against nothing and returns `ErrUnresolvedReference`; `0x0 → 0x2`
requires a key-access section that a single-authority object does not have, and
is rejected by OF-19.

#### 2.6.2 Key-identifier class — high nibble

| value | key identifier width |
|---:|---:|
| `0x0` | 0 B (absent) |
| `0x1` | 2 B |
| `0x2` | 8 B |
| `0x3` | 32 B |
| `0x4`–`0xF` | **reserved; MUST reject** |

> **OF-17.** The key identifier is a **fixed-width, exact** field. A writer MUST
> NOT pad it and a reader MUST NOT trim it. Its width is exactly the width named
> by the class nibble.

The predecessor NUL-padded on write and NUL-trimmed on read. That made a key
identifier containing a trailing zero byte unrepresentable, and gave two wire
spellings of one identifier — a canonicalisation break in a field that selects a
key.

#### 2.6.3 Body rules

> **OF-18.** For scheme `https`: the body MUST be non-empty, MUST NOT begin with
> `/`, and MUST NOT contain the substring `://`. The host portion MUST be emitted
> lowercase. A reader MUST use the body bytes verbatim and MUST NOT normalize
> them.

Forbidding an embedded `://` and a leading `/` removes the two ways one KAS URL
acquires a second spelling. Requiring lowercase on the writer, rather than
folding on the reader, keeps parse → marshal byte-identical (OF-12).

> **OF-19.** A header with scheme `none` MUST carry a key-access section
> (`HAS_KEY_ACCESS` set), MUST declare body length `0`, and MUST declare key-id
> class `0x0`. A reader MUST reject any other combination rather than skipping
> past it. A header that carries a key-access section under scheme `https` or
> `reference` is valid: the section's entries are additional key-release
> material, and the locator remains the object's default authority.

> **OF-19b — a key-access section that carries the only release path MUST NOT be
> sealed.** Its own key, `K_keyaccess`, is derivable only from the object secret
> that those entries exist to release. A writer MUST NOT emit descriptor octet
> `0x81` together with locator scheme `none`, and a reader MUST reject that
> combination with `ErrInvalidLocator` **at parse**. Under scheme `none` the
> key-access section is the only key authority (OF-19), so a sealed one makes the
> object openable **by nobody** while parsing cleanly and passing its binding.
>
> Descriptor `0x81` remains registered for the single case where it is coherent:
> a key-access section carried under scheme `https` or `reference` whose entries
> are *supplementary* metadata for a reader that has already recovered the object
> secret by the locator's route. A writer MUST NOT use it to carry the object's
> only release path.

> **OF-20.** A reference MUST be resolvable from a self-contained scope — the
> enclosing collection header or a pre-distributed bundle. A conforming reader
> MUST NOT perform a network fetch to resolve a reference. An unresolvable
> reference MUST fail closed with `ErrUnresolvedReference`. What a locator
> reference resolves **to** is fixed by OF-20a (§9.3).

An inline KAS URL costs roughly one byte per character on **every** object; at
one million rows a tenant hostname 34 characters longer costs 34 MB [D]. That is
why `reference` is a first-class scheme and not an optimisation.

> **OF-35.** A v13 object has exactly **one** key authority. A writer MUST fail
> creation with `ErrMultipleKeyAuthorities` when a policy's attributes span more
> than one, rather than silently wrapping to a base key. Key splits and
> multi-recipient wraps are reserved code points, rejected in v1 (NG-10, G29).

### 2.7 Reserved bits and unregistered values

One rule, applied uniformly.

> **OF-31.** A writer MUST clear every reserved bit and MUST NOT emit any
> unregistered enumeration value.

> **OF-32.** A reader MUST **reject** an object in which any reserved bit is set
> or any enumeration field holds an unregistered value, with the distinct
> sentinel named in §13.2. It MUST NOT ignore the bit, mask it off, round-trip
> it, or treat it as forward compatibility.

> **OF-33.** v13 has **no forward-compatibility carrier**. There is no field,
> bit, nibble or CBOR key in which a future version may deposit data that a v13
> reader will preserve. A future feature arrives as a new version with new magic
> bytes.

The predecessor's Protected Metadata carrier was unreachable by design — decoders
round-tripped unregistered keys but no conforming encoder could emit one [V] —
buying a two-mode CBOR decoder for zero realizable forward compatibility.

The reject-rather-than-preserve decision has a cost: an object that fails at
parse never reaches the marshaller, so a round-trip conformance corpus and a
rejection conformance corpus are **disjoint** and must be built separately. The
predecessor discovered this and papered over it with a skipped test [V].

---

## 3. Key agreement and the key schedule

v13 performs exactly one public-key operation per object: an **HPKE base-mode,
export-only** key agreement (RFC 9180) [S], from which every symmetric key the
format uses is derived by labelled export. Nothing else in the format performs
key agreement, key wrapping or key derivation.

The entire wire cost is the KEM encapsulation `enc`: **33 bytes** for the
mandatory suite. Every other input — the HPKE mode byte, the KEM/KDF/AEAD
identifiers, `psk_id_hash`, `info_hash`, `key_schedule_context`, the purpose
statement `info`, and all seven exporter labels — is reconstructed by the reader
and never transmitted (RFC 9180 §5.1) [S].

Three properties are measured, not asserted:

| property | evidence |
|---|---|
| `crypto/hpke` (Go 1.26 stdlib) supplies `DHKEM(ecdh.Curve)`, `ExportOnly()`, `NewSender`/`NewRecipient`, `(*Sender).Export`, `(*Recipient).Export` | **[M]** `GOTOOLCHAIN=go1.26.0 go doc crypto/hpke` |
| `enc` compressed 65 → 33 B and decompressed round-trips exactly; sender and recipient export identical subkeys; the labelled subkeys are mutually distinct | **[M]** `design/spikes/hpke-keywrap/` |
| A WebCrypto-only recipient reproduces Go stdlib's exported subkeys byte for byte, 3 labels of 3, in 85 lines with zero dependencies | **[M]** `design/spikes/hpke-crossimpl/` |

> **OPEN-2 (register entry U2), blocking §3 only [U].** Whether RFC 9180's labelled key schedule has
> an approved-mode / CAVP path, and whether Go's FIPS 140-3 module covers
> `crypto/hpke`, is **unverified**. HKDF itself is covered (SP 800-140D) [R].
> This section is written on the assumption U2 closes affirmatively. It blocks no
> vector — vectors pin bytes, and bytes do not change with the validation status
> of the module that produced them.

**HPKE is used for its key schedule and for nothing else.** v13 never calls
HPKE's `Seal`/`Open`. All framing, nonce discipline and tag lengths are v13's
own, which is where the byte budget lives — every registered HPKE AEAD has a
16-byte tag [R], which alone exceeds the entire angstrom per-atom budget. One
obligation is therefore *not* inherited: RFC 9180 §9.7.1's requirement that an
application MUST discard the HPKE context on unrecoverable message loss [S]
applies to the AEAD layer, which v13 does not use. A v13 reader that loses frames
discards nothing.

### 3.1 What the key schedule does not protect

Stated plainly rather than left to be discovered.

1. **Key commitment.** Export-only HPKE gives no key-commitment guarantee. The
   16-byte binding tag is the format's partial answer (§5.1) and this section
   makes no claim beyond that.
2. **Traffic analysis.** `enc` is 33 uniformly-random-looking bytes per object
   and is a per-object value, so it is not a correlator across objects. Nothing
   else in the key schedule is observable.
3. **Header steering bits.** The suite selector self-protects (§3.2.3). Every
   other header steering field is covered by the binding tag under §5.2, not by
   the key schedule. The one exception is the angstrom profile word, which is
   *also* folded into the container key derivation (§3.7.3) because zero-auth
   angstrom has no AEAD tag to fail.

### 3.2 The suite selector

The HPKE suite is selected by **binding-config bits 2–0** (§2.3). Three bits,
eight values, **zero new wire bytes** — the bits already existed and previously
held a curve enum of which only value `0` was ever implemented.

| id | suite | status |
|---:|---|---|
| **0** | DHKEM(P-256, HKDF-SHA256) + HKDF-SHA256 + Export-only (`aead_id 0xFFFF`) | **mandatory to implement** (default) |
| **1** | DHKEM(P-384, HKDF-SHA384) + HKDF-SHA384 + Export-only (`aead_id 0xFFFF`) | **mandatory to implement** (P-384 / CNSA 1.0 tenant case) |
| 2 | MLKEM768-P256 hybrid + HKDF-SHA256 + Export-only | **reserved** — post-quantum. Code points not pinned (§3.2.2). MUST NOT be emitted; MUST be rejected **by name** |
| 3–7 | — | **reserved.** MUST be rejected |

> **KS-1.** A writer MUST emit suite id `0` (default) or suite id `1` (P-384).
> Writers MUST NOT emit any reserved suite id (`2`–`7`).
>
> **KS-2 / OF-13.** A reader MUST reject any suite id it does not implement with
> `ErrUnsupportedSuite`, **naming the suite it read**, before any key agreement
> is attempted. A bare parse failure is not conforming: it makes a future
> post-quantum rollout undiagnosable in the field.
>
> **KS-3.** A reader MUST NOT fall back to suite `0` when it reads a suite id it
> does not implement, under any circumstance.

#### 3.2.1 Suite parameters

| | suite 0 | suite 1 |
|---|---|---|
| `kem_id` | `0x0010` [S] RFC 9180 §7.1 | `0x0011` [S] RFC 9180 §7.1 |
| `kdf_id` | `0x0001` (HKDF-SHA256) [S] §7.2 | `0x0002` (HKDF-SHA384) [S] §7.2 |
| `aead_id` | `0xFFFF` (Export-only) [S] §7.3 | `0xFFFF` (Export-only) [S] §7.3 |
| `Nsecret` | 32 [S] | 48 [S] |
| `Nh` | 32 [S] | 48 [S] |
| `Nenc` (inside HPKE) | 65 | 97 [S] |
| **wire `enc`** | **33** (§3.4) | **49** (§3.4) |
| exported key length `L` | **32**, every label | **32**, every label |

> **KS-4.** Every exporter call uses `L = 32`, in every suite, for every label.
> The exported keys are AES-256 keys and HMAC-SHA256 keys; they do not scale with
> the KDF's hash. An implementation MUST NOT vary `L` by suite, by label, or by
> configuration.

#### 3.2.2 Suite 2 is reserved but not yet specified

Suite 2's KEM code point is reported as `0x0050` (MLKEM768-P256) [R] — a draft
registration, not RFC 9180. It is **not** pinned here. Two things MUST be settled
before suite 2 is defined: the code point, and the wire encoding of `enc` (a
hybrid `enc` is an ML-KEM ciphertext concatenated with an ECDH point; it MUST NOT
be assumed that §3.4's compression simply applies to the trailing point).

Recorded because it is the reason the selector exists: post-quantum is a **suite
change, not a format change**. Nothing outside this section moves. Recorded also
because it conflicts with SCOPE K37: ML-KEM is not reachable from WebCrypto and
is not implementable in dependency-free JS at an acceptable size, so adopting
suite 2 breaks the browser reader until WebCrypto ships ML-KEM.

#### 3.2.3 Why the selector is safe to expose

The selector's value flows into the purpose statement (§3.3), so **flipping the
bits makes the reader reconstruct a different purpose statement, derive different
keys, and fail closed.** There is no downgrade path, because a mismatched suite
yields a *useless* key, never a weaker one — and in practice it fails even
earlier, because the wire `enc` length is fixed per suite:

> **KS-5.** A reader MUST check the wire length of `enc` against the length
> required by the selected suite and reject a mismatch **before** performing any
> curve arithmetic.

### 3.3 The purpose statement (`info`)

`info` is HPKE's application-supplied context (RFC 9180 §5.1) [S]. In v13 it is
an input both sides reconstruct. **It is never a wire field. It costs zero
bytes.**

```
info = "BTDFv13"                7 B, ASCII, no NUL terminator, no length prefix
     ‖ I2OSP(kem_id,  2)
     ‖ I2OSP(kdf_id,  2)
     ‖ I2OSP(aead_id, 2)        always 0xFFFF
```

For suite 0 this is exactly 13 bytes, and it is a **constant**:

```
42 54 44 46 76 31 33  00 10  00 01  ff ff
 B  T  D  F  v  1  3   kem    kdf   aead
```

For suite 1 this is likewise a 13-byte constant:

```
42 54 44 46 76 31 33  00 11  00 02  ff ff
 B  T  D  F  v  1  3   kem    kdf   aead
```

> **KS-6.** The format-name component is the seven ASCII bytes `BTDFv13`. An
> implementation MUST NOT substitute the magic bytes `L1M`, the string
> `nanotdf`, or any other spelling.

This is the one place an implementer is most likely to guess, so the reasoning is
stated: the magic `L1M` is how a *reader* learns this constant applies (D3:
"format name ← the magic bytes `L1M`"), but the magic carries no version, and
HPKE's own `suite_id` binds the ciphersuite and knows nothing about `L1M` [S]. If
the version is not in `info`, version binding is silently absent. `BTDFv13` names
the format *and* the version in one token, and both measured spikes use exactly
these bytes [M]. An implementation that writes `L1M` here derives keys no
conforming implementation derives, and the failure is total and silent up to the
point of decryption.

> **KS-7.** `info` MUST NOT contain the policy, the metadata, the key-access
> section, a header digest, a container identifier, or any other object-varying
> value.

#### 3.3.1 What is deliberately absent, and why

Folding the raw section bytes into `info` works — it is spike-verified [M]
(`spikes/hpke-keywrap/`: a tampered policy in `info` yields a different
`K_payload`) — and it is elegant: policy substitution becomes structurally
impossible rather than detected, at zero wire bytes. **D1 rejects it, and this
specification implements the rejection.**

The reason is not cryptographic. Binding the policy into the key schedule makes
the policy **immutable without re-encrypting the payload**. Reclassification,
declassification, adding an attribute, fixing a typo'd FQN, or re-encoding a
semantically identical policy would each require decrypting and re-encrypting
every byte of content — 10,000 re-encryptions to change one attribute on a
10,000-frame collection; the whole column for a per-cell PEP. Policy integrity is
instead a keyed MAC under `K_bind` (§5).

`SCOPE.md` G6/CF6 fold `SHA-256(header bytes)` into the derivation and
`PRIOR-ART.md` §3.1 folds `policy ‖ metadata ‖ key-access`. **Both are
superseded by D1 and D3. Do not reinstate either.** The header-steering problem
those constructions solved is solved instead by §5.2's binding input, at the same
zero wire cost and without freezing the policy.

#### 3.3.2 The rule on what may feed the purpose statement

> **KS-8.** Every input to the key-derivation purpose statement MUST be either a
> constant of the format version, or reconstructible from header bytes that
> already exist for another reason. **No field may be added to the wire solely to
> feed it.**

The rule is auditable, and the audit is this table. A component that cannot fill
the third column does not belong in `info`.

| component | width | reader obtains it from | why those bytes exist anyway |
|---|---:|---|---|
| `"BTDFv13"` | 7 | constant of format version 13; applicability confirmed by the magic `L1M` | magic exists for file typing and decoder dispatch |
| `kem_id` | 2 | suite selector, binding-config bits 2–0 | selects the curve used to parse `enc` and to choose the recipient key |
| `kdf_id` | 2 | the same three bits | as above |
| `aead_id` | 2 | constant `0xFFFF` for v13 | — |

The KEM/KDF/AEAD identifiers are *also* inside HPKE's internal `suite_id`
(`"HPKE" ‖ kem_id ‖ kdf_id ‖ aead_id`, RFC 9180 §5.1 [S]), so their presence in
`info` is redundant for suites drawn from RFC 9180's registries. They are kept
because the purpose statement is then self-describing, and because a future suite
whose code points are provisional (§3.2.2) still separates.

### 3.4 The ephemeral point: 33 bytes on the wire, 65 inside HPKE

DHKEM(P-256) emits `enc` as a 65-byte uncompressed SEC1 point (RFC 9180 §7.1.1
`SerializePublicKey`) [S]. v13 transmits the 33-byte compressed form. −32 bytes
on every object, round-trip verified exact [M].

```
offset  width  field
   0      1    prefix: 0x02 if Y is even, 0x03 if Y is odd
   1     32    X, big-endian, fixed width, leading zeros preserved
              ── total 33 bytes ──
```

> **OF-26.** The encapsulated key field is **unconditionally present** and is
> exactly 33 bytes for suite 0. Its width is a property of the suite, not of the
> profile or of any presence bit.

Making this field unconditional removes a parse-order hazard the predecessor had
— a trailer whose very presence depended on a distant flag — and it is free,
because OF-35 gives a v13 object exactly one key authority.

#### 3.4.1 The rule that keeps the KEM unforked

> **KS-9.** Compression is a property of v13's framing layer only. The KEM MUST
> always be given the 65-byte uncompressed form. A sender MUST compress **after**
> HPKE returns `enc`; a reader MUST decompress **before** passing `enc` to HPKE.
>
> **KS-10.** An implementation MUST NOT place the 33-byte form into
> `kem_context`, MUST NOT substitute a compressed `SerializePublicKey`, and MUST
> NOT compress the *recipient's* public key `pkRm` where it enters `kem_context`.

`kem_context = enc ‖ pkRm` is hashed into `shared_secret` (RFC 9180 §4.1) [S].
Substituting the compressed spelling in either position changes the shared
secret. **This is a hazard a round-trip test cannot catch:** an implementation
that compresses on both sides consistently round-trips perfectly and is silently
non-conforming with every other implementation. Only a vector that pins the exact
subkey bytes against a fixed recipient key catches it (`ks-suite0-golden`).

Keeping the KEM unmodified is also what preserves RFC 9180 §A.3's external test
vectors [S] — the decisive benefit of adopting HPKE at all, given that the
predecessor format was a single implementation with nothing to disagree with it.

#### 3.4.2 Decompression and its mandatory validation

P-256 has `p ≡ 3 (mod 4)`, so the square root is one exponentiation. Verified
implementations exist in both languages [M] (`spikes/hpke-keywrap/main.go`
`decompress`).

```
α = (X³ − 3X + b) mod p
Y = α^((p+1)/4) mod p
if Y² mod p ≠ α:  reject — X is not the x-coordinate of any curve point
if (Y mod 2) ≠ (prefix & 1):  Y = p − Y
enc65 = 0x04 ‖ X ‖ Y
```

> **KS-11 / OF-27.** A reader MUST reject the wire `enc`, before any curve
> arithmetic that could consume the recipient private key, if any of the
> following hold:
> 1. its length is not exactly 33 bytes;
> 2. the prefix byte is not `0x02` or `0x03` — in particular `0x00` (point at
>    infinity), `0x04`, `0x06` and `0x07` are rejected;
> 3. `X ≥ p`;
> 4. `Y² mod p ≠ α` — the x-coordinate is not on the curve.
>
> **KS-12.** A reader MUST NOT accept a 65-byte `0x04`-prefixed `enc` on the
> wire. Exactly one wire encoding exists per point.

P-256 has cofactor 1, so the on-curve check is sufficient; no small-subgroup
check is required [S]. `enc` is public, so decompression need not be
constant-time; operations involving the recipient's private key MUST be
constant-time and SHOULD be delegated to the platform.

#### 3.4.3 A fail-open bit that disappears

v12's exhaustive tamper sweep recorded that the compressed-point parity bit could
be flipped and the object would still open, because raw ECDH's shared secret is
the x-coordinate only and negating the point yields the same value [M]. DHKEM
folds the serialized `enc` into `kem_context`, so under v13 a flipped parity bit
changes `shared_secret` and the object **fails closed**. One of three documented
fail-open bits is removed by construction, at zero cost. A conformance vector
MUST assert it (`reject-ephemeral-parity-flip`), because it is an exemption
someone will otherwise re-add.

#### 3.4.4 Ephemeral key hygiene

> **KS-13.** Each object MUST use a freshly generated ephemeral key pair, via
> HPKE's randomized `Encap`. Derandomized `Encap` (`DeriveKeyPair`) MUST NOT be
> used outside test-vector generation.
>
> **KS-14.** The ephemeral private key MUST NOT be retained after `Encap`, and
> MUST NOT be reused as a signing key. v12 signed its policy binding with an
> ECDSA key derived from the same ephemeral scalar used for the agreement [V];
> v13's binding is an HMAC and no such reuse exists. Do not reintroduce it.
>
> **KS-15.** An ephemeral key pair, and therefore an object secret, MUST NOT be
> shared across two objects. Reusing one agreement across N objects gives N
> objects the same `K_payload`, and each object's framing restarts its nonce
> space at zero — nonce reuse across objects. If a deployment wants one agreement
> to cover many payloads, that is **one object with many frames** (nano) or **one
> container with many atoms** (angstrom). It is never many objects.
>
> **KS-16.** A sender MUST validate the recipient's public key — correct length,
> on the named curve — before `Encap`.

### 3.5 The schedule, step by step

Normative, because the browser half implements this by hand and the two halves
must agree byte for byte. Everything here is RFC 9180 [S] and is reproduced in
both spikes [M].

```
Extract(salt, ikm)        = HMAC-SHA256(key = salt, msg = ikm)
Expand(prk, info, L)      = HKDF-Expand (RFC 5869)
```

> **KS-17.** When `salt` is empty, `Extract` MUST use `Nh` zero bytes as the HMAC
> key (32 zero bytes for suite 0, 48 for suite 1), per RFC 5869 [S].

> **KS-17 — correction, 2026-08-02.** This requirement previously ended: *"Passing
> a zero-length HMAC key is a different function and is non-conforming."*
> **That sentence was false for every suite v13 registers, and it is withdrawn.**
>
> HMAC zero-pads any key shorter than the hash's **block** size (RFC 2104 §2), not
> its output size. So a zero-length key and an `Nh`-byte all-zero key collide
> whenever `Nh ≤ block`. Measured in this tree **[M]**:
>
> | suite | hash | `Nh` | block | zero-length ≡ all-zero-`Nh`? |
> |---|---|---|---|---|
> | 0 | SHA-256 | 32 | 64 | **yes — identical output** |
> | 1 | SHA-384 | 48 | 128 | **yes — identical output** |
>
> The distinction the withdrawn sentence asserted only becomes real for `Nh >
> block`, which no SHA-2 function has.
>
> **KS-17's positive requirement stands** — write `Nh` zero bytes, because that is
> what RFC 5869 says and it is what keeps us aligned with every other HKDF
> implementation. What is withdrawn is the claim that the alternative is
> *distinguishable*. An implementer who passes a zero-length key produces
> conforming bytes on suites 0 and 1, and **no conformance vector can detect the
> difference** — so a test asserting otherwise would be untestable by construction,
> and any implementation "caught" by it would have been caught wrongly.
>
> Found by implementing the spec rather than by reading it (`pkg/btdf/keys.go`).

```
suite_id_kem  = "KEM"  ‖ I2OSP(kem_id, 2)
suite_id_hpke = "HPKE" ‖ I2OSP(kem_id, 2) ‖ I2OSP(kdf_id, 2) ‖ I2OSP(aead_id, 2)

LabeledExtract(suite_id, salt, label, ikm) =
        Extract(salt, "HPKE-v1" ‖ suite_id ‖ label ‖ ikm)

LabeledExpand(suite_id, prk, label, info, L) =
        Expand(prk, I2OSP(L, 2) ‖ "HPKE-v1" ‖ suite_id ‖ label ‖ info, L)
```

**KEM — Decap (RFC 9180 §4.1) [S]:**

```
enc65         = decompress(wire_enc)                 -- §3.4.2, MUST validate
dh            = ECDH(skR, enc65)                     -- 32 B, x-coordinate only
pkRm          = SerializePublicKey(pkR)              -- 65 B uncompressed, KS-10
kem_context   = enc65 ‖ pkRm
eae_prk       = LabeledExtract(suite_id_kem, "", "eae_prk", dh)
shared_secret = LabeledExpand(suite_id_kem, eae_prk, "shared_secret",
                              kem_context, Nsecret)
```

The sender's `Encap` is the mirror image with `dh = ECDH(skE, pkR)` and
`enc65 = SerializePublicKey(pkE)`.

`suite_id_kem` does **not** contain `aead_id`. This has a practical consequence
for testing: RFC 9180 §A.3's P-256 KEM values — `enc`, `shared_secret` — apply to
v13 **verbatim**, even though §A.3 uses AES-128-GCM. The **schedule outputs of
§A.3 do not apply**, because `suite_id_hpke` contains `aead_id = 0xFFFF`.

**Key schedule — base mode, export-only (RFC 9180 §5.1) [S]:**

```
mode                 = 0x00                          -- mode_base
psk_id_hash          = LabeledExtract(suite_id_hpke, "", "psk_id_hash", "")
info_hash            = LabeledExtract(suite_id_hpke, "", "info_hash", info)
key_schedule_context = mode ‖ psk_id_hash ‖ info_hash
secret               = LabeledExtract(suite_id_hpke, shared_secret, "secret", "")
exporter_secret      = LabeledExpand(suite_id_hpke, secret, "exp",
                                     key_schedule_context, Nh)
```

> **KS-18.** Because `aead_id = 0xFFFF`, `Nk = Nn = 0` and HPKE's `key` and
> `base_nonce` are not derived (RFC 9180 §5.1) [S]. An implementation MUST NOT
> derive them, MUST NOT use them, and MUST NOT invent a substitute. **v13 derives
> no nonce material from the key schedule.**
>
> **KS-19.** Mode is `mode_base` (`0x00`). `mode_psk` (`0x01`), `mode_auth`
> (`0x02`) and `mode_auth_psk` (`0x03`) MUST NOT be used, and there is no wire
> field that could select them. The mode is structurally incapable of becoming a
> negotiable `alg` parameter. `mode_auth` is additionally KCI-vulnerable with the
> fix out of scope (RFC 9180 §9.1.1 [S]) and requires out-of-band knowledge of
> `pkS`, incompatible with offline operation.

**Export (RFC 9180 §5.3) [S]:**

```
Export(exporter_context, L) =
        LabeledExpand(suite_id_hpke, exporter_secret, "sec", exporter_context, L)
```

### 3.6 The exporter labels

One agreement, one object secret, single-purpose keys. **Never one key for two
jobs** — that was defect D3 of the predecessor format.

#### 3.6.1 The registry

| # | exporter context | `L` | key | context-bearing? |
|---:|---|---:|---|---|
| 1 | `nanotdf:v13:aead-key` | 32 | `K_payload` | no |
| 2 | `nanotdf:v13:policy-key` | 32 | `K_policy` | no |
| 3 | `nanotdf:v13:metadata-key` | 32 | `K_metadata` | no |
| 4 | `nanotdf:v13:key-access-key` | 32 | `K_keyaccess` | no |
| 5 | `nanotdf:v13:policy-binding` | 32 | `K_bind` | no |
| 6 | `nanotdf:v13:atom-root` | 32 | `K_atomroot` | **yes** — §3.7.3 |
| 7 | `nanotdf:v13:bare-fpe` | 32 | `K_bare` | no — §11, **blocked** |

Two further derivations exist, and they are **not** `Export` calls. They are
second-stage HKDF expansions of `K_atomroot`, registered here so their label
bytes are pinned rather than guessed:

| # | derivation | input key | label bytes | context | `L` |
|---:|---|---|---|---|---:|
| 8 | `K_atom` | `K_atomroot` | `nanotdf:v13:atom` (16 B ASCII) | `I2OSP(len,1) ‖ atom_value_bytes` | 32 |
| 9 | `K_class` | `K_atomroot` | `nanotdf:v13:class` (17 B ASCII) | `I2OSP(class_index, 4)` | 32 |

> **KS-20.** For labels 1–5 and 7 the `exporter_context` is the label's ASCII
> bytes and nothing else: no NUL terminator, no length prefix, no version
> wrapper, no trailing context. Labels are case-sensitive and are compared and
> emitted byte-exactly.
>
> **KS-21.** This registry is **closed for format version 13** at **seven
> exporter contexts and two second-stage expansions**. An implementation MUST NOT
> call `Export` with any `exporter_context` outside rows 1–7 and MUST NOT call it
> with any `L` other than 32. A derivation that needs an eighth root key is a new
> format version. `nanotdf:v13:base-nonce` is specifically **not registered**
> (§7.3.2).
>
> **KS-36 — rows 8 and 9 are RFC 5869 `HKDF-Expand`, not HPKE `LabeledExpand`.**
>
> ```
> K = HKDF-Expand-SHA256(K_atomroot, label ‖ context, 32)
>   = Expand(K_atomroot, label ‖ context, 32)          -- §3.5's Expand
> ```
>
> where `label` is the exact ASCII bytes named above, with no NUL terminator and
> no length prefix, and `context` is as tabulated. The `"HPKE-v1"` prefix,
> `suite_id_hpke`, and the `I2OSP(L,2)` length prefix of RFC 9180's
> `LabeledExpand` MUST NOT appear in these info strings. Three reasons, the third
> decisive: HPKE's label space belongs to RFC 9180 and `"atom"` / `"class"` are
> not registered in it; suite separation is already carried by `K_atomroot`,
> which is an `Export` output under the suite-bound schedule; and **neither
> target platform exposes `LabeledExpand` to an application** — Go 1.26's
> `crypto/hpke` exports `Sender.Export` / `Recipient.Export` and nothing else,
> with no `LabeledExpand`, no `LabeledExtract` and no accessor for
> `suite_id_hpke` [M], and WebCrypto exports neither. The Go spelling is
> `hkdf.Expand[sha256.Hash]`; the browser spelling is the `Expand` the client
> already implements for §3.5. `K_atomroot` is `Nh` = 32 bytes and is a valid
> HKDF PRK by construction.
>
> **KS-35.** Label 6 is the only context-bearing label. Its exporter context MUST
> be length-prefixed on the variable part:
>
> ```
> exporter_context = "nanotdf:v13:atom-root"
>                  ‖ I2OSP(len(container_id), 2) ‖ container_id
>                  ‖ profile_word (2 B, big-endian)
> ```

`PRIOR-ART.md` §3.2 proposes a length-prefixed, MLS-shaped `ExporterContext`
construction for every label. It is adopted **only for label 6**, and the reason
is precisely §3.2's own argument: length prefixing exists to disambiguate a
variable-length context concatenated after a label, and labels 1–5 and 7 have no
context. The seven labels are also mutually prefix-free, so no naive
concatenation is ambiguous. KS-21's own closure is what makes bare labels safe;
the moment a label carries a variable-length context, the prefix becomes
mandatory, which is what KS-35 does.

The `nanotdf:` namespace disagrees with the format name (`Binary TDF v13`, magic
`L1M`, purpose statement `BTDFv13`). This is recorded once, here, and is not a
defect: the labels are opaque domain separators pinned by D2 and by two measured
spikes [M]; format identity lives in `info` (§3.3), where it is load-bearing. Do
not "tidy" them.

#### 3.6.2 What each key may and may not be used for

**`K_payload`** MAY encrypt and decrypt payload bytes in standard mode and frame
bodies in nano mode. It MUST NOT be used as a MAC key, MUST NOT seal any header
section, MUST NOT key an atom, and MUST NOT be used outside the object it was
derived for (KS-15).

**`K_policy` / `K_metadata` / `K_keyaccess`** each MAY seal exactly one section —
its own — exactly once (§4.4). Each MUST NOT be used for any other section, as a
MAC key, or to encrypt payload.

**`K_bind`** MAY key the HMAC-SHA256 policy binding of §5 and only that. It MUST
NOT be used as an encryption key or as a keystream source. HMAC takes no nonce;
this key never participates in nonce accounting.

**`K_atomroot`** is the root for angstrom atom and class keys (§3.7.3). It MUST
NOT be used directly as an encryption key.

> **KS-22 — the capability warning.** `K_bind` MUST NOT be released to a party
> that is not entitled to open the object, including a verify-only PEP or relay.
> Under a symmetric MAC, **verification capability and forgery capability are the
> same capability**: a party holding `K_bind` can recompute a valid binding over
> *any* policy for this object secret.

D1 correctly notes that verify-before-decrypt is available — a PEP that is
entitled to the object can check the binding without touching the payload, and
the check runs before any decryption. That is a property for an *entitled*
reader. It is **not** a keyless or reduced-privilege verification path. Keyless
verification is the writer signature (§10), not this.

#### 3.6.3 Domain separation is not access control

All keys are derivable by anyone who holds the object secret, using public
constants. The separation between them is **misuse resistance and nonce-space
separation**, not compartmentalization. An implementation MUST NOT design a
privilege model in which one party holds `K_policy` but not `K_payload` and
expects that to be enforced by the key schedule — it is enforced only by whatever
withholds the object secret.

### 3.7 The nonce rule

> **KS-23 / OF-21 — the rule.**
> **No two encryptions under any one derived key may share a nonce.**

This is a first-class rule of the format because the predecessor's version of it
was implicit. v12 reserved IV 0 for the policy section; the clean break deleted
that reservation, and deleting the *symptom* deleted the *rule*. Restated here it
is unconditional and applies to every key in §3.6.1, in every mode, forever.

The consequence of violating it in GCM is not degradation. Repeating
`(key, nonce)` across two plaintexts exposes their XOR from ciphertext alone and
— decisively — permits recovery of the GHASH subkey `H`, which enables **forging
authentication tags for everything under that key** [R] (Joux). SP 800-38D §8.2's
uniqueness requirement is a hard precondition, not a hygiene preference [S].

#### 3.7.1 The blocking finding this fixes

Sealing policy, metadata and key-access under **one** `K_policy` with **one**
fixed nonce is three plaintexts under one `(key, nonce)` pair. That is the
construction `ATOM-MODES-DRAFT.md` §9 specifies and it **MUST NOT be implemented
as written**. Three labelled section keys satisfy KS-23 structurally, at **zero
wire cost** — one extra `LabeledExpand` per section, no bytes.

#### 3.7.2 The single nonce space, per key

| key | encryptions under it | nonce source | rule |
|---|---|---|---|
| `K_payload` | many | §7.3 framing | one nonce space per object (SN-17, KS-27) |
| `K_policy` | exactly one | `0x01 ‖ 0x00×11` | never re-encrypt (KS-25) |
| `K_metadata` | exactly one | `0x02 ‖ 0x00×11` | never re-encrypt (KS-25) |
| `K_keyaccess` | exactly one | `0x03 ‖ 0x00×11` | never re-encrypt (KS-25) |
| `K_atom` / `K_class` | one per atom / many per class | §8.7 identifier-derived | uniqueness of `atom_value` (KS-28) |
| `K_bind` | none — HMAC | n/a | never an encryption key (KS-22) |

> **KS-27.** Every encryption under `K_payload` within one object MUST draw its
> nonce from a **single** nonce space. An object MUST NOT combine two framings
> that each begin their nonce space at zero.
>
> **KS-28.** In angstrom the counter block is `nonce ‖ block_index` with the atom
> identifier in the **high-order** bits (§8.7.2). Uniqueness of the counter block
> therefore reduces exactly to uniqueness of `atom_value` within the container.
> Two of D6's retained requirements are therefore **nonce-uniqueness
> requirements, not bookkeeping preferences**: allocate identifier ranges once and
> generously and never grow a range in place (ANG-16); reserve counters ahead of
> use or fail closed on restart (ANG-17).
>
> **KS-29.** The container is the nonce-space unit. Two containers MUST NOT be
> sealed under one object secret unless they share one atom-value allocator — in
> which case they are one container (KS-15, ANG-18).

`PRIOR-ART.md` §4.2's `nonce(seq) = base_nonce XOR (structured counter)` is
**not adopted** and `nanotdf:v13:base-nonce` is **not registered**. Three reasons,
the first decisive. (1) It costs the SP 800-38D §8.3 exemption argument, which is
load-bearing for nano (§7.3.1): `base_nonce XOR counter` is a bijection of the
counter so uniqueness survives, but it is not literally an integer counter in the
invocation field, and §8.3's text is exactly the kind a reviewer reads literally.
(2) The gain is structurally unavailable: `base_nonce`'s value in HPKE is that
the sequence number is never transmitted, and ours *is* the wire — with a
transmitted counter an observer computes `w_i ⊕ w_j = i ⊕ j` and recovers full
ordering up to an unknown offset [D], so the XOR hides nothing. (3) It is one
more derived value a second-language port must reproduce exactly.

#### 3.7.3 Angstrom key derivation

```
K_atomroot = Export( "nanotdf:v13:atom-root"
                   ‖ I2OSP(len(container_id), 2) ‖ container_id
                   ‖ profile_word(2),  32 )                        -- KS-35

KEY_MODE 0 (per-atom, default):
    K_atom  = HKDF-Expand-SHA256( K_atomroot,
                  "nanotdf:v13:atom"
                ‖ I2OSP(len(atom_value_bytes), 1)
                ‖ atom_value_bytes,                   32 )        -- KS-36

KEY_MODE 1 (counter-partitioned):
    K_class = HKDF-Expand-SHA256( K_atomroot,
                  "nanotdf:v13:class"
                ‖ I2OSP(class_index, 4),              32 )        -- KS-36, ANG-36
```

`atom_value_bytes` is the atom's identifier bytes exactly as they appear on the
wire in the binary shapes: **4 bytes narrow** (`value`), **8 bytes wide**
(`KID ‖ IV`), big-endian. This is the definition of `atom_value` everywhere the
term appears, and it **closes SCOPE OQ8** (§16.14).

> **ANG-36 — `class_index` is the class ordinal, right-aligned.** It is the class
> field's integer **value**, **not** the identifier with the counter bits masked
> to zero:
>
> ```
> narrow:  class_index = identifier >> a        (a is the counter width, §8.6)
> wide:    class_index = KID
>
> Worked, ALLOC_MASK = 0 (a = 8), identifier 0x00000105:
>     class_index = 1        context bytes  00 00 00 01
>     NOT         = 0x100    context bytes  00 00 01 00
> ```
>
> An implementation MUST NOT pass the masked identifier, the full identifier, or
> the ordinal at any other width. The two readings derive different `K_class`
> values and therefore different ciphertext for every atom in the container;
> both round-trip perfectly within one implementation, which is why this is
> stated as a requirement and pinned by `angstrom/class-key-derivation`.

> **OF-16 / ANG-2b.** The angstrom profile word MUST be an input to
> `K_atomroot`'s exporter context, so that a modified profile word yields a
> different container key and every atom fails to open.

OF-16 is required, not optional, and it is free. Zero-authentication angstrom has
no tag: flipping the tag-length field from `1` (32-bit) to `0` (none) would
otherwise cause a reader to consume fewer bytes, skip the tag check entirely, and
return unauthenticated garbage with no error. It is also the only mode where the
policy binding is not a backstop *within an atom*. Because the word already
exists on the wire for another reason, folding it in adds no field and is
consistent with KS-8. The word is **also** covered by the binding tag (§5.2);
that is deliberate redundancy, and both are mandatory.

Because either mechanism alone makes a *flipped* word fail closed, **a tamper
vector cannot distinguish them**: an implementation that implements OF-16 and
omits the word from `BindingInput` passes every reject vector in Group H while
emitting container headers whose binding tag no conforming reader reproduces —
a hard interop break on every angstrom container. Conformance for PB-3's coverage
of the word is therefore proven only by pinning `binding_input_hex`
(`angstrom/binding-input-includes-profile-word`).

The `container_id` binding is a **confidentiality** property, not an integrity
one: a transplanted atom decrypts to garbage. That stops an attacker who wants
the atom to decrypt *elsewhere*; it does not stop one who wants it to fail, and
in zero-auth mode nothing announces that the garbage is garbage. §8.8 gates on
that.

> **ANG-29.** The container identity MUST be a digest of the container's stable
> **pre-signature** content, or a caller-supplied opaque container id. It MUST
> NOT be a digest of the signed artifact. (SCOPE CF10's ordering paradox: the
> identity must be fixed before atoms are written, but a PDF or JWS signature is
> applied afterwards.)
>
> **ANG-29a — `container_id` is a wire field.** It is an opaque octet string of
> **1..255 bytes**, chosen by the writer and carried **on the wire**, in the
> angstrom container header only, as a length-prefixed field immediately
> following the angstrom profile word:
>
> ```
>   off  width  field                                  present when
>   ---  -----  ------------------------------------   ----------------
>     7    1 B  container id length   1..255           profile = 0x30
>     8  var    container id          exactly that many bytes
> ```
>
> It lies inside `HeaderPrefixAndSections` (PB-3) and is therefore covered by the
> binding tag. A reader MUST use the received bytes **verbatim** (OF-12) and MUST
> NOT normalize, re-case, re-hash or truncate them. A declared length of `0` is
> `ErrAtomContainerMissing`; a declared length exceeding the bytes remaining is
> `ErrTruncated`.
>
> The exporter context of KS-35 length-prefixes the same value at two bytes
> (`I2OSP(len, 2)`), which is wider than the wire field's one byte. That is
> deliberate: the two-byte prefix is fixed by KS-35 and MUST NOT be narrowed to
> match the wire field, because the exporter context is a cryptographic input and
> the wire field is a parse aid.
>
> **ANG-29b.** *How* a writer chooses those bytes is a deployment concern with
> one normative constraint: the value MUST be fixed **before the first atom is
> sealed** and MUST NOT be a function of the signed artifact (ANG-29). Where a
> writer derives it from container content it MUST use `SHA-256(content)[0:16]`
> over a byte range the deployment documents; where a caller supplies it, the SDK
> MUST pass it through unaltered.

Without ANG-29a `container_id` is an input to `K_atomroot` — from which every
atom key in the container descends — that appears in no header field, in no
profile-word bit, and is derivable from nothing on the wire. A reader could not
reconstruct the exporter context and could not open a single atom written by
another implementation. This is the angstrom equivalent of not specifying the
salt, and it is why the field is carried rather than agreed out of band.

### 3.8 The object secret and the release boundary

**Definition.** The **object secret** is the HPKE `exporter_secret` (§3.5), `Nh`
bytes — 32 for suite 0. Holding it is exactly equivalent to being able to derive
every key of §3.6.1, and confers nothing else.

A reader that holds the recipient private key computes the object secret locally.
A reader that does not obtains it from a key-release service. The service's wire
encoding is **out of scope for this document** (deliverable G27), but the value
that crosses the boundary is a key-schedule question and is fixed here:

> **KS-30.** A key-release service releases the **object secret**
> (`exporter_secret`) and nothing lower in the schedule.
>
> **KS-31.** No coexisting key path may release the raw ECDH output `dh`, the KEM
> `shared_secret`, or the recipient private key.
>
> **KS-32.** The service MUST derive `info` from the object's own suite selector,
> never from a value supplied by the requester.

The choice of `exporter_secret` rather than `shared_secret` is what makes v13
cryptographically non-interoperable with any other format sharing the same KAS
key material (SCOPE G12). `shared_secret` is domain-separated by `kem_id` only;
the format identity `BTDFv13` enters at `info_hash`, inside the *schedule*.
Releasing `exporter_secret` therefore means **the format identity is bound by the
derivation the service itself performs**, so a released value cannot be replayed
into another format's derivation. Releasing `dh` or `shared_secret` would let an
attacker perform the derivation themselves, and domain-separated labels do not
help when the attacker does the deriving.

The cost is that the service must reconstruct `info` before it can run the
schedule. Under D3 that costs nothing: `info` is 13 constant bytes determined by
the suite selector the service already parses. This is a change of posture from
`PRIOR-ART.md` §3.1, which argued the service never needs `info` — that argument
was made when `info` contained policy bytes.

A service MAY instead release individual subkeys to narrow a caller's capability.
Doing so requires the service to know the label registry and to be updated
whenever it changes, which is why it is not the default. Whatever it releases,
KS-22 applies.

**Multi-recipient is not expressible.** Each agreement yields a different object
secret and therefore a different `K_payload`, so N recipients would require N
payload encryptions. Multiple key-access entries (§4.6) are **alternative release
paths to the SAME object secret** — the same recipient key held by several
services — not distinct recipients.

### 3.9 The browser half (normative)

WebCrypto has no HPKE, and will not have it on any timeline v13 can plan around.
The TypeScript client therefore implements RFC 9180 §4 `LabeledExtract` /
`LabeledExpand`, §4.1 DHKEM decap, §5.1 base-mode key schedule and §5.3 export
directly over WebCrypto's ECDH and HMAC-SHA256. This is **85 lines with zero
dependencies**, and it is **verified to reproduce Go 1.26 stdlib's exported
subkeys byte for byte** — 3 of 3 labels [M], `design/spikes/hpke-crossimpl/`.

> **KS-33.** An implementation MUST NOT use WebCrypto's one-shot HKDF
> (`deriveBits({name: "HKDF", …})`) to implement any part of this schedule. It
> **fuses Extract and Expand and never exposes the PRK** [M]. HPKE requires the
> PRK as a standalone value in three places — `eae_prk`, `secret`, and
> `exporter_secret`. There is no parameterization of WebCrypto's HKDF that
> recovers it.
>
> **KS-34.** Both `Extract` and `Expand` MUST be built directly on
> `crypto.subtle` HMAC-SHA256, per §3.5, with KS-17's empty-salt rule.

Three further measured constraints, recorded so an implementer does not
rediscover them:

- **WebCrypto rejects compressed EC point imports**, so §3.4.2's decompression is
  required in the browser regardless of the wire format. The 32-byte saving is
  therefore free on the TypeScript side — the code was always going to exist [M].
- **WebCrypto cannot import a raw private scalar.** The cross-implementation
  spike wraps it in a minimal PKCS#8 envelope purely because the test vector must
  carry the scalar [M]. A shipping browser client holds a non-extractable
  `CryptoKey` and MUST NOT need this path.
- **`deriveBits` over ECDH P-256 with a length of 256 returns the 32-byte
  x-coordinate**, which is precisely RFC 9180 §7.1.1's `SerializeSharedSecret`
  [S] and the `dh` value §3.5 requires. No post-processing.

The Go side uses `crypto/hpke` for the **recipient** path and MUST NOT
reimplement decap or the schedule there. The **sender** path is different, and
this is measured rather than assumed:

> **KS-37 — the Go sender path is hand-built, by necessity.** `crypto/hpke`'s
> entire sender surface is
> `NewSender(pk PublicKey, kdf KDF, aead AEAD, info []byte) (enc []byte, s *Sender, err error)`
> [M], `GOTOOLCHAIN=go1.26.0 go doc crypto/hpke`, 2026-08-02. There is **no**
> `io.Reader` parameter, **no** deterministic constructor, **no** exported
> `Encap` and **no** exported `DeriveKeyPair`: the ephemeral scalar is generated
> internally and is unreachable. A Go **writer** MUST therefore implement
> DHKEM(P-256) `Encap` and §3.5's schedule directly over `crypto/ecdh` and
> `crypto/hkdf`, taking the ephemeral scalar as an **explicit argument**. It MUST
> NOT reach the seam by mutating the process-global `crypto/rand.Reader`, which
> is neither public nor fenced (SCOPE G17), is unsafe under concurrency, and may
> be bypassed entirely by FIPS-mode DRBG paths.
>
> **KS-38.** An implementation whose sender is hand-built MUST assert, by the
> `ks-sender-recipient-agree` derive vector, that its hand-built sender and
> `crypto/hpke`'s recipient reach the **same** `exporter_secret` for a pinned
> scalar and a pinned recipient key. That vector is what preserves the
> two-independent-implementations property KS-9's rationale rests on; without it,
> the hand-built sender is a second implementation with nothing checking it.

The point of the arrangement is that the two halves are written from the RFC by
different means and must agree: the predecessor format's defects all came from
one implementation with nothing to disagree with it.

---

## 4. Sections — policy, metadata, key-access

All three sections share one framing. There is one layout to implement and one
table to validate against.

```
  off  width  field
  ---  -----  --------------------------------------------------
   +0    1 B  section descriptor  [7-4 disposition][3-0 encoding]
   +1    2 B  body length, big-endian, 0..65535
   +3  var    body
```

| section | present when | absent ⇒ |
|---|---|---|
| policy | **always** | — |
| metadata | binding config bit 3 | **zero bytes on the wire** |
| key-access | binding config bit 4 | **zero bytes on the wire** |

### 4.1 The disposition registry is disjoint across sections

This is the single most important rule in §4 and it exists to close a concrete
attack.

`BindingInput` (§5.2) contains the three sections as a **bare concatenation**.
Concatenation without a delimiter is not injective, and this bites in a
reachable way:

> An object has metadata **absent** and key-access **present**. An attacker
> clears the key-access presence bit and sets the metadata presence bit. Every
> byte after the configuration bytes is unchanged, so `"" ‖ KA ‖ ""` becomes
> `"" ‖ "" ‖ KA` — **byte-identical**. The key-access section is now parsed as
> metadata.

Under §5.2's binding input the two configuration bytes are themselves bound, so
this particular flip is caught by the MAC. **It is closed a second time, at the
parse layer, at zero wire cost**, because defence that depends on a single open
item (DEV-1) is not defence:

> **PB-6.** The three section disposition registries MUST be **disjoint**. No
> nibble value may be a registered disposition for more than one section. A
> reader MUST reject a section whose disposition nibble is not registered for
> that section's position, with `ErrUnsupportedDisposition`.

| disposition nibble | section | meaning |
|---:|---|---|
| `0x0` | — | **reserved; reject** |
| `0x1` | policy | embedded plaintext |
| `0x2` | policy | embedded sealed |
| `0x3` | policy | reference |
| `0x4` | metadata | embedded plaintext |
| `0x5` | metadata | embedded sealed |
| `0x6` | metadata | reference |
| `0x7` | key-access | embedded plaintext |
| `0x8` | key-access | embedded sealed |
| `0x9` | key-access | reference |
| `0xA`–`0xF` | — | **reserved; reject** |

A byte string that is a valid metadata section is therefore never a valid
key-access section, and the presence-bit swap above fails at parse before the MAC
is reached.

This corrects the superseded design, which shared one encoding enum across the
policy mode byte's low nibble and *both* optional sections' type bytes
(`impl/SPEC.md` §2.9 [V]). Under that registry the flip is live.

A **length-field rewrite is not a further hazard**: the length field is inside
`BindingInput`, so changing it changes the MAC input and the tag fails.

### 4.2 The encoding nibble

| value | encoding |
|---:|---|
| `0x0` | **reserved; MUST reject** |
| `0x1` | deterministic CBOR, **RFC 8949 §4.2.1** bytewise — **mandatory to implement** |
| `0x2` | reserved for OpenTDF policy JSON; MUST NOT appear on the wire |
| `0x3`–`0xF` | **reserved; MUST reject** |

> **OF-22 / PB-13.** Section encoding MUST be declared on the wire. A reader MUST
> NOT guess, sniff, or fall back, and MUST fail closed with
> `ErrUnsupportedEncoding` on any value it does not implement.

`0x0` is reserved rather than assigned to "opaque / application-defined". The
predecessor put v12 policy JSON at `0x0`, which made the most likely accident — a
zeroed descriptor byte — decode as a live encoding. There is exactly one live
encoding in v13 (NG-6: measured **+61 B per attribute** for JSON, against CBOR's
structural `1 + len(value)` per value, `8 + len(name) + len(value)` per
attribute and `5 + len(namespace) + attribute_bytes` per namespace, §6.6 [M]).
The comparison rests on the structural form rather than on three unpinned
integers, because a byte figure stated without fixed input strings is not a
property of the format.

### 4.3 Whole-octet validation

> **PB-12.** A reader MUST validate the **whole descriptor octet** against the
> registered set for that section's position, not each nibble independently.
> Nibble-wise validation admits unregistered combinations (SCOPE G9).

The registered descriptor octets are therefore exactly:

| section | plaintext | sealed | reference |
|---|---|---|---|
| policy | `0x11` | `0x21` | `0x31` |
| metadata | `0x41` | `0x51` | `0x61` |
| key-access | `0x71` | `0x81` | `0x91` |

Every other octet is reserved and MUST be rejected.

### 4.4 Sealed sections

A sealed section is encrypted with AES-256-GCM under its own labelled key. **See
OF-19b (§2.6.3) before sealing a key-access section.**

> **KS-24 / PB-14.** A sealed section is encrypted with AES-256-GCM under its own
> labelled key, with:
>
> | parameter | value |
> |---|---|
> | key | `K_policy` / `K_metadata` / `K_keyaccess` |
> | nonce | **12 B**: domain byte ‖ `0x00 × 11`. Domain `0x01` policy, `0x02` metadata, `0x03` key-access |
> | tag | **128 bits, always** |
> | AAD | the section's own **3 framing bytes**: descriptor octet ‖ big-endian u16 length |
> | body layout | `ciphertext ‖ tag`, in that order, with no separator and no length prefix. `len(ciphertext)` equals the plaintext length exactly; GCM is a stream cipher and there is no padding |
> | body length | `len(plaintext) + 16`, always |
>
> **KS-24a / PB-14a.** A sealed section body MUST be at least **17** bytes — one
> byte of ciphertext plus a 16-byte tag. A reader MUST check `body_length ≥ 17`
> **before** computing the ciphertext extent, and MUST reject a shorter body with
> `ErrTruncated` **without performing the subtraction**. A sealed section with an
> empty plaintext is not representable and MUST NOT be emitted; "explicitly
> empty" (OF-24) is available only in the plaintext dispositions `0x11` / `0x41` /
> `0x71`. Without this bound a reader computing `ciphertext_len = body_len − 16`
> on a sealed descriptor with `body_len = 0` underflows, which is exactly the
> class OF-11 exists to prevent.
>
> **KS-25 / PB-15.** Each section key encrypts **exactly one** plaintext in the
> lifetime of an object. A sealed section MUST NOT be re-encrypted under the same
> object secret. There is no revision counter, no second nonce, and no second
> key.
>
> **KS-26.** A writer API that offers in-place header rewrite MUST refuse, with
> `ErrSealedSectionImmutable`, to rewrite any section that is sealed in the
> object being modified. It MUST NOT silently re-encrypt.

**The nonce value is fixed only for vector reproducibility.** The key is used for
exactly one encryption, so any fixed value satisfies KS-23; that invariant, not
the nonce value, is what makes a fixed nonce safe. The domain byte is redundant
given per-section keys and is retained anyway because separation across keys does
not help *within* a key, and explicit per-domain nonce separation prevents the
nonce-reuse / zero-IV weakness seen in prior stream formats. Zero wire cost.

**The AAD is the 3 framing bytes**, which makes the sealed body
non-transplantable to a different disposition or a different length. The binding
independently covers the same three bytes; the redundancy is deliberate and both
are mandatory. Omitting the AAD in a port causes every object to fail loudly,
never to diverge silently. This is the **only** use of AAD anywhere in v13 —
frames pass none (SN-25), atoms pass none (ANG-24).

**The 128-bit tag is fixed** regardless of the payload profile's tag length and
regardless of the angstrom tag-length field. SP 800-38D §5.2.1.2 requires a
single fixed `t` per key [S]; each section key is a distinct key, so its `t` is
fixed independently at 128 bits and no profile reaches it. There is no
byte-budget argument for truncating a tag on a ~60 B section, and a 0-bit tag on
a sealed policy is not a trade anyone should be able to make by setting a header
bit.

#### 4.4.1 Sealed sections are immutable; cleartext sections are not

This is where D1's reclassification story and D2's sealing story meet, and
getting it wrong ships as nonce reuse, so it is spelled out.

- **A section carried in the clear can be rewritten freely.** Reclassification,
  declassification, adding an attribute, fixing an FQN — recompute
  `HMAC-SHA256(K_bind, …)` over the new bytes, under the same `K_bind`, from the
  same unchanged object secret. HMAC takes no nonce, so there is nothing to
  reuse. The payload is untouched. This is exactly the property D1 rejected
  key-schedule binding in order to preserve.
- **A sealed section cannot be rewritten in place.** Rewriting it means a second
  AES-256-GCM encryption under the same key and the same fixed nonce — the KS-23
  break, applied to the two policies an operator most wants to compare.

> **The trade is per object and it is decidable at seal time: policy
> confidentiality and cheap reclassification are mutually exclusive.** Seal the
> policy when the policy itself is sensitive and will not change. Carry it in the
> clear, or by reference, when it must remain rewritable. To reclassify an object
> whose policy is sealed, mint a new object — new agreement, new object secret,
> new payload encryption.

A generation counter in the exporter context would restore in-place
reclassification of sealed policies at zero wire cost. It is **not adopted in
v13**: it re-opens the closed label registry (KS-21), and the escape hatch —
dispositions `0x11` and `0x31` — is free. Recorded as considered and declined.

### 4.5 Length and absence

> **OF-23.** A section body MUST NOT exceed 65535 bytes. A writer
> whose encoded section exceeds that MUST fail creation with
> `ErrSectionTooLarge`; it MUST NOT truncate, split or silently switch to a
> reference.

> **OF-24.** An absent section and a present section with body length `0` are
> **different objects**. They differ in the presence bit, in the wire bytes, and
> therefore in the binding tag. An implementation MUST NOT treat them as
> equivalent, and MUST pick exactly one spelling to mean "no metadata" (absent)
> and one to mean "explicitly empty" (present, length 0).

OF-24 exists because absent-versus-explicit-empty is an unresolved
canonicalisation ambiguity in the shipping predecessor, where both spellings mean
the same thing but encode differently and the contract disagrees with the
implementation about enforcement [V]. In a format whose wire bytes are the
canonical cryptographic input, that ambiguity is the shape of bug that becomes a
fail-open.

### 4.6 Section bodies by kind

| section | plaintext body | sealed body | reference body |
|---|---|---|---|
| policy | deterministic CBOR policy, §6 | AES-256-GCM of it, §4.4 | **32 B** SHA-256 content address, §9.2 |
| metadata | deterministic CBOR map, application-defined keys | as above | 32 B content address |
| key-access | deterministic CBOR array of key-release entries | as above | 32 B content address |

> **PB-33.** A key-access section carries **alternative release paths to the same
> object secret**, never distinct recipients (§3.8). An implementation MUST NOT
> present multiple entries as multi-recipient support.

The key-access section's entry schema is deliberately **not** shaped like Binary
TDF's CBOR key-access object (NG-3): its 8-key `KeyAccessObject` registry, 3-key
wrapper and 6-key `KaoIdentity` measured **+206 B** over native wrap [M]. A v13
entry reuses the same three fields §2.6 already defines, rather than reinventing
them:

```cddl
KeyAccess = [ 1*8 KeyAccessEntry ]

KeyAccessEntry = {
  1: uint,        ; locator config octet, 0..255: [7-4 key-id class][3-0 scheme].
                  ;   scheme MUST be 0x0 (https) or 0x1 (reference); 0x2 (none)
                  ;   MUST be rejected — an entry cannot delegate back to itself
  2: bstr,        ; locator body, 1..255 bytes, subject to OF-18 verbatim
  ? 3: bstr       ; key identifier. Present iff the class nibble is non-zero,
                  ;   and then exactly the width that nibble names (OF-17).
                  ;   A zero-length key 3 MUST be rejected; absence is the only
                  ;   spelling of "no key identifier" (OF-24)
}
```

> **PB-35.** A key-access array MUST carry **1..8** entries. Zero entries, more
> than eight, a duplicate `(config, body, key-id)` triple, a key 3 whose width
> does not match its config octet's class nibble, or an unregistered key at
> either level is `ErrKeyAccessMalformed`. Entries are ordered by **writer
> preference**; the order is semantic and MUST NOT be sorted by normalization
> (PB-29a).

Stating the schema rather than describing it matters here for the same reason it
does in §6.1: `OF-24`'s absent-versus-empty doctrine makes "omit key 3" and "key
3 as an empty bstr" two live spellings of one entry, each producing a different
binding tag, and an empty array would satisfy the letter of OF-19 while naming no
authority at all.

---

## 5. The policy binding

```
  off  width  field
  ---  -----  ---------------------------------
   +0   16 B  binding tag
```

```
K_bind  = Export("nanotdf:v13:policy-binding", 32)
binding = HMAC-SHA256(K_bind, BindingInput)[0:16]
```

### 5.1 Why a keyed MAC, and why 16 bytes

There is exactly **one** policy-binding construction in v13. There is no ECDSA
alternative form, no algorithm enum in the header, and no negotiation. A live
algorithm selector inside the object is the JOSE `alg` structural error
(RED-TEAM R2) and is rejected on that ground.

> **PB-30.** Writer authentication (§10) is a different mechanism in a different
> field. It is not a policy binding and MUST NOT be substituted for one.

The rejected alternative — folding the policy into `info` — is analysed at
§3.3.1. It is rejected because it makes the policy immutable without
re-encrypting the payload (D1). Four consequences follow, and they are the reason
the construction is shaped this way:

1. **Reclassification is a header rewrite** (§4.4.1). Same secret, same `K_bind`,
   recomputed tag, payload untouched.
2. **Failures stay distinguishable.** `ErrPolicyBindingMismatch` is not
   `ErrIntegrity` and is not "decryption failed". An operator can be told *why*
   access was denied. Under a key-derivation binding every CBOR encoding drift,
   every reordered map, every case-spelled FQN collapses into one opaque
   key-derivation failure.
3. **Verify-before-decrypt is available.** A PEP that is entitled to the object
   checks the binding without touching the payload, and the check runs before any
   decryption (§5.4). It is **not** a keyless path (KS-22).
4. **It is the only integrity signal angstrom zero-auth has** (§8.8).

**Accepted cost, recorded rather than argued away.** Distinguishable errors are
an oracle. An attacker learns whether a forged binding passed, separately from
whether decryption worked. They still cannot *produce* a passing forgery without
`K_bind`, which requires the key agreement, so this is a distinguisher and not a
break. It is traded knowingly for operator diagnostics on every denial (D1).

**Why 16 bytes and not 8.** The predecessor's 8-byte tail was unkeyed, so
truncating it cost nothing that was not already free. This tag now gates the
entire security argument. Eight more bytes on a ~160 B object is ~5 % [D] for the
field everything else rests on, and it doubles as the key-commitment answer at
2⁻¹²⁸ (defect D12): a different wrapped key yields a different `K_bind` and
therefore a failing tag.

`PRIOR-ART.md` §3.3's proposal to make the binding length profile-selected — 8 B
in nano, 16 B in standard — is **superseded**. D1 fixes it at 16 bytes in every
mode and every profile. One length, no selector, nothing to downgrade.

> **PB-1.** The binding tag is `HMAC-SHA256(K_bind, BindingInput)` truncated to
> the **leftmost** 16 bytes, in every mode and every profile. The wire field is
> exactly 16 bytes with no length prefix and no algorithm byte.

The truncation is the leftmost / most-significant bytes, per SP 800-38D
§5.2.1.2's definition of a truncated tag [S].

> **Trap, stated because the predecessor is the exact opposite.** v12's binding
> was `SHA-256(policy_body)[24:32]` — the **last** 8 bytes, unkeyed, over the
> body only, excluding the mode byte and the length field (`impl/SPEC.md` §2.7
> [V]). All four properties are inverted in v13. A port that carries any of them
> forward produces objects no conforming reader opens.

> **PB-2.** `K_bind` MUST be `Export("nanotdf:v13:policy-binding", 32)`. The full
> 32 bytes are the HMAC key; the key MUST NOT be truncated before use, only the
> output. `K_bind` MUST NOT encrypt, MUST NOT be derived from any other subkey,
> and no other key may compute the binding. A MAC under the key AES-GCM is using
> is the construction defect D3 named and RED-TEAM R12 rejected.

### 5.2 The binding input

> **PB-3 / DEV-1.**
> ```
> BindingInput = HeaderPrefixAndSections
>              = bytes[0 .. end of the last present section]
> ```
> — that is, magic, both configuration bytes, the angstrom profile word when
> present, the entire KAS locator, and the policy, metadata and key-access
> sections each including its own descriptor octet and u16 length field. It ends
> immediately before the binding tag field. §2.1 property 4 guarantees the range
> is contiguous.

> **PB-4.** The MAC is computed over the bytes **as received** on the open path
> and **as emitted** on the seal path. A reader MUST NOT re-encode any part of
> the range and MAC the re-encoding, even when it believes the re-encoding is
> identical. This is COSE's bstr-wrap discipline (RFC 9052 §3 [S]) made
> structural: the range is already length-delimited, so the delimited byte range
> exists without a CBOR wrapper.

> **PB-5.** `BindingInput` MUST contain at least the header prefix and one policy
> section. A writer MUST fail closed rather than bind over incomplete state.

#### 5.2.1 DEV-1 — this extends D1's literal formula, deliberately

**D1 ratifies** `binding = HMAC-SHA256(K_bind, policy_raw ‖ metadata_raw ‖
key_access_raw)[0:16]`. This specification extends the input to
`HeaderPrefixAndSections`. **The deviation is one argument and zero wire bytes.**
It is taken, rather than deferred, for the following reasons, and it requires
owner ratification before the header freeze (§15, OPEN-1).

Under D1's literal input, these header bytes are covered by **no** tag: the KAS
locator config byte, its length byte, its body and its key identifier; the
payload config byte; the angstrom profile word. Their dispositions differ and
must not be conflated:

| field | under D1's literal input |
|---|---|
| magic + version | rejected at the probe — **self-protecting** |
| binding config bits 2–0 (suite) | different purpose statement ⇒ different keys — **self-protecting** |
| binding config bits 3, 4 (presence) | changes how the bound range parses ⇒ mismatch — **transitively bound**, and see §4.1 for the case where it is not |
| encapsulated key | changes `kem_context` ⇒ different shared secret — **self-protecting** |
| payload config (profile) | unregistered ⇒ rejected; registered ⇒ frames misparse ⇒ AEAD tag fails — **fails closed via the AEAD, not the binding** |
| angstrom profile word | **fails open in zero-auth angstrom** unless folded into the derivation (OF-16 makes it MUST) |
| **KAS locator** | **fails open.** Keys are unchanged, so the object still opens once the key is released; the effect is that a client's key request is redirected to an endpoint of the attacker's choosing. This is a measured fail-open in the predecessor [M] |

The locator row contradicts the format-defining goal **G5** — no steering bit may
flip without changing either the parse verdict or the derived keys — and in nano
mode it is one unauthenticated locator per **stream**, published once and trusted
by every reader of every frame.

Three resolutions were available and all three were on the table across the
specialist drafts:

1. **Extend the binding input** to `HeaderPrefixAndSections`. Zero bytes, one
   argument, covers the locator *and* the profile byte *and* the angstrom word
   *and* the presence bits directly rather than transitively. **Adopted.**
2. **Move the locator inside the key-access section** so D1's formula is
   satisfied literally. Costs a mandatory key-access section on every object
   (+3 B framing) and inverts §2.1 property 1 — the reader would have to walk a
   section list before it knows which authority to ask. **Rejected.**
3. **Fold the header prefix into `info`.** Forbidden by KS-7 for object-varying
   values, and it would make a KAS URL correction require re-encryption.
   **Rejected.**

DEV-1 does not disturb the reason the header fold was rejected in the first
place. That rejection (D1, D3) was about keeping the **policy** out of the
**key-derivation purpose statement**, so that reclassification stays a header
rewrite and never re-encrypts the payload. Extending the *binding tag's* input
changes nothing about that: reclassification still recomputes one MAC under an
unchanged `K_bind` from an unchanged secret, and the payload is still untouched.

**Reversion, if the owner declines DEV-1:** change one argument back to
`policy_raw ‖ metadata_raw ‖ key_access_raw`, keep §4.1's disjoint registries
(which are independently required), and enumerate the KAS locator and the payload
config byte as explicit G5 exemptions. The vector `binding-covers-locator` exists
under either disposition and simply inverts its verdict, so the property is
measured rather than assumed whichever ships.

#### 5.2.2 What the binding does not cover, and what covers it instead

| bytes | covered? | what covers them |
|---|---|---|
| header prefix, config bytes, angstrom word, locator, all three sections | **yes** | this section |
| the payload / frames / atoms | **no**, deliberately | the payload AEAD tag (§7, §8) |
| the encapsulated key | **no** | the KEM. DHKEM folds serialized `enc` into `kem_context` (RFC 9180 §4.1 [S]), so any modification fails closed (§3.4.3) |
| the writer signature | **no** | it is the outermost field and covers everything before it (§10.1) |

**Why the payload is deliberately outside.** Folding the payload into the binding
would destroy payload/header independence: a payload could no longer be re-minted
against an unchanged header, and re-minting is what makes reclassification and
collection re-sealing cheap (RED-TEAM R3 and R10). The payload's integrity is the
AEAD tag's job and only the AEAD tag's job.

### 5.3 Computing and verifying

> **PB-8 / OF-25.** The binding MUST be verified **before any plaintext is
> released** — payload, frames, atoms and embedded policy alike — and the
> comparison MUST be over **all 16 bytes with no data-dependent early exit**:
> accumulate the XOR of every byte pair and test the accumulator once. A reader
> MUST NOT compare a prefix and MUST NOT early-exit on the first differing byte.
> On platforms that expose a constant-time comparison primitive (Go:
> `crypto/subtle.ConstantTimeCompare`) an implementation MUST use it.
>
> JavaScript engines expose none and offer no timing guarantee. A browser
> implementation satisfies this requirement by the **accumulate-and-test form**,
> and the residual timing exposure is recorded in `MANIFEST.behavioural`
> (CONF-29) rather than claimed as constant time. A MUST that one of the two
> mandated implementations cannot meet or demonstrate is either dead text or a
> permanent conformance gap; the operative, checkable requirements are
> full-width comparison and no early exit, and those are what is required here.
> The same reading applies to ANG-25's atom-tag comparison.
>
> **PB-9.** A mismatch MUST return `ErrPolicyBindingMismatch`. It MUST NOT be
> collapsed into a generic integrity or decryption error, and it MUST NOT be
> retried under a different key.

**Cost.** One HMAC-SHA256 over a few hundred bytes, once per object, or once per
**collection header** in nano mode, or once per **container header** in angstrom.
Per-frame and per-atom cost is zero, which is what preserves G11's amortization.

> **SN-26.** A reader MUST verify the collection header's binding, obtaining
> `ErrPolicyBindingMismatch` or success, **before opening any frame**. A detached
> frame carries no policy and no binding; the policy is authenticated exactly
> once, at the header, for the whole collection.
>
> **SN-26b.** A reader that re-derives a collection's key after rotation MUST
> re-verify the new header's binding before opening any frame under it.
> Verification does not carry across an epoch.
>
> **SN-27.** An implementation MUST NOT provide an API that opens a frame given
> only `(K_payload, frame)` without an already-verified header in scope.

SN-27 is a real hazard specific to nano: the key is long-lived and per-frame
opening is the hot path, so an "open this frame fast" entry point is exactly what
a caller will reach for, and it is the one that skips the policy check.

Angstrom is **not** exempt. Its container header is an ordinary v13 header with a
policy section and a 16-byte binding tag, verified once before any atom is
opened. (`PRIOR-ART`-derived text claiming "angstrom has no header-level binding"
is wrong and is corrected here — §16.51.)

### 5.4 Validation order

The open path is normative in this order. An implementation MAY reorder steps
only where the reordering is unobservable and cannot advance a step past a check
that gates it.

1. **Parse.** Probe the magic (OF-3). Read the fixed preamble. Reject an
   unregistered profile (OF-14), a reserved bit (OF-32), an unimplemented suite
   **by name** (KS-2). Walk the locator and the sections, rejecting unregistered
   dispositions and encodings. Capture `HeaderPrefixAndSections` as a raw byte
   slice. Reject trailing data (OF-5). **No key material is touched.**
2. **Writer signature.** If `HAS_WRITER_SIGNATURE` is set, verify it **now**,
   before any key material is touched. Resolve the signer key (class `0x00`:
   bundle dictionary key 3, subject to OF-37b; class `0x01`: the inline point,
   validated per KS-11), then verify `ECDSA-P256-SHA256` over
   `bytes[0 .. offset(signer class) − 1]`. A failure is `ErrSignatureInvalid`,
   stage `parse`, and releases nothing. A signer key that cannot be resolved is
   `ErrUnresolvedReference`.
3. **Validate plaintext policy encoding.** If the policy disposition is `0x11`,
   run §6.5's determinism pass and §6.4's normalized-form check on the policy
   body **now, before any key material is touched** (G10). Rejecting
   non-deterministic bytes here stops a semantically equivalent but reordered
   policy from ever reaching an entitlement decision, and keeps the check
   available to a keyless `Inspect`.
4. **Recover the object secret** (§3) and derive the subkeys.
5. **Verify the policy binding** (§5.3). On mismatch return
   `ErrPolicyBindingMismatch` and release nothing.
6. **Sealed policy.** If the disposition is `0x21`, decrypt the body (§4.4), then
   run §6.5 and §6.4 on the **decrypted** CBOR. The binding covers the
   ciphertext, not the CBOR inside it, so a writer can seal non-deterministic
   CBOR and pass the binding. **This second validation is not optional and it is
   the step implementers skip.**
7. **Reference policy.** If the disposition is `0x31`, resolve it offline, verify
   the content address (§9.2), then run §6.5 and §6.4 on the resolved bytes.
8. **Decrypt the payload** (§7) or the atoms (§8).

Steps 1, 2, 3 and 5 all precede any plaintext release. Steps 1, 2 and 3 precede
any use of key material, which is what makes them safe to run in a keyless
`Inspect`.

> **OF-39.** A reader MUST verify a writer signature **whenever the field is
> present**. It MUST NOT parse the field and disregard it, and it MUST NOT treat
> an unverifiable signature as equivalent to an absent one.
> `HAS_WRITER_SIGNATURE` set with a signature that does not verify is
> `ErrSignatureInvalid` in every context, including contexts where OF-38 makes
> the field optional.

Without OF-39 and step 2, a reader that parses the signature field, ignores it,
and reports `Authenticated: false` for everything is conformant under the letter
of every other requirement here — and that reader makes OF-29's entire control
vacuous, because the ingest path it protects would then accept any object
carrying 67 or 98 bytes of arbitrary trailing data. `ErrSignatureInvalid` was
registered in §13.1 with no requirement that raised it.

**Seal order** is the mirror image, and it is normative because getting it wrong
produces a binding over bytes that are not the bytes emitted:

1. Normalize and encode the policy (§6.4, §6.3).
2. Seal any section whose disposition is sealed (§4.4).
3. Serialize the header prefix and each section **completely**, including
   descriptor octets and length fields, and retain those exact byte strings.
4. Compute the binding over the retained bytes (§5.3).
5. Emit. The bytes emitted MUST be byte-identical to the bytes bound in step 4.

### 5.5 Reclassification

Because the policy is not in the purpose statement, changing it is a header
rewrite:

1. Recover the object secret (the same operation as opening).
2. Re-derive `K_bind`. It is **unchanged**: the HPKE context depends on `enc`,
   `pkR` and a purpose statement made only of the format name and the suite ids,
   none of which the rewrite touches.
3. Encode the new policy. If the disposition is **sealed**, §4.4.1 forbids
   re-sealing in place — mint a new object or use disposition `0x11`/`0x31`.
4. Recompute the binding over the new `BindingInput`.
5. Emit the new header. **The payload is byte-identical and is not touched.**

**Stated honestly: reclassification is not a public operation, and the binding
attests no authorship.** It requires the object secret, which requires the key
agreement — the same material required to decrypt. An actor who can reclassify
can already read the content.

What follows from that, and MUST be stated wherever the binding is described as
policy integrity: **the binding proves only that *some* holder of the object
secret wrote this policy.** Every entitled recipient, and the key-release service
that hands out `exporter_secret` (KS-30), can rewrite a cleartext policy —
declassify it, strip an attribute, retarget it — recompute one HMAC under the
unchanged `K_bind`, leave the payload byte-identical (step 5 above), and have
every other reader in the deployment accept the result as bound. This is the same
fact KS-22 records for verification capability, seen from the writer side.

The binding is therefore an integrity mechanism against parties **outside** the
key agreement, and nothing more. Where policy authorship must be attributable to
a named party — untrusted ingest (OF-29), and any PEP that persists a policy read
out of a client-supplied object — the **writer signature of §10 is the only
mechanism in v13 that provides it**, and PB-30 forbids substituting one for the
other.

---

## 6. Policy encoding

### 6.1 The CBOR policy structure

```cddl
Policy = {
  1: [ 1*64 Namespace ]                 ; namespaces
}

Namespace = {
  1: tstr,                              ; namespace authority, e.g. "defense.local"
  2: [ 1*64 Attribute ]                 ; attributes
}

Attribute = {
  1: tstr,                              ; attribute name
  2: [ 1*256 tstr ],                    ; the values this object is tagged with
  3: rule,                              ; MANDATORY
  ? 4: [ 2*256 tstr ]                   ; ranked value list; MANDATORY iff rule = 3,
                                        ; MUST be absent otherwise
}

rule = 1 / 2 / 3                        ; 1 = ALL_OF, 2 = ANY_OF, 3 = HIERARCHY
```

Integer map keys, no string keys anywhere. All keys are unsigned and in the range
1–4, so every key encodes to a single octet.

**The tree, not a flat FQN list.** `PRIOR-ART.md` §6.4 measured "flat name/value
pairs, single values inlined" at 75 B against 91 B for the int-keyed tree [R] and
recommends the flattening. The tree is adopted, because SCOPE G10 carries the
MUST and the falsifiable test, and because SCOPE CF13 independently resolves in
its favour: the tree is *pure compression* and wins as soon as there are two
values under one attribute (+3 B per value against +48 B per namespace, measured
[M]). The FQN string form is **derived** from the tree, never stored (§6.2.3).

#### 6.1.1 The rule byte

The rule enum reuses the platform's numbering verbatim — `UNSPECIFIED = 0`,
`ALL_OF = 1`, `ANY_OF = 2`, `HIERARCHY = 3` — verified from source [V],
`platform/protocol/go/policy/objects.pb.go:28-31`. Reuse where it costs nothing
is the standing posture (D0.3).

> **PB-17.** Key 3 is **mandatory**. There is no `omitempty`. Value `0`
> (`UNSPECIFIED`) MUST be rejected with `ErrUnsupportedAttributeRule`, as MUST
> any value outside 1–3.

**Why mandatory and not optional.** Without it, an offline reader cannot evaluate
a v13 policy no matter how well it is encoded. This is not hypothetical: our own
production reader makes a network call before it can decide anything —
`dsp-binary-tdf`'s `policy.Policy` carries no rule field [V], and `pg-proxy`'s
`AttrRuleCache.RuleForValueFQN` errors with *"attribute rule not cached …
WarmForFQNs must be called before RuleForValueFQN"* [V],
`pg-proxy/src/internal/tdf/attrrules.go:118`. An optional field whose absence
silently degrades an access decision is the same defect wearing a nicer hat.

**Cost: exactly +2 bytes per attribute** — one key octet `0x03`, one value octet.
Measured [M]: the CIP-1 policy encodes to 49 B with the rule and 47 B without.

> **PB-34.** The rule field is carried so that a caller's PDP need not fetch it.
> It is **not authoritative** and the codec MUST NOT evaluate entitlement from it
> (NG-13, CF13). The reader enforces integrity; the caller gates release.
>
> **Do not write that v13 supports offline policy *evaluation*** until an
> end-to-end offline PDP path ships and is exercised. Offline *unwrap* is a
> different claim and does not depend on this field.

#### 6.1.2 HIERARCHY, and the only array whose order is semantic

A HIERARCHY comparison needs the attribute definition's **ranked value list**,
not just the values the object carries: deciding whether an entity holding
`confidential` clears an object tagged `secret` requires knowing the rank of both
inside `[topsecret, secret, confidential, unclassified]`.

> **PB-18.** Key 4 is **mandatory when key 3 = 3** and MUST be absent otherwise.
> A rule-3 attribute without key 4 MUST be rejected with `ErrPolicyMalformed`; a
> reader MUST NOT fall back to treating it as ALL_OF. Every entry of key 2 MUST
> appear in key 4. Key 4's entries MUST be unique.
>
> **PB-19.** **Key 4's array order is rank order, index 0 = highest rank**, and
> it MUST NOT be sorted or reordered by normalization (§6.4) or by the
> canonical-form check (§6.5). Key 2 **is** sorted ascending, even under
> HIERARCHY, because ranks come from key 4 and key 2's order carries nothing.

Verified from source [V]: OpenTDF's PDP seeds `highestDVIndex := len(order) - 1`
and takes a *lower* index as a higher rank
(`platform/service/internal/access/pdp.go:392-420`), and its tests build
`[]string{"high", "medium", "low"}` (`pdp_test.go:447`). A "normalize = sort
everything" implementation silently inverts classification rankings; that is the
defect PB-19 exists to prevent.

**Cost, measured [M]:** structurally `2 + Σ(1 + len(vᵢ))` bytes. For
`[topsecret, secret, confidential, unclassified]` that is **+45 B**, taking the
CIP-1 policy from 49 B to 94 B. `PRIOR-ART.md` §6.4 estimated ~+36 B [R]; the
measured figure is higher because real classification strings are longer than the
estimate assumed. A deployment that cannot afford 45 bytes uses ALL_OF or ANY_OF;
it does not get a cheaper HIERARCHY.

### 6.2 Policy strings

> **PB-20.** Namespace authorities MUST match `[a-z0-9.-]{1,253}`. Attribute
> names and values MUST match `[a-z0-9._-]{1,255}`. A writer MUST emit only these
> bytes. A reader MUST reject any policy string containing any other byte, with
> `ErrPolicyStringCharset`.

This **closes register entry U11**. OpenTDF declares attribute FQNs
case-**in**sensitive while `dsp-binary-tdf`'s `Normalize`/`ParseFQN` compare
bytewise [V]. Under deterministic CBOR with a binding over raw wire bytes,
`SECRET` and `secret` are two different policies with two different bindings and
two different access outcomes. The two obvious fixes were to fold case and
normalize Unicode at ingest, or to declare FQNs case-sensitive and document the
divergence. v13 takes a third option that makes the divergence **unrepresentable
rather than merely forbidden**, without a Unicode dependency:

- The permitted set is ASCII-only, so case folding is a byte operation with no
  Unicode case tables.
- ASCII is already NFC, so no Unicode normalization library is needed in any
  decoder in any language. That is exactly the cost that disqualified dCBOR
  (`PRIOR-ART.md` §7); the policy schema must not reintroduce it.
- `/` is excluded, so no policy string can forge an FQN delimiter.

**Consequences, on the record:** non-ASCII attribute values are unrepresentable,
and deployments with values containing spaces, `+` or non-ASCII characters are
unserved. **SCOPE G1's pinned CIP-1 input must be re-declared in lowercase** —
`…/value/SECRET` becomes `…/value/secret` — or the size gate will assert against
a policy no conforming writer can emit (§15, OPEN-3).

#### 6.2.1 Bounds

| bound | value | error |
|---|---|---|
| policy section body | ≤ 65535 B (the length field) | `ErrPolicyMalformed` |
| namespaces per policy | 1..64 | `ErrPolicyMalformed` |
| attributes per namespace | 1..64 | `ErrPolicyMalformed` |
| values per attribute (key 2) | 1..256 | `ErrPolicyMalformed` |
| ranked values (key 4) | 2..256 | `ErrPolicyMalformed` |
| CBOR nesting depth | ≤ 32 | `ErrPolicyMalformed` |
| array elements / map pairs | ≤ 4096 each | `ErrPolicyMalformed` |

> **PB-21.** A policy with zero namespaces, zero attributes or zero values MUST
> be rejected as malformed, **not** treated as "public". A caller MUST NOT be
> able to read "no attributes, therefore unrestricted" out of a v13 object (G4).

#### 6.2.2 Unknown fields

> **PB-22.** An unrecognized integer key at any level of the policy structure
> MUST be rejected with `ErrUnknownPolicyField`.

This is CWT's §7.2 step 4 posture — *"only parameters and values whose syntax and
semantics are both understood"* (RFC 8392 [S]) — for a security-bearing
structure. The Go spelling is `ExtraDecErrorUnknownField`, already present in
this tree [V].

**Reserved so it does not cost a v14:** integer keys `24`, `25` and `26` at the
`Policy` level are reserved for `exp` / `nbf` / `iat` with CWT's semantics (RFC
8392 §4 [S]). They are reserved, not defined; a reader MUST reject them today.
They are deliberately placed **above 23** so that any future v13.x policy
carrying a time bound lands in the §4.2.1-versus-§4.2.3 divergent region and is
caught by an existing encoder, rather than shipping into it unnoticed (§6.3).

#### 6.2.3 FQN derivation

The FQN string form `https://<namespace>/attr/<attribute>/value/<value>` is
**derived** from the tree, never stored. `FQNs()` returns them in canonical
order: namespace, then attribute, then value, each ascending.

### 6.3 CBOR determinism

> **PB-23.** All CBOR in a v13 object MUST be encoded per **RFC 8949 §4.2.1,
> "Core Deterministic Encoding Requirements", with map keys sorted in bytewise
> lexicographic order of their encoded form**. The Go spelling is
> `cbor.CoreDetEncOptions()`.
>
> **The unqualified word "canonical" MUST NOT appear in v13 specification text,
> API documentation, error strings, or code comments describing an encoding.**

That prohibition is not style policing. Two different orderings are both
routinely called "canonical", they produce different bytes, and the binding is
computed over those bytes.

Measured [M], `fxamacker/cbor` v2.9.2, 2026-08-02:

```
{24:"a", -1:"b"}
  CoreDetEncOptions()   §4.2.1 bytewise      a2 1818 6161 20 6162
  CanonicalEncOptions() §4.2.3 length-first  a2 20 6162 1818 6161
                                             ^^ different bytes, same map
```

Three of three divergent cases, all measured [M]:

| map | `CoreDetEncOptions` (§4.2.1) | `CanonicalEncOptions` (§4.2.3) |
|---|---|---|
| `{24:"a", -1:"b"}` | `a218186161206162` | `a220616218186161` |
| `{1:…, -1:…, 24:…, -2:…}` | `a401616118186163206162216164` | `a401616120616221616418186163` |
| `{"":"a", 24:"b"}` | `a218186162606161` | `a260616118186162` |

And two of two control cases that **do not** diverge, also measured [M]:

```
{10:…, 200:…, 1000:…}   identical
{"z":…, "aaa":…}        identical
```

**Divergence requires a key that is shorter but bytewise greater**, which needs
mixed sign or mixed major type. Within one major type the CBOR head byte already
encodes the length class, so shorter encodings are always numerically smaller and
the two orderings agree. That is why nobody caught it: the shipping registry uses
integer keys 1–8 with no negatives [V], entirely inside the region where the two
agree.

Three consequences, and they are why this is normative rather than advisory:

1. **v13's policy schema is safe only by accident.** Keys 1–4, all positive, all
   single-octet. The first key ≥ 24, or the first negative label, breaks it —
   which is why §6.2.2 reserves the CWT time-bound keys at 24–26.
2. **COSE labels are negative-heavy by convention** (`-1` = crv, `-2` = x). Any
   COSE-shaped extension lands directly in the divergent region.
3. **The binding is computed over these bytes.** A port that picks the wrong
   "canonical" mints objects every conforming reader rejects — while passing
   every vector that lacks such a key. That is defect D10's exact shape.

#### 6.3.1 Additionally forbidden

| construct | disposition |
|---|---|
| indefinite-length strings, arrays, maps | reject, `ErrUnsupportedCBORItem` |
| tags (major type 6) | reject, `ErrUnsupportedCBORItem` |
| floats and simple values (major type 7), including `true`/`false`/`null` | reject, `ErrUnsupportedCBORItem` |
| additional-information values 28, 29, 30 | reject, `ErrUnsupportedCBORItem` |
| non-shortest-form argument encodings | reject, `ErrNonDeterministicCBOR` |
| duplicate map keys | reject, `ErrDuplicateMapKey` |
| CBOR stringref (tags 25/256), Packed CBOR, CRI | reject — all are tags, all rejected on measured size grounds |

> **PB-24 / CONF-26 / CONF-27.** Rejecting major type 7 outright, rather than
> allowing `null`, removes a second spelling of "absent" from every structure.
> Absence is expressed by omitting the key, and only by omitting the key. Floats
> additionally destroy numeric type round-tripping for attribute values and would
> require a second shortest-form encoder rule with no compensating use case.

### 6.4 Normalization — the canonical *form*, distinct from the canonical *encoding*

Determinism (§6.3) fixes how a given structure is encoded. Normalization fixes
which structure a given policy is. Both are mandatory, they are different checks,
and they have different errors.

**Before encoding, a writer MUST:**

1. Fold every namespace, attribute name and value to lowercase ASCII, then
   validate against §6.2's character set.
2. Deduplicate namespaces by name, attributes by name within a namespace, and
   values within an attribute. For key 4 deduplication MUST preserve the
   **first** occurrence and MUST NOT reorder.
3. Sort the namespace array ascending by name; the attribute array ascending by
   name; the key-2 value array ascending. All comparisons are bytewise on the
   UTF-8 bytes, which for §6.2's character set is plain ASCII ordering.
   **Key 4 is not sorted.**
4. Reject any empty name or value.

> **PB-29.** On receipt a reader MUST verify the policy is already in normalized
> form. Because PB-26 has already established that the received bytes are their
> own §4.2.1 encoding, this reduces to four **structural** checks over the
> decoded model, and a reader MUST be able to perform them **without
> re-encoding**:
>
> 1. every namespace, attribute name and value is lowercase and within §6.2's
>    charset;
> 2. the namespace array, the attribute array within each namespace, and each
>    key-2 value array are **strictly** ascending bytewise — strictness is what
>    proves deduplication;
> 3. key 4 is **not** required to be ordered and MUST NOT be checked for order,
>    only for uniqueness and for containment of key 2 (PB-18, PB-19);
> 4. no name or value is empty.
>
> A mismatch is `ErrPolicyBindingMismatch`. Re-normalizing and re-encoding with a
> §4.2.1 encoder is a **permitted alternative implementation**, not a
> requirement: a reader-only implementation MUST NOT be obliged to ship an
> encoder.

The error choice is deliberate. A policy whose own encoding differs from its
normalized form could otherwise pass a binding computed over normalized bytes
while carrying tampered wire bytes; treating it as a binding failure names what
actually went wrong.

The structural formulation is deliberate for a different reason. An unconditional
re-encode obligation applies to `core-r`, so a reader-only implementation — which
is what the shipping browser client is — would carry a full §4.2.1 encoder purely
to validate. That is the tax SCOPE CF9 explicitly removed by letting canonical
form be validated during the single decode pass. PB-26 has already proven every
*encoding* property; PB-29 adds only *form* properties, and every one of them is
decidable over the decoded model.

### 6.5 Validating that received CBOR is its own deterministic encoding

> **PB-25.** A reader MUST run an explicit determinism check over the received
> bytes and MUST NOT rely on decoder strictness options to provide it.

Measured [M], `fxamacker/cbor` v2.9.2 with the strictest available decode options
— `DupMapKey: DupMapKeyEnforcedAPF`, `IndefLength: IndefLengthForbidden`,
`ExtraReturnErrors: ExtraDecErrorUnknownField`, `UTF8: UTF8RejectInvalid`,
`MaxNestedLevels: 32`, `MaxArrayElements: 4096`, `MaxMapPairs: 4096`:

| input | hex | strict decoder | re-encode differs? |
|---|---|---|---|
| map keys out of §4.2.1 order `{2:"b",1:"a"}` | `a2026162016161` | **ACCEPTED** | yes |
| non-shortest key head `{1:"a"}` with `1` as `1801` | `a118016161` | **ACCEPTED** | yes |
| non-shortest array head `[1]` as `9801 01` | `980101` | **ACCEPTED** | yes |
| §4.2.3 length-first order `{-1:"b",24:"a"}` | `a220616218186161` | **ACCEPTED** | yes |
| conforming `{1:"a",2:"b"}` | `a2016161026162` | accepted | no |

**The strict decoder accepted all four non-deterministic encodings.** Decoder
strictness and encoding determinism are different things.

#### 6.5.1 The normative check

> **PB-26.** A reader MUST validate the received byte string `B` by a single
> left-to-right pass, before schema decoding:
>
> 1. **One item, fully consumed.** Parse exactly one top-level data item at
>    offset 0. If it does not consume all of `B`, reject with `ErrTrailingData`.
> 2. **Head byte.** For each item let `mt = b >> 5`, `ai = b & 0x1F`.
>    `mt ∈ {6,7}` → `ErrUnsupportedCBORItem`. `ai ∈ {28,29,30}` →
>    `ErrUnsupportedCBORItem`. `ai == 31` → `ErrUnsupportedCBORItem`, for every
>    major type.
> 3. **Shortest form.** With `arg` the item's argument (value for `mt` 0 and 1,
>    length for `mt` 2, 3, 4, 5):
>    `ai ≤ 23` requires `arg == ai`; `ai == 24` requires `arg ≥ 24`;
>    `ai == 25` requires `arg ≥ 256`; `ai == 26` requires `arg ≥ 65536`;
>    `ai == 27` requires `arg ≥ 4294967296`. Any violation is
>    `ErrNonDeterministicCBOR`.
> 4. **Map key ordering.** For a map with `n` pairs, let `k_i` be the complete
>    encoded bytes of the `i`-th key item. For every `i` in `[0, n-1)`, `k_i`
>    MUST be **strictly** less than `k_{i+1}` under bytewise lexicographic
>    comparison of unsigned octets, where a proper prefix compares less (RFC 8949
>    §4.2.1 [S]). A violation is `ErrNonDeterministicCBOR`; equality specifically
>    is `ErrDuplicateMapKey`.
> 5. **Text strings.** `mt == 3` bodies MUST be valid UTF-8 per RFC 3629 [S] — no
>    overlong encodings, no surrogate code points. Policy strings are further
>    restricted by §6.2.
> 6. **Bounds.** §6.2.1's limits. A violation is `ErrPolicyMalformed`.
>
> **PB-27.** Comparison in step 4 is over the **encoded key bytes**, never over
> decoded values. `24` encodes to `1818` and `-1` encodes to `20`, so `24` sorts
> first; a reader that compares decoded integers gets the opposite answer.

#### 6.5.2 The re-encode method

Decoding into a generic value, re-encoding with the §4.2.1 deterministic encoder,
and comparing bytes is a **permitted implementation** of PB-26, measured to catch
all four hazard classes above [M].

> **PB-28.** It is permitted only when all of the following hold: tags and major
> type 7 are rejected before the round trip (step 2 still runs); the generic
> value model distinguishes integer keys from text-string keys and byte strings
> from text strings; and the model preserves map key *type*, not just key
> *value*. A reader that cannot satisfy those preconditions MUST implement the
> structural pass. Either way the error vocabulary is the same.

A lossy generic model normalizes away the very difference the comparison is meant
to detect, so the check would pass vacuously.

#### 6.5.3 Where the check runs

PB-26 runs over **every** CBOR body in a v13 object — policy, metadata and
key-access alike — at the point that body first becomes available in plaintext.
Scoping it to the policy alone would leave the bundle dictionary unvalidated, and
the dictionary is where PB-16's content addresses live: a bundle whose dictionary
encoding is not itself validated can carry values whose addresses were computed
over a different encoding than the one shipped.

| section | disposition | when |
|---|---|---|
| any | plaintext (`0x11` / `0x41` / `0x71`) | at parse, **before any key material is touched** (§5.4 step 3) |
| any | sealed (`0x21` / `0x51` / `0x81`) | on the decrypted plaintext, after binding verification and decryption (step 6) |
| any | reference (`0x31` / `0x61` / `0x91`) | on the resolved bytes, after the content address verifies (step 7) |

> **PB-26a.** PB-26 steps 1–5 apply unchanged to all three sections. Step 6's
> bounds are per section: for policy, §6.2.1; for metadata and key-access, the
> generic limits alone — nesting depth ≤ 32, array elements ≤ 4096, map pairs
> ≤ 4096 — with `ErrPolicyMalformed` on violation, and additionally PB-35 for a
> key-access array.
>
> **PB-26b.** PB-22's unknown-key rejection applies to the **policy** section,
> to the bundle dictionary (§9.3), to a key-access entry (§4.6) and to the bare
> descriptor (§11.3.1.1), each against its own registered key set. It does **not**
> apply to an application-defined metadata map, whose keys are opaque to this
> specification; a reader MUST NOT reject a metadata key it does not recognise,
> and MUST NOT interpret one.
>
> **PB-29a.** Normalization (§6.4) is a property of the **policy structure only**.
> There is no normalized form for metadata or key-access, and a reader MUST NOT
> re-order, deduplicate or otherwise rewrite them. Key-access entry order is
> semantic (PB-35).

### 6.6 Policy sizes

All figures [M], `fxamacker/cbor` v2.9.2, `CoreDetEncOptions()`. Input strings are
pinned, because a byte bound stated without fixed input strings is not a property
of the format.

**CIP-1 policy** — one namespace `defense.local`, one attribute `classification`,
one value `secret`, rule `ALL_OF`:

```
49 bytes

a1                                        map(1)
   01                                       key 1
   81                                       array(1)
      a2                                      map(2)
         01 6d 646566656e73652e6c6f63616c       1: "defense.local"
         02 81                                  2: array(1)
            a3                                    map(3)
               01 6e 636c617373696669636174696f6e   1: "classification"
               02 81 66 736563726574                2: ["secret"]
               03 01                                3: ALL_OF
```

| policy | bytes | note |
|---|---:|---|
| CIP-1, rule present | **49** | the shipping shape |
| CIP-1, rule omitted | 47 | not a legal v13 policy; shown to price the rule |
| CIP-1 as HIERARCHY with a 4-value ranked list | **94** | `+45` for key 4 |
| 3 attributes under `demo.opentdf.io`: `classification`/`secret`/ALL_OF, `handling`/`nofn`/ANY_OF, `origin`/`usa`/ANY_OF | **88** | `3 + 5 + 15 + 3·8 + 41 = 88` [D]; no rule-3 attribute, and a HIERARCHY member would add ≥ 47 B (PB-18) |

**Structural marginal cost** — input-independent, and the form G10 asks for:

| adding | cost, bytes |
|---|---|
| one more value under an existing attribute | `1 + len(value)` |
| one more attribute (name, one value, rule) | `8 + len(name) + len(value)` |
| one more namespace (with one attribute, one value) | `5 + len(namespace) + attribute_bytes` |
| the HIERARCHY ranked list, `n` values | `2 + Σ(1 + len(vᵢ))` |

Verified against the sweep [M]: shape A 45→48→54→66 B at 1/2/4/8 values (`+3`
with 2-char values ✓); shape B 33→45→69→117 B at 1/2/4/8 attributes (`+12` with
2-char names and values ✓); shape C 28→53→103→203 B at 1/2/4/8 namespaces (`+25`
with 8-char namespaces ✓). Add one byte to any row when an array crosses 23
elements (the head grows from 1 to 2 bytes) and again at 255.

> Do not compare these against `PRIOR-ART.md` §6.4's 91 B / 75 B figures. The
> input strings differ, the rule field is present here and absent there, and the
> values are lowercased here. Stating it as a comparison is exactly the error
> G10 was rewritten to prevent.

---

## 7. Standard mode and nano mode — payload framing

Standard mode and nano mode are one wire format with two delivery shapes. They
share one header, one parser, one key schedule, one policy encoding and one
binding construction (G9). They differ in exactly one thing: whether the header
travels with the payload or is published once and reused.

```
standard object   =  header ‖ length ‖ ciphertext ‖ tag
collection header =  header ‖ (nothing)
detached frame    =  length ‖ IV ‖ ciphertext ‖ tag
```

### 7.1 What was deleted

The predecessor's third shape — "collection item", every frame carrying a full
duplicate header — is **deleted**. Its use case is expressed as standard mode
with a reference locator and a policy reference resolved from a bundle (§9), the
PEP profile. There is no configuration in which a duplicated header wins.

### 7.2 The framing

#### 7.2.1 Nano frame

| offset | width | field | notes |
|---|---|---|---|
| `0` | `L` | `length` | big-endian unsigned; counts `IV ‖ ciphertext ‖ tag` |
| `L` | `W` | `IV` | big-endian unsigned frame counter |
| `L + W` | `n` | `ciphertext` | `n = length − W − T`; MAY be zero |
| `L + W + n` | `T` | `tag` | AES-256-GCM authentication tag |

#### 7.2.2 Standard payload

| offset | width | field | notes |
|---|---|---|---|
| `0` | `L` | `length` | big-endian unsigned; counts `ciphertext ‖ tag` |
| `L` | `n` | `ciphertext` | `n = length − T`; MAY be zero |
| `L + n` | `T` | `tag` | AES-256-GCM authentication tag |

`L`, `W` and `T` are fixed by the profile (§2.4.1). They are never encoded in the
frame and never negotiated per frame or per payload.

> **SN-3.** The length field counts what follows it and nothing else. It does not
> include its own `L` bytes.
>
> **SN-4.** A reader MUST reject with `ErrFraming` any frame or payload where
> `length < W + T` (nano) or `length < T` (standard), where `length` exceeds the
> bytes remaining in the input, or where `length` exceeds the implementation's
> configured maximum accepted size.
>
> **SN-5.** That maximum MUST exist and MUST be enforced **before** any
> allocation proportional to `length` (K20). It SHOULD default to no more than
> 2²⁴ bytes.
>
> **SN-6.** A zero-length payload is legal and MUST round-trip: `n = 0`,
> `length = W + T` (nano) or `length = T` (standard). Overhead is unchanged.

> **SN-9 / OF-5.** Framing is unauthenticated; content is not. The `length` field
> lies outside the AEAD tag. A tampered `length` cannot cause a forged plaintext
> to be accepted — the reader then feeds the wrong byte range to GCM and the tag
> fails at 2⁻⁹⁶ or 2⁻¹²⁸ — but it does desynchronise the framing of every
> subsequent frame in a stream. A reader MUST report a framing failure as
> `ErrFraming`, distinct from `ErrIntegrity`, and MUST NOT attempt
> resynchronisation by scanning. Recovery from a desynchronised stream is the
> transport's problem, not the format's.
>
> **SN-10.** A reader MUST NOT return, emit or buffer out any byte of a frame's
> or payload's plaintext before its tag has verified. This is per frame, not per
> object: nano is v13's bounded-memory story and the working set is one frame.
> (NG-20 correspondingly forbids a segmented *standard* profile in v1; its code
> point is reserved.)

Both tag widths are reachable from the Go standard library —
`cipher.NewGCMWithTagSize` accepts 12 and 16 and refuses 4 and 8 [M] — and from
WebCrypto. Standard and nano require **no truncated-GHASH code in either
language**. That is a deliberate difference from angstrom (§8.8).

### 7.3 The frame counter and the nonce

#### 7.3.1 Nonce construction

The GCM nonce is 96 bits, always, in every mode and profile, and is **never
transmitted** beyond the counter already in the `IV` field.

```
nonce (12 B) = domain(1) ‖ frame_flags(1) ‖ invocation(10, big-endian)

invocation  = the frame counter as a 10-byte big-endian unsigned integer — the
              counter right-aligned in the field and zero-padded on the left,
              i.e. I2OSP(counter, 10). The invocation field is 10 bytes wide in
              EVERY mode and EVERY profile.

domain      = 0x00      payload frames and standard payloads   (this section)
              0x01      sealed policy section                  (§4.4)
              0x02      sealed metadata section                (§4.4)
              0x03      sealed key-access section              (§4.4)

frame_flags = 0x00      not the final frame
              0x01      the final frame of this collection
              all other values reserved; a writer MUST NOT emit them  (SN-18)
```

> **SN-11c — `W` is a wire width, never a nonce width.** `W` (§2.4.1) is the
> width of the **transmitted** `IV` field: 3, 8, or 0. It never appears in the
> nonce construction. The counter always occupies the low **ten** octets of the
> nonce. In nano profiles the counter is the value of the `W`-byte wire `IV`
> field, zero-extended on the left to ten octets; in standard profiles there is
> no wire `IV` and the counter is the reconstructed constant `1` (OF-6, SN-22).
> Because SN-13 bounds the counter at 2³²−1, the leading six octets of the
> invocation field are always zero.
>
> The earlier spelling of this construction was parameterised on `W`
> (`0x00 × (10 − W) ‖ counter(W)`), which at `W = 0` yields a zero-width counter
> field and therefore an all-zero invocation — contradicting SN-22, §16.6 and the
> worked case below. That formula is **deleted**. Two implementations that each
> read one of the two spellings produce standard-mode nonces differing in the
> final octet, and every `S1`/`S2` object minted by one is `ErrIntegrity` to the
> other, with no diagnostic distinguishing it from a key mismatch.

```
N1, N2   (W = 3 on the wire)          counter 0xcccccc
         00 00 00 00 00 00 00 00 00 cc cc cc     frame_flags = 00, not final
         00 01 00 00 00 00 00 00 00 cc cc cc     frame_flags = 01, final

N3, N4   (W = 8 on the wire)          counter 0xcccccccc
         00 00 00 00 00 00 00 00 cc cc cc cc     frame_flags = 00, not final
         00 01 00 00 00 00 00 00 cc cc cc cc     frame_flags = 01, final

         The wire IV is 8 octets, but SN-13 caps the counter at 2³²−1, so its
         four high octets are always zero on the wire and inside the nonce.

S1, S2   (W = 0 — no wire IV; counter reconstructed as 1, never transmitted)
         00 01 00 00 00 00 00 00 00 00 00 01     frame_flags = 01, always
         │  │  └──────────── invocation = I2OSP(1, 10) ────────────┘
         │  └ frame_flags = 0x01 (SN-22)
         └ domain = 0x00
```

`cc` marks a counter octet; every other octet in these diagrams is literal. The
`frame_flags` octet is shown only with its two legal values, `0x00` and `0x01`;
no diagram in this specification shows any other value in that position
(SN-18, CONF-36).

> **SN-11d.** The standard-mode nonce is therefore the 12-byte **constant**
> `00 01 00 00 00 00 00 00 00 00 00 01` for every `S1` and `S2` object. A reader
> MUST NOT accept a standard payload under any other nonce, and MUST NOT
> construct it with a zero-width invocation field. These twelve octets MUST be
> pinned as an explicit `nonce_hex` output of the `standard-has-no-wire-iv`
> vector, with `must_not_equal` carrying `00 01 00 00 00 00 00 00 00 00 00 00`
> and `why: "invocation field reconstructed at zero width"`.

Note that under this construction a standard-mode nonce is byte-identical to the
nonce of an `N1` **final** frame at counter 1. That is harmless and is recorded
so it is not mistaken for a defect: OF-6 and KS-15 forbid two payloads under one
object secret, so the two constructions coincide on a value that can be reached
at most once per key.

> **SN-11.** The `IV` field is the frame counter encoded **big-endian** in `W`
> bytes, in every nano profile. There is exactly one integer encoding on the v13
> wire (OF-1).
>
> **SN-17.** The construction above is SP 800-38D §8.2.1's **deterministic
> construction**: a fixed field followed by an invocation field. It is used for
> every IV in every v13 mode. The RBG-based construction appears nowhere in v13,
> and §8.2 requires *"exactly one of the constructions, but not both"* per key
> [S]. The predecessor mixed them — random for standalone objects, counter for
> collections [V]. That is deleted.

**The 2³² invocation cap does not apply to v13.** Quote this into any review that
raises it — SP 800-38D §8.3 [S]:

> the [2³²] limit applies *"to all implementations that use either 1) the
> deterministic construction with IVs whose length is not 96, or 2) the RBG-based
> construction, for IVs of any length. In other words, unless an implementation
> only uses 96-bit IVs that are generated by the deterministic construction."*

v13 uses 96-bit IVs generated by the deterministic construction, exclusively. The
ceilings in §7.3.3 come from the counter field width and from §7.5's data bound,
not from §8.3.

**The domain octet is `0x00` for every payload frame and therefore carries no
information.** It is retained anyway. Section keys are already separated by §4.4,
so the octet is belt to that braces — enforcing explicit nonce-domain separation
directly rather than relying on an implicit zero-IV reservation, which prevents
the nonce-reuse / zero-IV weakness seen in prior stream formats. Keep both. Zero
wire cost.

#### 7.3.2 `base_nonce` is not adopted

See §3.7.2. `nanotdf:v13:base-nonce` is **not** a registered label and MUST NOT
be derived (KS-18, KS-21). This closes the item both the nano and key-schedule
drafts left open.

#### 7.3.3 Counter start, ceiling, exhaustion

> **SN-12.** The first frame of a collection has counter **1**. A writer MUST NOT
> seal with counter 0. A reader MUST reject a frame whose counter is 0 with
> `ErrInvalidFrameCounter`, before any AEAD operation.

**Why 0 is refused — and it is not the reason prior stream formats gave.** Earlier
designs reserved IV 0 because an all-zero payload IV reproduced the all-zero nonce
used to seal the policy section under a shared key. *That hazard no longer
exists*: §4.4 gives each section its own labelled subkey and its own domain byte,
so counter 0 collides with nothing. **Do not restate the old rationale; it is
stale, and a reader who believes it will conclude the rule is now removable.**

The rule survives for a better reason: **0 is the value that absence produces.**
A zero-filled buffer, an uninitialised struct field, a short read that pads, a
key-value store returning the zero value for a missing key, a durable high-water
record that was never written — every one yields 0. Making 0 structurally invalid
converts the single most likely implementation failure in a stateful sealer from
*silent nonce reuse* into a typed rejection at the first frame. That property is
exactly what §7.4's reserve-ahead protocol depends on: `high_water == 0` is
unambiguously "no record", never "start over".

> **SN-13.** The counter ceiling is `min(2^(8·W) − 1, 2³² − 1)`. The counter MUST
> NOT wrap. A reader MUST reject a counter above the ceiling with
> `ErrInvalidFrameCounter`. Reader and writer enforce the same ceiling.

| profile | `W` | ceiling | frames available |
|---|---:|---:|---:|
| `N1` tight | 3 | 2²⁴ − 1 | 16,777,215 |
| `N2` large-object | 3 | 2²⁴ − 1 | 16,777,215 |
| `N3` long-stream | 8 | 2³² − 1 | 4,294,967,295 |
| `N4` wide | 8 | 2³² − 1 | 4,294,967,295 |

Raising a ceiling later is a **new registered profile**, not a relaxation of an
existing one — a reader that silently accepts counters no conforming writer emits
is a reader that has stopped enforcing the profile registry. `PRIOR-ART.md`
§4.2's 2⁶⁴ nano table is superseded (§16.42): the §8.3 cap it invokes does not
apply, but the ceiling stands on SCOPE G7's `min(width, 2³²−1)` and on §7.5.

> **SN-14.** On exhaustion a writer MUST do exactly one of:
> 1. **Stop.** Return `ErrStreamExhausted` and seal nothing further. Always safe.
> 2. **Rotate.** Mint a new collection — a fresh HPKE encapsulation, a fresh
>    exporter secret, a fresh `K_payload`, a fresh header — and continue there.
>
> A writer MUST NOT rotate by reusing the header and re-deriving from the same
> encapsulation: the exporter secret is a function of the encapsulation, so that
> produces the same `K_payload` and the same counter space. There is no in-place
> rekey and no key-update ratchet in v13 (NG-12).
>
> **SN-15.** The frame at the ceiling MUST be sealed with `frame_flags = 0x01`. A
> writer therefore reserves the ceiling counter for its last frame; it MUST NOT
> discover exhaustion only after the last frame has left, because the flag cannot
> be applied retroactively.
>
> **SN-16.** An implementation MUST expose the remaining frame count, computed
> against the **profile ceiling**, not against the field width.

#### 7.3.4 The final-frame flag

A stream truncated at a frame boundary is otherwise indistinguishable from a
stream that ended. The flag closes that at zero wire cost, using an octet of the
nonce that would otherwise always be zero. The mechanism is age's [R].

> **SN-19.** A writer MUST set `frame_flags = 0x01` on, and only on, the last
> frame it will ever seal under a given `K_payload`. It MUST do so when it closes
> a collection and when the counter reaches the ceiling. A writer that cannot
> know in advance which frame is last — an unbounded live feed — MUST NOT set the
> flag on any frame; the collection is then **unterminated**, readers get no
> truncation detection, and the API MUST say so.
>
> **SN-20.** The flag requires one frame of lookahead: a writer producing a
> bounded stream MUST hold frame *i* until it knows whether frame *i+1* exists.
> The flag is inside the nonce; it cannot be applied after the fact.
>
> **SN-21.** A nano reader discovers the flag by trial, in this order:
>
> ```
> 1. parse length; bounds-check                      -> ErrFraming on failure
> 2. counter := be_uint(IV)
> 3. if counter == 0 or counter > ceiling            -> ErrInvalidFrameCounter
> 4. n0 := nonce(domain=0x00, flags=0x00, counter)
>    if GCM-Open(K_payload, n0, ct, tag, AAD="") ok  -> (plaintext, final=false)
> 5. n1 := nonce(domain=0x00, flags=0x01, counter)
>    if GCM-Open(K_payload, n1, ct, tag, AAD="") ok  -> (plaintext, final=true)
> 6.                                                 -> ErrIntegrity
> ```
>
> The order is normative. Reversing it is not a security defect but it doubles
> the cost of the common case.
>
> **SN-22.** A standard-mode reader MUST use `frame_flags = 0x01` and
> `counter = 1` and MUST NOT accept the payload under any other value. There is
> no trial and no extra cost in standard mode.
>
> **SN-23.** A reader of a **terminated** collection that reaches end-of-input
> without having verified a frame with `final = true` MUST report
> `ErrCollectionTruncated`. A reader of an **unterminated** collection MUST NOT
> report truncation, because it cannot detect it, and MUST surface that
> limitation rather than implying completeness.

**Cost, stated.** One extra GCM open on the final frame of a collection, and one
extra on every frame that fails to verify. For a 1,000-frame stream that is 1,001
GCM operations instead of 1,000 [D]. Against a flood of corrupt frames the
amplification factor is exactly 2; that is accepted.

Where "terminated versus unterminated" is declared is a **reader-construction
assertion**, not a wire bit. A bit in the profile registry was considered and
declined: it would double the standard and nano registry rows for a property the
producer already knows and the transport already carries. Recorded so it is
re-decided rather than inherited (§15, OPEN-4).

### 7.4 What is bound to what

> **SN-25.** A writer MUST call the AEAD with **zero-length** additional
> authenticated data on every frame and every standard payload. A reader MUST do
> the same. There is no per-frame AAD in v13.

**Why.** Binding the header into per-frame AAD was the obvious fix for header
tampering and it is the wrong one: every frame would then have to carry, or
re-reference, the header, which destroys the amortization that is nano's entire
reason to exist (CF6). It also adds per-frame GHASH work proportional to the
header on a path measured in millions of frames. **And it would buy nothing that
is not already bound:** the counter is in the nonce, so a modified `IV` changes
the nonce and fails the tag; the `length` delimits the byte range the tag was
computed over, so a modified `length` fails the tag. There is no third per-frame
field.

Frames are bound to their header **through the derived key**. Substituting a
different header's encapsulated key changes `enc`, changes the exporter secret,
changes `K_payload`, and every frame in the collection then fails its tag at
2⁻⁹⁶ or 2⁻¹²⁸. **That is the binding.** It costs zero wire bytes and zero
per-frame work.

#### 7.4.1 Associating a detached frame with its header

**v13 carries no per-frame collection identifier, no epoch field, and no key
identifier.** All 18 bytes of the `N1` frame are accounted for (G3) and none is
available for one. This is a deliberate omission with consequences the deployment
must handle:

> **SN-40.** The association between a frame and its header is supplied by the
> enclosing transport or storage — a file whose header precedes its frames, a
> socket whose first message is the header, a table whose rows reference a
> collection-header row (§9). This specification does not define that transport.
> A writer that rotates MUST ensure a consumer never receives a frame sealed
> under a header it has not yet seen; publishing the header and emitting frames
> under it MUST be ordered, and the ordering is the writer's obligation.
>
> **SN-41.** An `Epoch` value exposed by an implementation is local bookkeeping
> for the transport's benefit and MUST NOT be presented as an authenticated wire
> property. There is no epoch on the wire.

Where a receiver holds `R` candidate headers and cannot tell which applies, it
MAY resolve by authenticated trial: attempt the open under each candidate's
`K_payload` and accept the first that verifies. The false-accept probability
across `N` frames and `R` candidates is bounded by `N · R · 2⁻⁹⁶` for 12-byte
tags and `N · R · 2⁻¹²⁸` for 16-byte tags [D]. At `N = 2³²` and `R = 2¹⁶` that is
2⁻⁴⁸, which is acceptable; a deployment that would exceed it MUST supply the
association out of band.

#### 7.4.2 Stateless, out-of-order opening

> **SN-28.** A reader MUST be able to open any frame given only the verified
> header and that frame's bytes. There is no chaining, no implicit sequence and
> no per-frame state carried from the previous frame. Delivery MAY be lossy,
> duplicated and reordered (G11). A stateful reader SHOULD reject a counter it
> has already accepted within one collection — a duplicate is either a replay or
> a writer that reused a nonce — but a stateless reader cannot, and MUST NOT be
> required to.

The format therefore provides **no** replay, reorder or drop detection beyond the
counter's presence in each frame.

> **SN-29.** `K_payload` MUST NOT be used by two concurrent sealers.

The collection unit is `(column, policy, key-epoch, writer-instance,
generation)`; writer-instance and generation are in the tuple precisely so that
counter spaces are disjoint by construction, with no coordination and no central
IV allocator (G11, CF4). Two writers sharing one epoch DEK both start at counter
1 and collide on their first frame; that is GCM nonce reuse under a key covering
an entire column, and it leaks the GHASH subkey and the XOR of the two
plaintexts.

### 7.5 Stateful sealing: reserve ahead, or fail closed

Sealing is stateful. The counter lives in memory. A crash mid-write followed by a
resume that reuses counters is nonce reuse, which is fatal in a way no other
failure in this format is. **D6 makes this a MUST.**

A collection's key derives from an ephemeral private key generated at collection
creation and discarded immediately — that is what makes the header safe to
publish. Resuming therefore means restoring the *key*, not merely the counter.

| | rotate on restart | resume |
|---|---|---|
| key material at rest | **none** | **`K_payload`**, wrapped to a KMS |
| headers over time | one per restart | one, indefinitely |
| failure mode | none | counter reuse if the high-water mark regresses |

**The reserve-ahead protocol**, adopted from OSCORE Appendix B.1.1 [S]. Reserve
*ahead of* use; never checkpoint *behind* use.

```
startup:
    hw := durable_store.read(collection_id)          # 0 means "no record"
    if hw == 0:            -> ErrCollectionUnresumable, mint a new collection
    if hw > ceiling:       -> ErrStreamExhausted, mint a new collection
    durable_store.write(collection_id, hw + B)       # DURABLE, BEFORE any seal
    resume with next_counter = hw                    # B frames are now safe

steady state:
    before sealing the frame at counter (reserved_end - 1):
        durable_store.write(collection_id, reserved_end + B)   # DURABLE
```

A crash then loses an unused block of `B` counters. It never replays one. At
`B = 100,000` an `N1` collection survives 167 crashes before exhausting its space
[D].

> **SN-30.** A writer MUST durably persist an increased high-water mark
> **before** sealing any frame at or below it. Checkpointing after use is the
> anti-pattern: a crash between the seal and the checkpoint replays counters.
>
> **SN-31.** A writer MUST NOT seal under a resumed key if the durable read
> failed, returned no record, or returned 0. It MUST fail closed with
> `ErrCollectionUnresumable`.
>
> **SN-32.** A writer MUST NOT seal if the durable write of a reservation failed
> or could not be confirmed. A best-effort reservation is not a reservation.
>
> **SN-33.** An implementation MUST reject a supplied resume counter of 0 or
> above the ceiling. It **cannot** verify that the counter exceeds every counter
> previously sealed under that key — only the caller knows that. The API MUST
> state this as a caller warranty in exactly those terms, and MUST offer rotation
> as the always-safe alternative.
>
> **SN-34.** A newly minted collection MUST perform the same reservation before
> its first seal. A process that crashes after publishing a header and before
> recording a reservation, then restarts and re-mints "the same" collection from
> a persisted DEK, is the identical failure.
>
> **SN-35.** If an implementation detects, at any point, that a counter may have
> been reused under a key — a regressed high-water mark, a failed reservation, a
> resume whose warranty cannot be met, a duplicate counter observed on its own
> output — it MUST enter a **permanent failure state** for that key. Every
> subsequent seal MUST return `ErrKeyFailureState`. The state MUST survive
> process restart; it is a property of the key, not of the process. The only exit
> is a fresh key, which means a fresh collection. There is no reset, no override
> flag and no "force" parameter, and an implementation MUST NOT provide one.
>
> **SN-36.** Where the reserve-ahead discipline cannot be guaranteed — no durable
> store, no transactional write, a platform whose fsync semantics the implementer
> cannot vouch for — the implementation MUST rotate on every restart rather than
> resume. The cost is one header per restart.

SN-35 adopts SP 800-38D §9.1(3) verbatim as the specified failure mode: *"A loss
of power to the module shall not cause the repetition of IVs… the authenticated
encryption function shall enter a failure state until a fresh key can be
established."* [S]

### 7.6 Data limits

> **SN-37.** SP 800-38D §5.2.1.1 caps the plaintext of a single GCM invocation at
> 2³⁹ − 256 bits [S] = **68,719,476,704 bytes** (2³⁶ − 32 B, ≈ 64 GiB) [D]. The
> 8-byte length field of `S2`, `N2` and `N4` can express more. A writer MUST NOT seal a payload or frame exceeding
> that and a reader MUST reject one, with `ErrFraming`. In practice SN-5's
> configured maximum binds first and SHOULD.
>
> **SN-38.** A writer MUST NOT encrypt more than 2⁴⁸ sixteen-byte blocks (2⁵²
> bytes) under one `K_payload` and MUST rotate on reaching that bound. An
> implementation MUST track the running total; it is a single addition per frame.

SN-38 derives from GCM's `σ² / 2¹²⁸` degradation at a 2⁻³² target [D]. Where it
bites:

| profile | max frames × max frame | aggregate reachable | is 2⁵² B reachable? |
|---|---|---:|---|
| `N1` | 2²⁴−1 × 16 MiB | ≈ 2⁴⁸ B = 256 TiB | **no** — the counter ceiling binds first |
| `N2` | 2²⁴−1 × 64 GiB | ≈ 2⁶⁰ B | **yes** |
| `N3` | 2³²−1 × 16 MiB | ≈ 2⁵⁶ B = 64 PiB | **yes** |
| `N4` | 2³²−1 × 64 GiB | ≈ 2⁶⁸ B | **yes** |

The per-frame maxima in this table are SN-37's corrected byte cap, not the
8-byte length field's own ceiling. The earlier text divided 2³⁹ − 256 **bits** by
64 rather than by 8 and printed 8,589,934,560 B = 2³³ − 32, an eightfold
understatement carrying an `[S]` label that attributed the arithmetic to NIST. A
reader implementing it rejected, with `ErrFraming`, payloads that SP 800-38D
permits and that a correctly-citing implementation emits, across the range from
8 GiB to 64 GiB. No MUST changes: every "is 2⁵² B reachable?" verdict survives
the correction.

In `N1` the rule is unreachable and costs an implementer one counter; in the
other three it is the binding constraint. Write the number down rather than
calling the gap unreachable — that is how the predecessor acquired its register.

### 7.7 Amortization

Let `H` be the header size and `F` the frame overhead `L + W + T`.

```
N standalone standard objects :  N · (H + F_standard)
one collection, N frames      :      H + N · F_nano

saving = (N − 1) · H  −  N · (F_nano − F_standard)              [D]
amortized overhead per frame = F_nano + H / N                   [D]
```

The saving is `(N−1)` headers **less the per-frame IV the collection pays and the
standalone object does not**. For the `S1`/`N1` pair, `F_standard = 15` and
`F_nano = 18`, so the correction is `−3N`: at `N = 1,000` and `H = 93` the saving
is `92,907 − 3,000 = 89,907 B`, which is exactly §9.4.3's worked example. It is
independent of payload size (G2). A collection wins strictly for every `N ≥ 2`,
because that requires only `H > 3N/(N−1)`, which is 6 B at `N = 2` and asymptotes
to 3 B — and the smallest reachable v13 header is far larger.

The dropped `N · (F_standard − F_nano)` term is why §7.7 and §9.4.3 previously
disagreed by exactly 3,000 B, 3.3 % of the saving, on the same worked example.
That is D7's defect reappearing between two sections of this document.

**The asymmetric amortization matters more than the byte amortization.** A
collection costs exactly **one** HPKE encapsulation and **one** key-service round
trip for the whole stream, and **zero of either per frame** (G11).

> **SN-39.** An implementation MUST NOT perform any asymmetric operation,
> key-derivation call, key-service call, network I/O or CBOR decode per frame.
> CBOR is scoped to the header; frames carry no CBOR at all (CF9). Per-frame cost
> is one AEAD call, plus one additional AEAD call in the final-frame trial case.

> **SN-42 / OF-34.** Every row of the profile registry and every header-size
> figure MUST be pinned by a conformance vector before it is quoted anywhere.
> **All header-size figures previously measured on the superseded tree (131 B,
> 135 B, 112 B, 370 B, 149 B) are struck and MUST NOT be quoted against this
> layout.**

---

## 8. Angstrom — the atom mode

An **atom** is a sealed value of 4 to 65,536 bytes (less under the two short-tag
profiles; ANG-26) that lives *inside* a
container someone else framed — a parquet cell, a protobuf field, a JSON string,
a CoT `detail` attribute, an HL7 segment. It carries no length field, no policy,
no key locator and no header. Everything an atom does not carry is carried once,
by the container header (§2, profile `0x30`).

Angstrom's competitor is not another v13 mode. It is format-preserving encryption
with zero integrity, or plaintext. That is the baseline every ratio in §8.9 is
measured against.

Three consequences, all normative and all stated already: ANG-1 (an atom in
isolation is not a conforming object, §1.3); OF-8 (encoding is declared, never
sniffed); OF-15 (every parameter is per-context, never per-atom).

**Angstrom does not share the standard/nano payload parser.** It shares the
header, the key schedule root, the policy encoding, the binding construction and
the primitive set; it shares no payload framing and no payload parse entry point
(G9A).

### 8.1 The container header

The angstrom container header is an ordinary v13 header (§2) with payload config
`0x30`, the 2-byte profile word at offsets 5–6, and the length-prefixed
`container_id` at offset 7 (ANG-29a). It carries a policy section and a 16-byte
binding tag exactly like every other mode, and that binding MUST be verified
before any atom is opened (§5.3). The header is stored by the enclosing
container — a sidecar, a metadata key, a dedicated field — and is
**authoritative for parsing**.

> **OF-41 / ANG-2c — the header's extent.** An angstrom container header is
> **payload-less**. It ends at the last byte of the last present header field,
> and a reader MUST reject any byte after that within the buffer the container
> supplies, with `ErrTrailingData`. A writer MUST NOT append a payload-length
> field, a payload, an atom, or padding to a container header. Where the
> container's storage cannot supply an exact extent, the reader MUST parse the
> header from offset 0 and treat **only the parsed length** as the header; it
> MUST NOT scan for a terminator and MUST NOT accept a second header in the same
> field.

OF-41 exists because the angstrom header is the one header stored in a byte range
whose length the *container* supplies rather than one the header declares.
Standard mode gets OF-5 and bundles get OF-36; without OF-41, surplus bytes in a
sidecar are an unauthenticated channel appended to a binding-covered structure,
and two different sidecar byte strings are one container header.

### 8.2 The angstrom profile word — offsets 5–6

16 bits, big-endian, present **only** when the payload config byte is `0x30`.
Validated as a single bit pattern.

```
 bit  15 14 13 12 11 | 10  9 |  8 |  7  6 |  5  4 |  3  2 |  1 |  0
     +---------------+-------+----+-------+-------+-------+----+----+
     |  reserved (5) | CIPH  | KM |  ENC  |  TAG  |  MSK  | SG | PA |
     +---------------+-------+----+-------+-------+-------+----+----+
      MUST be 0        │       │      │       │       │      │    └ PERMUTED_ALLOC
      reject if set    │       │      │       │       │      └───── SIGIL_PRESENT
                       │       │      │       │       └──────────── ALLOC_MASK
                       │       │      │       └──────────────────── TAG_PROFILE
                       │       │      └──────────────────────────── ENCODING
                       │       └─────────────────────────────────── KEY_MODE
                       └─────────────────────────────────────────── CIPHER
```

| field | bits | mask | value | meaning |
|---|---|---|---|---|
| `CIPHER` | 10–9 | `0x0600` | `0` | AES-256-GCM — the only value in v13 |
| | | | `1` | AES-256-CTR (SP 800-38A) — **reserved; MUST reject** with `ErrUnsupportedCipher` |
| | | | `2`–`3` | reserved; reject |
| `KEY_MODE` | 8 | `0x0100` | `0` | per-atom key derivation (default) |
| | | | `1` | counter-partitioned — one key per class (§8.7.3) |
| `ENCODING` | 7–6 | `0x00C0` | `0` | narrow binary |
| | | | `1` | wide binary |
| | | | `2` | narrow string |
| | | | `3` | wide string |
| `TAG_PROFILE` | 5–4 | `0x0030` | `0` | zero-auth — 0-bit tag (§8.8) |
| | | | `1` | angstrom-32 — 32-bit tag |
| | | | `2` | angstrom-64 — 64-bit tag |
| | | | `3` | angstrom-96 — 96-bit tag |
| `ALLOC_MASK` | 3–2 | `0x000C` | `0` | 8-bit counter per class — 2²⁴ classes × 256 atoms |
| | | | `1` | 16-bit counter per class — 65,536 × 65,536 |
| | | | `2` | 24-bit counter per class — 256 × 16,777,216 |
| | | | `3` | not applicable — **wide encodings only** |
| `SIGIL_PRESENT` | 1 | `0x0002` | `0`/`1` | sigil absent / present (§8.3.5) |
| `PERMUTED_ALLOC` | 0 | `0x0001` | `0` | sequential allocation (§8.6) |
| | | | `1` | **reserved and unimplemented; MUST reject** |
| reserved | 15–11 | `0xF800` | `0` | MUST be zero; reject if any bit is set |

**Cross-field rules, all MUST, all checked before any key material is touched:**

> **ANG-5.** `ENCODING ∈ {0, 2}` (narrow) → `ALLOC_MASK ∈ {0,1,2}`;
> `ALLOC_MASK = 3` is rejected. `ENCODING ∈ {1, 3}` (wide) → `ALLOC_MASK` MUST be
> `3`.
>
> **ANG-5b.** `KEY_MODE = 1` MUST NOT be combined with `TAG_PROFILE = 1`
> (angstrom-32). A writer MUST NOT emit such a profile word and a reader MUST
> reject it with `ErrUnregisteredAtomProfile`, before any key material is
> touched.
>
> Under `KEY_MODE = 1` a class key covers **every atom of its class** — up to 2²⁴
> (narrow, `ALLOC_MASK = 2`) or 2³² (wide) — so SP 800-38D Appendix C Table 1's
> 2²² decryption-invocation budget, which is *"across all instances of the GCM
> with the given key"* [S], is exhausted by **ordinary reading** of the 500 M-atom
> column `KEY_MODE = 1` exists to serve (§8.3.2), before any attacker attempt is
> counted. §8.7.3's per-atom argument and §8.8.2's ~2⁻¹⁰-per-key residual hold
> **only** under `KEY_MODE = 0`, and are void under `KEY_MODE = 1`. Reading one
> such column once is ≈2²⁹ invocations under one key, 128× over the budget.
>
> **ANG-5c.** Under `KEY_MODE = 1` with `TAG_PROFILE = 2` (angstrom-64) an
> implementation MUST bound decryption invocations per class key at 2³²
> (SP 800-38D Appendix C Table 2, the 2¹⁵-byte row, which ANG-26's angstrom-64
> ceiling satisfies [S]) and MUST rotate the container on reaching it.
>
> **ANG-5d.** Under `KEY_MODE = 1` with `TAG_PROFILE = 2` (angstrom-64), **one
> class key MUST cover at most 65,536 (2¹⁶) atoms.** In the narrow encodings
> (`ENCODING ∈ {0, 2}`), where counters start at 0, the counter field MUST
> satisfy `counter < 2¹⁶` (`0 ≤ counter ≤ 65535`; `ALLOC_MASK ∈ {0, 1}` satisfy
> this by construction, while `ALLOC_MASK = 2` stays registered and requires an
> explicit check). In the wide encodings (`ENCODING ∈ {1, 3}`), where `IV`
> starts at 1 (ANG-15), `IV` MUST satisfy `1 ≤ IV ≤ 65536` (`IV − 1 < 2¹⁶`). A
> writer MUST refuse at seal, and a reader MUST reject at open before key
> derivation, any atom exceeding this cap with `ErrAtomSpaceExhausted`.
>
> ANG-5c's 2³² decryption-invocation bound per class key remains in force and
> counts ordinary reads as well as failures. Without a per-class atom cap, a
> 500 M-atom column or a full wide class exhausts 2³² invocations in 1–8 read
> passes. Capping each angstrom-64 class key at 65,536 atoms yields 65,536 full
> read passes per class key at a cost of one HKDF-Expand per 65,536 atoms and
> zero wire bytes. Angstrom-96 and zero-auth carry no SP 800-38D Appendix C
> invocation budget and are not capped by this requirement.
>
> **ANG-3.** Any profile word outside the registered patterns MUST be rejected
> **before any key material is touched**, with the token OF-40 selects.
> `ErrUnregisteredAtomProfile` is the residual token for a word whose individual
> fields are each registered but whose **combination** is not (ANG-5, ANG-5b).
>
> **ANG-4.** Reserved bits MUST be zero and MUST be rejected if set.
> `PERMUTED_ALLOC = 1` MUST be rejected with `ErrUnsupportedAllocation`.
> `CIPHER = 1` MUST be rejected with `ErrUnsupportedCipher` (CONF-5, G24).

The narrow identifier is one 32-bit space that the mask partitions into class
index ‖ counter, so the mask is load-bearing there. The wide encoding carries the
class index as an explicit 32-bit `KID` field, so a mask would be a second,
contradictory way of saying the same thing.

**Registered pattern count: 112 of 65,536** [D] — narrow
`2 × 2 × 4 × 3 × 2 − 12 = 84`, wide `2 × 2 × 4 × 1 × 2 − 4 = 28`, all with
`CIPHER = 0`, `PERMUTED_ALLOC = 0`, reserved bits clear, and **no**
`KEY_MODE = 1` / `TAG_PROFILE = 1` pattern (ANG-5b removes 12 narrow and 4 wide).
A conformance suite enumerates the full 16-bit space and asserts every pattern
outside those 112 is rejected, with the token OF-40 selects.

**Why the sigil bit is stated positively.** D4 defines two named flags with
opposite defaults — `sigil` opts binary *in*, `suppress-sigil` opts string *out*.
Those are **API** defaults. On the wire the bit means one thing in both
directions, because a bit whose polarity inverts with the value of another field
is a parser trap of exactly the kind this format exists to remove. The defaults
are normative at the writer:

> **ANG-8b.** Binary encodings default to `SIGIL_PRESENT = 0`; string encodings
> default to `SIGIL_PRESENT = 1`.

A binary container has no detection problem — a parquet cell or a protobuf field
is already located by its schema — so two sigil bytes buy nothing by default. Opt
in when a binary container has *mixed* protected and unprotected fields. A string
container does have a detection problem, so the sigil is on by default. Opt out
when the schema makes it a static fact which fields are sealed, e.g. "every `lat`
and `lon` in this CoT variant is protected."

### 8.3 The four atom shapes

Common definitions:

- `P` — plaintext length in bytes, `4 ≤ P ≤ 65536`, or the lower ceiling ANG-26
  sets for the context's tag profile (ANG-26 and ANG-26a, §8.8.1).
- `C` — ciphertext length. **`C = P` exactly.** Every angstrom cipher is a
  counter-mode keystream, so there is no padding and no length expansion.
- `T` — tag length in bytes, fixed by `TAG_PROFILE`: 0, 4, 8 or 12.
- `sealed = C ‖ T`, `P + T` bytes.

> **ANG-9.** Angstrom carries no length field. In binary shapes the container
> supplies the field length, so `P = fieldlen − framing − T`. In string shapes the
> length falls out of the base64 body (§8.4.2). A shape that needed a length
> field would not fit the budget.

#### 8.3.1 Narrow binary — `ENCODING = 0`

```
offset  width  field
   0      2    sigil  0x74 0x3A ("t:")   — present iff SIGIL_PRESENT = 1
   s      4    identifier, uint32 big-endian, MUST be >= 1
   s+4    P    ciphertext
 s+4+P    T    tag (absent when T = 0)

 s = 2 if SIGIL_PRESENT else 0        total = s + 4 + P + T
```

The single 32-bit identifier does double duty: its high `32 − a` bits (with `a`
the counter width from `ALLOC_MASK`) select the key/policy class, its low `a`
bits count within that class, and the whole 32 bits are the nonce (§8.7). 2³²
atoms per context.

#### 8.3.2 Wide binary — `ENCODING = 1`

```
offset  width  field
   0      2    sigil  0x54 0x3A ("T:")   — present iff SIGIL_PRESENT = 1
   s      4    KID, uint32 big-endian, MUST be >= 1
   s+4    4    IV,  uint32 big-endian, MUST be >= 1
   s+8    P    ciphertext
 s+8+P    T    tag (absent when T = 0)

 s = 2 if SIGIL_PRESENT else 0        total = s + 8 + P + T
```

2³² classes × 2³² atoms each. This exists for the parquet case: 100 M rows × 5
protected columns is 500 M atoms, one eighth of the narrow space, and a
deployment that reaches it once will reach it again [R].

#### 8.3.3 Narrow string — `ENCODING = 2`

```
 t : <b64int identifier> : <b64 sealed>
 └┬┘ └────────┬────────┘ │ └────┬─────┘
  │           │          │      └ base64 of (ciphertext ‖ tag), unpadded, §8.4.2
  │           │          └─────── U+003A COLON, one byte
  │           └────────────────── base64-int, 1..6 chars, minimal length, §8.4.1
  └────────────────────────────── sigil "t:" — present iff SIGIL_PRESENT = 1

 prefix = (2 if SIGIL_PRESENT else 0) + len(b64int) + 1
 total  = prefix + ceil(4 * (P + T) / 3)
```

With the sigil present and a one-character identifier the prefix is **4 bytes** —
`t`, `:`, one identifier character, `:`. That is the figure G18 bounds and D7
restores. **It holds for identifiers 1–63 and grows with identifier magnitude
exactly as §8.4.1 tabulates; it is a property of the *value*, not of the
payload.**

#### 8.3.4 Wide string — `ENCODING = 3`

```
 T : <b64int KID> : <b64int IV> : <b64 sealed>

 prefix = (2 if SIGIL_PRESENT else 0) + len(b64int KID) + 1 + len(b64int IV) + 1
 total  = prefix + ceil(4 * (P + T) / 3)
```

Minimum prefix with the sigil present and both identifiers single-character:
**6 bytes**. D4 puts wide string in scope for a plain reason — a parquet file
large enough to need 2³² keys still has string columns, and telling that
deployment "binary only" means it base64s by hand and pays more than this.

#### 8.3.5 The sigils

| sigil | bytes | shape |
|---|---|---|
| `t:` | `0x74 0x3A` | narrow, both binary and string |
| `T:` | `0x54 0x3A` | wide, both binary and string |

> **ANG-8.** The sigil is **two bytes in every shape**.

This closes register item **U10**. The draft's binary totals ran 1 byte below its
own §5.1 framing, and the gap was an undeclared assumption about whether the
binary sigil was one byte or two. Under D4 the binary default carries **no sigil
at all**, so the disputed byte does not exist in the default framing, and when a
writer opts in it pays exactly two. Neither 19/23/27 nor a 1-byte sigil survives
(§8.9.5).

> **ANG-7.** A reader that has located an atom by sigil and finds the sigil
> inconsistent with the declared `ENCODING` MUST reject the atom, not
> re-interpret it.

`t:` and `T:` differ in exactly one bit — ASCII `0x74` vs `0x54`, bit 5. That is
survivable **only** because of OF-8: a flipped bit costs a missed detection,
never a misparse.

**Case-folding hazard, narrowed:** XML attribute values and element text preserve
case, so `t:`/`T:` is safe inside a CoT `detail` [R]. The hazard is real in YAML,
DNS, URL paths, and any *name* position. Separately, in YAML an unquoted `T:`
parses as a mapping key; angstrom string atoms in YAML MUST be inside quoted
scalars.

### 8.4 String encoding

#### 8.4.1 The base64-int identifier

An identifier field in a string shape is the integer written in **base 64**, most
significant digit first, using the RFC 4648 §4 alphabet as the digit set [S]:

```
 digit value : 0..25  = 'A'..'Z'
               26..51 = 'a'..'z'
               52..61 = '0'..'9'
               62     = '+'
               63     = '/'
```

It is **not** base64 of the identifier's bytes. That distinction is the entire
reason the narrow-string prefix is 4 bytes and not 8: base64 of a 4-byte integer
is always 6 characters, whereas the base64-*int* of a small integer is one.

> **ANG-10.** The encoding MUST be minimal-length. A reader MUST reject any
> identifier field of length > 1 whose first character is `A`, with
> `ErrAtomIdentifierNonCanonical`. A reader MUST reject any identifier field
> longer than 6 characters, or whose decoded value is 0 or ≥ 2³², with
> `ErrAtomIdentifierRange`.

**This is MUST-SPEC grade, not tidiness.** `B`, `AB` and `AAB` all decode to 1.
JSON canonicalisation normalises structure, not string contents, so those are
**three validly-signed spellings of one atom inside one signed FHIR Bundle** [V].
In zero-auth mode the outer signature is the only integrity there is, so three
spellings is three ways to move an atom under a signature that still verifies.

Two derived bounds, both exact [M]:

- 6 characters is the maximum, because `64⁵ = 2³⁰ < 2³² ≤ 64⁶ = 2³⁶`. Six
  characters is therefore *necessary but not sufficient*: the range check against
  2³² is a separate MUST, since `64⁶` overshoots the space by 16×.
- Because atom value 0 is reserved (ANG-15), a leading `A` is invalid
  **unconditionally** — there is no legal one-character `A` either. That
  collapses the minimal-length rule to a single first-character test, which is
  the cheapest correct canonicalisation check available and is why value 0 is
  worth reserving.

Length by magnitude — this is the table G18 asks for, parameterised on the
identifier and not on the payload [M]:

| identifier value | characters | narrow-string prefix (sigil present) |
|---|---:|---:|
| 1 – 63 | 1 | **4 B** |
| 64 – 4,095 | 2 | 5 B |
| 4,096 – 262,143 | 3 | 6 B |
| 262,144 – 16,777,215 | 4 | 7 B |
| 16,777,216 – 1,073,741,823 | 5 | 8 B |
| 1,073,741,824 – 4,294,967,295 | 6 | 9 B |

#### 8.4.2 The base64 body

> **ANG-11.** The sealed body is base64 per RFC 4648 §4 [S], **unpadded**. A
> writer MUST NOT emit `=`. A reader MUST reject any `=` with
> `ErrAtomBodyNonCanonical`, MUST reject a body whose final character has
> non-zero unused bits, and MUST reject a body whose character count ≡ 1 (mod 4);
> no such encoding exists.

```
 chars = ceil(4 * n / 3)          n bytes -> characters
 n     = floor(3 * chars / 4)     characters -> bytes
```

Three reasons padding is forbidden rather than optional, in order of weight:

1. **Optional padding is two spellings of one atom.** Same canonicalisation break
   as ANG-10, attacked the same way — inside a signed container that normalises
   structure but not string contents.
2. **It costs bytes on the mode that exists for bytes.** At a 10-byte payload,
   padding adds 2 B at zero-auth and 1 B at angstrom-32 [M] — 2 B against a 4 B
   prefix budget.
3. **It shrinks the terminator alphabet.** Without `=`, the end of an atom is
   "the first byte outside `[A-Za-z0-9+/]`", a single membership test, rather
   than a test with a padding state machine bolted on.

Consequence to state plainly: `PRIOR-ART.md` §4.4's string-mode totals
(20 / 24 / 28 B) assume padded base64 and are **superseded** by §8.9.

### 8.5 Delimiting, and the bounded scan

Binary shapes require no scanning: every field is fixed-width and the container
supplies the extent. Everything here applies to string shapes only.

**Finding the start.** Positional, from the container schema, when
`SIGIL_PRESENT = 0`. By searching for the sigil when `SIGIL_PRESENT = 1` — a hint
per OF-8, and a hit MUST still be validated against the declared `ENCODING`.

> **ANG-12.** A reader MUST scan at most **7 bytes** per identifier field looking
> for its terminating `:` — six identifier characters plus the colon — and MUST
> reject with `ErrAtomScanBound` if none is found within that window. Any byte
> inside the window that is neither a base64 digit nor the terminating `:` is a
> rejection.

| shape | maximum prefix | derivation |
|---|---:|---|
| narrow string, sigil | 9 B | `2 + 6 + 1` |
| narrow string, no sigil | 7 B | `6 + 1` |
| wide string, sigil | 15 B | `2 + 6 + 1 + 6 + 1` |
| wide string, no sigil | 13 B | `6 + 1 + 6 + 1` |

These supersede SCOPE K20's "~24 B" [V], which was an estimate. 15 is the real
number and it is the one to implement, because a scan bound looser than the
format allows is a scan bound that never fires.

> **ANG-13.** The body terminates at the first byte outside `[A-Za-z0-9+/]`, or
> at the end of the enclosing lexical token, whichever comes first. A reader MUST
> bound the body scan at `ceil(4 × (65536 + T) / 3)` characters and MUST reject
> beyond it with `ErrAtomTooLarge`. A reader MUST NOT allocate a buffer sized
> from a scan that has not yet terminated.
>
> **ANG-31.** On any rejection in this section, no plaintext, no partial
> plaintext and no derived key is released, and the scan does not resume past the
> rejection point.

### 8.6 Identifier allocation

D6 removes MUST-SPEC #2. **Identifiers are allocated sequentially.**

The narrow 32-bit identifier is partitioned by `ALLOC_MASK` into a key/policy
class index in the high bits and a counter in the low bits:

```
 ALLOC_MASK = 0  (a = 8)    class(24 b) ‖ counter(8 b)
 ALLOC_MASK = 1  (a = 16)   class(16 b) ‖ counter(16 b)
 ALLOC_MASK = 2  (a = 24)   class(8 b)  ‖ counter(24 b)
```

In the wide encoding the `KID` field *is* the class index and the `IV` field *is*
the counter, which is why `ALLOC_MASK` must be `3` there.

> **ANG-14.** The narrow identifier is **composed** as
>
> ```
> identifier = (class_index << a) | counter
> ```
>
> with `a` the counter width named by `ALLOC_MASK`. Class indices are assigned
> densely and sequentially **from 0**; counters within a class are assigned
> sequentially **from 0**. The composed value `0` — class 0, counter 0 — is
> reserved by ANG-15 and MUST be skipped, so the first identifier any writer
> emits is **1**, and the first identifier of class *c* > 0 is `c << a`. A writer
> MUST NOT skip, reverse or space class indices, and MUST NOT skip counters.
> Bit-reversal / van der Corput allocation MUST NOT be used.
>
> Worked, `ALLOC_MASK = 0` (`a` = 8): class 0 issues identifiers 1 … 255; class 1
> issues 256 … 511; class 2 issues 512 … 767. The **wide** encoding has no
> composition — `KID` *is* `class_index` and `IV` *is* the counter — and both
> start at **1**, because ANG-15 reserves each field's zero value independently
> there.
>
> **Why classes and narrow counters start at 0, and only the composed value is
> reserved.** Everything ANG-15 and §8.6.1 protect is a property of the composed
> identifier: it is the composed value that becomes the nonce (ANG-20), and the
> composed value that is written as a base64-int. Starting both components at 1
> would make the smallest legal narrow identifier `257` under `ALLOC_MASK = 0`,
> `65,537` under mask 1 and `16,777,217` under mask 2 — which puts every
> identifier at two or more base64-int characters and makes **unreachable**: the
> first row of §8.4.1's table (identifiers 1–63, one character, 4-byte prefix),
> CIP-A's pinned input, and every absolute figure in §8.9.3, §8.9.4 and §8.9.6
> that rests on a 4-byte narrow-string prefix. Those are the numbers the format's
> ≤2× argument turns on, so the allocation rule is written to make them
> reachable rather than the tables rewritten to abandon them.
>
> **ANG-15.** Identifier value `0` is reserved. In the narrow encoding an
> identifier of 0 MUST be refused at seal and rejected at open; in the wide
> encoding a `KID` of 0 or an `IV` of 0 MUST be refused at seal and rejected at
> open. Error: `ErrAtomValueReserved`.
>
> **ANG-16.** `ALLOC_MASK` is fixed for the life of a context. A writer MUST NOT
> re-issue a header for the same identifier space with a different mask, and MUST
> NOT extend a class's counter range.
>
> **ANG-17.** Counters MUST be reserved durably **ahead of** use, or the sealer
> MUST fail closed on restart. The protocol is §7.5's, applied to atom values.
>
> **ANG-18.** The atom identifier space is scoped to exactly one
> `(DEK, container)` pair. A DEK MUST NOT be reused across containers.
>
> **ANG-19.** Exhausting a class's counter range — including ANG-5d's 65,536-atom
> cap under `KEY_MODE = 1` with angstrom-64 (`counter < 2¹⁶` narrow;
> `1 ≤ IV ≤ 65536` wide) — MUST return `ErrAtomSpaceExhausted` (refused at seal,
> and rejected at open before key derivation where the wire counter field can
> represent values above the cap). Counters MUST NOT wrap.

**Why bit-reversal is deleted.** The draft proposed allocating class ranges in
bit-reversed order — `0`, `2³¹`, `2³⁰`, … — so each class had maximal headroom
before touching its neighbour. Its only purpose was to leave room to **grow a
range in place**, which ANG-16 forbids outright. So it buys nothing, and it costs
a great deal: the second class index becomes 2³¹, a **6-character** base64-int,
turning a 4-byte narrow-string prefix into 9 bytes on every atom of every class
but the first — a 50 %–125 % tax to preserve headroom for an operation that is
not permitted.

The same arithmetic settles D6's byte claim. Under a keyed permutation of a
16-bit range, identifiers are uniform over `[0, 2¹⁶)` and the base64-int length
histogram is exactly `{1 char: 64, 2 chars: 4,032, 3 chars: 61,440}` — expected
length **2.9365** characters [M]. Rounded up, that is the 3-character identifier
and the 6-byte narrow-string overhead D6 tabulates, against 4 bytes sequential.
Sequential allocation is what makes small values actually occur, and small values
are the whole reason variable-length base64-int is in the format (D7).

This also **closes SCOPE OQ9's three-way tension**. G23's keyed permutation is
gone by D6. K30's "allocate once, generously" survives but is scoped correctly:
**generosity applies to the counter width within a class, chosen once via
`ALLOC_MASK`, not to the spacing between class indices, which is dense.** G18's
4-byte figure then holds, conditioned on identifier magnitude as §8.4.1
tabulates, and it is no longer in conflict with anything.

**Writer guidance (SHOULD) for string contexts:** choose the smallest
`ALLOC_MASK` whose counter width covers the context's atom count.
`ALLOC_MASK = 0` keeps every identifier in the first sixteen classes (0 through
15) below 4,096, hence at 2 characters or fewer, hence at a 5-byte prefix or
less; class 0's first 63 atoms are the one-character, 4-byte-prefix case
§8.4.1's first row and CIP-A pin.

#### 8.6.1 Why value 0 is reserved

Two reasons, and the second is free. (1) Under ANG-20 identifier 0 zero-extends
to the all-zero 96-bit nonce — the nonce-reuse / zero-IV weakness in prior
stream formats wearing angstrom's clothes, and the first thing the
counter-partitioned profile would step on.
Parquet independently specifies counters starting at 1 [R]; SCOPE G7 requires v13
counters to start at 1 [V]. (2) It makes a leading `A` unconditionally illegal in
a base64-int field, collapsing the minimal-length check to one comparison.

Both reasons are properties of the **composed** identifier, which is what ANG-14
reserves. Neither is a reason to forbid counter 0 inside a class *c* > 0: the
composed value `c << a` is non-zero, encodes without a leading `A`, and produces
a non-zero nonce. SCOPE G7's "counters start at 1" is a statement about the nano
**frame** counter, whose field is transmitted whole; the angstrom class counter
is a bit-field of a composed value and is a different object.

#### 8.6.2 The reserved permuted-allocation bit

`PERMUTED_ALLOC` is reserved for opt-in permuted allocation and **is not
implemented in v13**. It is worth reserving rather than omitting because enabling
it later is a **write-side-only** change: the class prefix must stay readable —
that is what tells a reader which key to use — so a permutation could only ever
operate *within* a class's counter range, and the reader never inverts it. A
future v13.x that turns the bit on therefore requires no reader change beyond
accepting the bit, and ships no cross-language byte-pinned algorithm, no interop
vectors and no reader RAM. Implementing it now would cost a keyed-permutation
implementation in Go *and* TypeScript, its vectors, and a conformance obligation
carried forever, for the disclosure §8.6.3 shows is already made.

#### 8.6.3 Accepted limitation — traffic analysis

Recorded, not argued away. Sequential identifiers disclose, to an observer who
cannot decrypt a byte:

| disclosure | to whom | closed by permutation? |
|---|---|---|
| which class each atom belongs to | anyone | **no** — the prefix is functional and must be visible |
| how many atoms exist per class | an observer seeing a subset | partially |
| creation order within a class | anyone holding the container | yes |
| how many atoms were written between two | anyone holding the container | yes |

The two a permutation would have closed are visible to an observer **who already
holds the container** — and who can therefore count atoms and read their
positions directly. The mechanism protected something the content layout already
discloses. The one genuine residual is a **live stream**: sequential counters
leak write rate and volume per class, so traffic analysis on a CoT feed could
read operational tempo. Counting packets largely defeats this anyway, so the
marginal disclosure is small. **Accepted.** The honest mitigation for the
class/count half is encrypted container metadata, not a permutation.

### 8.7 Nonce and counter-block construction

> **ANG-20.** The 96-bit nonce for an atom is the atom's identifier bytes,
> exactly as they appear on the wire in the binary shapes, zero-extended on the
> **right**:
>
> ```
> narrow:  nonce(96) = value(32) ‖ 0x00 × 8
> wide:    nonce(96) = KID(32) ‖ IV(32) ‖ 0x00 × 4
> ```
>
> This applies in **every** profile, including per-atom key derivation.

This **resolves SCOPE OQ8**: `atom_value` is the atom's identifier bytes — 4 B
narrow, 8 B wide (`KID ‖ IV`, big-endian) — everywhere the term appears,
including the key-derivation context (§3.7.3). 96 bits, not another width,
because it keeps GCM on the standard nonce fast path rather than the
less-trodden GHASH-the-nonce branch, in both Go and WebCrypto.

The nonce is identifier-derived even where per-atom keys make it unnecessary.
Zero wire bytes; it is what makes the counter-partitioned profile safe without
changing anything else; and it is defence against the port that collapses the
per-atom derivation into one key by mistake — the nonces are still distinct, so
the failure is a wrong answer rather than a keystream disclosure.

*(D5's text states the counter block unconditionally while `PRIOR-ART.md` §4.3
specifies an all-zero nonce under per-atom key derivation. ANG-20 resolves them
by making the nonce identifier-derived everywhere: D5 is then literally satisfied
in every profile and PRIOR-ART's zero nonce becomes a case that is never taken.
Zero wire cost. §16.5.)*

#### 8.7.1 MUST-SPEC #1 — the counter block. Retained.

> **ANG-21 / D5.** The 128-bit counter block MUST be constructed as
> `nonce(96) ‖ block_index(32)`, with the atom identifier occupying the
> **HIGH-order** bits and the block index the **LOW-order** bits. An
> implementation MUST NOT zero-extend the atom identifier into the low bits of
> the counter block.

Demonstrated, not asserted. `design/spikes/angstrom-counterblock/`, re-run
2026-08-02 [M]. Two adjacent 36-byte atoms, one key, AES-CTR, attacker holds
ciphertext only:

```
NAIVE   counter(atom 7) = 00000000000000000000000000000007
        counter(atom 8) = 00000000000000000000000000000008
        XOR-of-plaintexts recovered from ciphertext alone: true   <<<< KEYSTREAM REUSE

CORRECT counter(atom 7) = 00000007000000000000000000000000
        counter(atom 8) = 00000008000000000000000000000000
        XOR-of-plaintexts recovered from ciphertext alone: false
```

Three properties compound, and each is why this is a MUST and not a SHOULD:

1. **It is not occasional — it is every atom.** Atoms are numbered consecutively
   within a class. Under the naive counter, atom *V+1*'s keystream begins at
   block *V+1*, which is atom *V*'s **second** block. Every atom longer than one
   AES block (16 B) overlaps its successor, throughout the document.
2. **There is no tag to catch it.** Zero-auth has no authenticator by design.
3. **XOR-of-plaintexts is the whole break, and atoms are the ideal target.**
   Angstrom exists precisely for *stereotyped small fields* — an SSN, a call
   sign, a lat/long, an HL7 field. One crib recovers the neighbour outright.

**Why the naive reading is the one an implementer reaches for.** GCM is immune
for free: it derives `J0` from the nonce and increments only the low 32 bits, so
adjacent nonces receive disjoint counter spaces automatically. SP 800-38A CTR
hands you the counter block directly and makes non-repetition entirely your
problem [S]. The rule is wrong-by-default only for the one mode angstrom would
otherwise use, and "do the obvious thing" produces the catastrophic version.

> **ANG-22.** Conformance for ANG-21 MUST be proven by a vector pinning
> ciphertext bytes for **two adjacent atoms**. A round-trip test MUST NOT be
> accepted as evidence — both constructions round-trip perfectly, because the
> same implementation encrypts and decrypts under the same wrong counter and
> recovers the plaintext.

#### 8.7.2 What v13 actually runs

| `TAG_PROFILE` | cipher | keystream |
|---|---|---|
| `0` zero-auth | AES-256-GCM keystream, tag not computed and not emitted | `J0 = nonce ‖ 0³¹ ‖ 1`; first plaintext block under `inc32(J0)` |
| `1` angstrom-32 | AES-256-GCM, tag truncated to 32 bits | as above |
| `2` angstrom-64 | AES-256-GCM, tag truncated to 64 bits | as above |
| `3` angstrom-96 | AES-256-GCM, tag truncated to 96 bits | as above |

> **ANG-32 — zero-auth is a GCM *keystream*, not a GCM invocation.** No AEAD API
> on either target platform can emit or consume it: GCM `Seal` / `Open` always
> append and always require a tag, and WebCrypto's
> `decrypt({name:'AES-GCM', tagLength})` has no zero-tag option. A conforming
> implementation MUST produce and consume zero-auth ciphertext with an **AES-256
> counter-mode primitive** whose initial counter block is
> `inc32(J0)` = `nonce(96) ‖ 00 00 00 02` and whose counter field is the **low 32
> bits only**:
>
> ```
> Go:      cipher.NewCTR(aes.NewCipher(K), nonce ‖ 00000002)
> Browser: crypto.subtle.encrypt({name: "AES-CTR",
>                                 counter: nonce ‖ 00000002, length: 32}, …)
> ```
>
> Using a 128-bit counter field is **non-conforming** even though it agrees with
> the 32-bit form below §8.8.1's ceiling.
>
> **ANG-33.** `CIPHER = 1` names a **wire code point**, not a primitive. ANG-23
> and CONF-5 forbid emitting or accepting that code point; they do **not** forbid
> using a counter-mode primitive to realise `CIPHER = 0`'s zero-auth keystream,
> which is the only way to realise it. An implementer who reads ANG-23, §8.2,
> ANG-4 and CONF-5 as forbidding `cipher.NewCTR` has no conforming way to
> implement `TAG_PROFILE = 0` at all, which is why this is stated rather than
> left to be derived from `J0`.

Two consequences, both deliberate:

- **The ciphertext bytes are identical across all four tag profiles** for the
  same key, nonce and plaintext. One keystream implementation serves all four,
  and a vector minted at angstrom-96 pins the zero-auth ciphertext for free.
- **ANG-21 is satisfied structurally**, because `J0` places the 96-bit
  identifier-derived nonce in the high bits and `inc32` never leaves the low 32.
  The hazard exists only where an implementer builds the counter block by hand.

> **ANG-23.** `CIPHER = 1` (AES-CTR, SP 800-38A) has a reserved code point and
> MUST be rejected in v13 with `ErrUnsupportedCipher` (G24). The counter-block
> rule and its vector ship anyway, because the rule must already be binding on
> the day someone proposes enabling it — and because the vector is the only
> mechanism that can prove conformance for a construction a round-trip cannot
> test.

#### 8.7.3 Key mode

`KEY_MODE = 0` derives a distinct key per atom (§3.7.3). It is the default and it
is what makes a 32-bit tag defensible, because SP 800-38D Appendix C Table 1's
2²² invocation cap is *"across all instances of the GCM with the given key"* [S]
and with per-atom keys "the given key" covers exactly one atom.

`KEY_MODE = 1` (counter-partitioned) uses one key per class and exists for
columnar scale, where 2–3 async WebCrypto calls per atom across 500 M atoms is
not viable. It relies entirely on ANG-20's nonce rule for separation, and it is
where ANG-21 would be catastrophic if CTR were ever enabled.

Under `KEY_MODE = 1` with `TAG_PROFILE = 2` (angstrom-64), ANG-5d caps each
class key at **65,536 atoms** (`counter < 2¹⁶` narrow; `1 ≤ IV ≤ 65536` wide)
while keeping ANG-5c's 2³² decryption-invocation bound in force. Because ANG-5c
counts ordinary reads as well as failures, an uncapped class of 500 M atoms
permits only 8 full read passes per class key (and a full wide class only 1);
capping each class at 65,536 atoms yields 65,536 full read passes per class key,
costing one HKDF-Expand per 65,536 atoms and zero wire bytes. Angstrom-96 and
zero-auth have no Appendix C invocation budget and remain uncapped by ANG-5d.

#### 8.7.4 No AAD

> **ANG-24.** Angstrom passes no additional authenticated data in any profile.

RFC 9459 forbids AAD outright under AES-CTR [S], so an AAD-bearing GCM profile
next to an AAD-free CTR profile is exactly the per-mode table that breeds
implementation divergence. One rule instead: the container identity and the atom
identifier enter through the **key derivation** (§3.7.3), which is SRTP's
Implicit Header Authentication, RFC 3711 §9.5.2 [S], and the only binding
available where AAD is unavailable. It also maximises the payload usable under
§8.8.2's angstrom-32 cap, which counts AAD against the same budget.

**The limit, honestly:** derivation binding is a *confidentiality* property, not
integrity. A transplanted atom decrypts to garbage. That stops an attacker who
wants the atom to decrypt somewhere else; it does not stop one who wants it to
fail, and in zero-auth mode nothing announces that the garbage is garbage.

### 8.8 Tag length

> **ANG-25 / OF-15.** `TAG_PROFILE` is fixed for every atom in a context. A
> reader MUST NOT accept a per-atom tag length and there is no wire field that
> could express one. A t-bit tag is the leftmost t bits of the full 128-bit GCM
> tag (SP 800-38D §5.2.1.2 [S]) and comparison MUST be constant-time.

Three independent reasons, any one sufficient: SP 800-38D §5.2.1.2's single fixed
`t` per key [S]; RFC 5116 §4's prohibition on the plaintext-to-ciphertext
relation depending on tag length [S]; and D4's observation that per-atom choice
lets the weakest atom set the security level for the whole container.

Note the implementation asymmetry. Go's `cipher.NewGCMWithTagSize` refuses
anything below 12 bytes — measured in this tree, 2026-08-02: `tagSize=4` and
`tagSize=8` both return `cipher: incorrect tag size given to GCM`, `tagSize=12`
and `tagSize=16` both succeed [M] — so a Go implementation computes the full
16-byte tag and truncates and compares itself, roughly fifteen lines.

WebCrypto's `tagLength` is **specified** to accept 32 and 64, but **engine
support for sub-96-bit tags is unverified [U] and MUST NOT be assumed.** The
claim's only provenance in this tree is `design/TYPESCRIPT.md`, which asserts the
32/64/96/104/112/120/128 list and then observes that it "covers every nanoTDF
cipher mode (96–128)" — i.e. it was made about a range that never exercised a
short tag.

> **ANG-34.** A browser implementation MUST NOT depend on `tagLength` below 96.
> It MUST implement the portable construction: recover the plaintext with the
> ANG-32 counter-mode primitive, recompute the full 128-bit tag by re-encrypting
> that plaintext under AES-256-GCM with the same key and nonce, and compare the
> leftmost `T` bytes against the wire tag without early exit. No plaintext is
> released to the caller before that comparison succeeds (PB-8, ANG-31). An
> implementation MAY use `tagLength: T·8` where the engine supports it, and MUST
> report an engine that refuses it as an **unsupported-capability** error, never
> as `ErrAtomIntegrity`.

ANG-34 exists because the failure surfaces as a thrown `OperationError` inside a
decrypt call, which a bare `catch` maps to an integrity failure — so an engine
capability gap would be reported to an operator as tampering, and two browser
implementations would disagree on whether angstrom-32 is supported at all.

**Downgrade.** The tag profile is declared in the container header, which is
covered by the binding tag (§5.2) *and* folded into `K_atomroot` (OF-16), so
flipping it changes every atom key and fails closed. Inside a zero-auth context
there is nothing to strip and nothing in-band to detect anything — which is
precondition 4 of §8.8.3.

#### 8.8.1 Payload ceilings

> **ANG-26.** A context declaring `TAG_PROFILE = 1` (angstrom-32) MUST refuse at
> seal, and reject at open, any atom whose ciphertext exceeds **32 bytes**. A
> context declaring `TAG_PROFILE = 2` (angstrom-64) MUST do the same for any atom
> whose ciphertext exceeds **32,768 bytes**. In
> **every** profile an atom's ciphertext MUST NOT exceed **65,536 bytes** — refuse
> at seal, reject at open with `ErrAtomTooLarge`.
>
> **ANG-26a — the floor.** An atom's plaintext MUST be **at least 4 bytes**, and
> its ciphertext MUST equal its plaintext length exactly (`C = P`). A writer MUST
> refuse a shorter value at seal and a reader MUST reject one at open, with
> `ErrAtomTooSmall`. In the string shapes a reader MUST compute
> `P = floor(3 × chars / 4) − T` and MUST reject `P < 4` — **including any
> negative result** — with the same token, **before deriving any key**.
>
> The floor exists because a value below 4 bytes carries less entropy than the
> 4-byte identifier that accompanies it, so the atom leaks its own field width
> without protecting anything; such a field is a candidate for the bare profile's
> decision tree (§11.8), not for angstrom. It is stated here, with an id, a token
> and a vector, because it was previously asserted only in a definitions bullet
> in §8.3 and a prose opener in §8 — with a cross-reference to a section that did
> not contain it — so one implementation would silently accept a 1-byte flag that
> another refused, and the refusing one had no token to refuse with.

Ferguson's forgery advantage against a truncated GCM tag scales with message
length. The transferable law is **usable coefficients = ⌊log₂ L⌋ + 1**, where
`L = blocks(ciphertext) + blocks(AAD) + 1` [D]. With no AAD (ANG-24):

| profile | ceiling | L | coefficients | per-attempt forgery |
|---|---:|---:|---:|---|
| angstrom-32 | 32 B | 3 | 2 | ~2⁻³¹ [D] |
| angstrom-64 | 32,768 B | 2,049 | 12 | ~2⁻⁵³ [D] |
| angstrom-96 | 65,536 B | 4,097 | 13 | ~2⁻⁸⁴ [D] |

The 32-byte cap is one sentence, costs zero wire bytes, and lands angstrom-32 in
Appendix C Table 1's best row (2⁵ bytes → 2²² invocations) **by construction
rather than by luck** [S]. Without it, a 4 KB atom gives `L = 257`,
`⌊log₂ 257⌋ + 1 = 9` coefficients and **~2⁻²⁴** [D] — seven bits worse than the
capped figure, from a change no wire byte records. (`PRIOR-ART.md` §4.4 states 8
coefficients and ~2⁻²⁵ for this case; that contradicts the scaling law three
lines above and the tag-to-forgery mapping of the table, both of which the
corrected figure obeys. The correction makes the argument for the 32-byte cap
slightly stronger, not weaker.)

The 32,768-byte cap does the same job for angstrom-64. Appendix C Table 2's best
row is 2¹⁵ bytes → 2³² invocations; the next, 2¹⁷ bytes, allows only 2²⁹ [S]. A
64-bit-tag atom at the general 65,536-byte ceiling would fall in the second row,
and the 2³² that ANG-5c and ANG-27b enforce would be eight times the figure the
table permits. Capping the profile at 2¹⁵ bytes puts it in the row those
requirements cite, again by construction, and costs nothing angstrom is for: an
atom is a cell or a field, and a value over 32 KB that needs a truncated tag is
a value that should be an object. Under `KEY_MODE = 1` the difference is not
cosmetic — one read of a 500 M-atom column is ≈2²⁹ invocations under one class
key (§8.2), so the 2²⁹ row would force rotation after a single pass (and ANG-5d
subsequently caps each angstrom-64 class key at 65,536 atoms).

The 65,536-byte general ceiling is SRTP's rule adapted: *"The number of blocks of
keystream generated for any fixed value of IV MUST NOT exceed 2¹⁶"*, RFC 3711
§4.1.1 [S]. Our structural gap is 2⁹⁶ blocks (narrow) or 2⁶⁴ (wide), so the
ceiling is not load-bearing for keystream separation; it is written down because
"the gap is unreachable" is not a number and a parser needs one.

#### 8.8.2 Accepted risks, recorded rather than argued away

- **The per-attempt figure is not the operative one.** Register entry **U5**
  records a live dispute over whether a one-block angstrom-32 forgery is 2⁻³² or
  2⁻³¹ [D] — but the cumulative figure is what matters: against Appendix C's ~2²²
  decryption invocations per key, angstrom-32's honest residual is roughly
  **2⁻¹⁰ per key** (SCOPE AR1). Per-atom key derivation is why that is tolerable,
  because "per key" then means "per 10-byte cell", and no deployment reads one
  cell 4.2 million times.
- **Appendix C's guideline 3 does not fit, knowingly.** NIST requires that no
  single packet carry the meaning and that plaintext *"not be so stereotypical as
  to be guessable"* [S]. A single SSN cell is both. The motivating scenario was
  SRTP, where a forged packet is one lost video frame. Accepted with the baseline
  attached: the alternative in use today is FPE at 10 bytes with zero integrity.
- **Every Appendix C protection assumes a controlling protocol** that counts
  failures, terminates connections and forces rekeys [S]. An offline
  self-contained document has none.

  > **ANG-27.** A writer MUST refuse to emit a context with `TAG_PROFILE = 1`
  > (angstrom-32) or `TAG_PROFILE = 2` (angstrom-64) unless the caller supplies
  > an explicit **per-call attestation** naming (a) the component that counts
  > failed atom-tag verifications for this context and (b) the failure threshold
  > at which it rotates the container. The attestation MUST NOT be satisfiable by
  > a configuration file, an environment variable, or any value the SDK supplies
  > on the caller's behalf, and MUST be stored verbatim in the container metadata
  > section. Refusal is the default posture and the error is
  > `ErrShortTagUnmediated`. Where no such component exists, **angstrom-96 is the
  > only admissible profile**.
  >
  > **ANG-27b.** A reader MUST count failed atom-tag verifications **per context**
  > and MUST stop opening atoms in that context, returning
  > `ErrShortTagBudgetExhausted`, after 2²² failures under `TAG_PROFILE = 1` or
  > 2³² failures under `TAG_PROFILE = 2` (SP 800-38D Appendix C Tables 1 and 2
  > [S]). The count MUST survive process restart where the reader has durable
  > state, and a reader with no durable state MUST surface that its budget is
  > **not** enforced across restarts rather than implying it is.

  This is SCOPE G22's seventh precondition, relocated. It constrains short
  *tags*, not zero-auth — zero-auth has no tag and no failures to count, so it
  was vacuous there (§16.11). It is given machinery here because a relocation
  into a bare MUST is a relocation from a place where it was vacuous into a place
  where it is unenforced: SCOPE AR1 is explicit that this is the load-bearing
  mitigation for the ~2⁻¹⁰-per-key residual, and without a refusal, a token and a
  vector an implementation ships angstrom-32 by setting two bits in the profile
  word with nothing able to refuse it.
- **SP 800-38D Rev 1 does not exist yet.** The intent to remove sub-96-bit tags
  was announced 2024-03-05; the Rev 1 status page of 2026-06-01 states *"there is
  no actual draft document available"* [R]. Today's normative text is the 2007
  SP 800-38D, whose §5.2.1.2 permits t ∈ {128,120,112,104,96} plus 64 and 32
  *"for certain applications"* [S]. The planning consequence is the opposite of
  the draft's: angstrom-32 is available **now**, with an announced but undated
  expiry, so the profile mechanism matters more, not less. **Do not write "Rev 1
  removes sub-96-bit tags" in the present tense** (register U4).
- **Ferguson's own recommendation, which we are not following:** *"Do not use
  GCM… If other considerations dictate the use of GCM, use it only with a
  128-bit tag"* [R]. Recorded next to the FPE baseline, not instead of it.

#### 8.8.3 Zero-authentication mode

`TAG_PROFILE = 0`. No tag at all; integrity supplied *around* the atoms by a JWS
over the enclosing JSON, a signed PDF, a signed CoT object.

Against the honest baseline this is a gain, not a concession: the alternative in
these deployments is frequently FPE, which has zero authentication, and going
from undetectable forgery to a signed container is a large improvement. NIST's
Appendix C guidance assumes you could have used a longer tag; it does not
contemplate "the alternative is no integrity at all."

> **ANG-28.** A writer MUST refuse to emit a zero-auth context, with
> `ErrZeroAuthRefused`, unless it has **mechanically verified** preconditions 2,
> 3 and 6 and **received** the precondition-5 attestation. Refusal is the default
> posture. The attestation MUST be an explicit per-call argument, never a
> configuration default, and MUST name the container mechanism that supplies
> preconditions 1 and 4.

| # | precondition |
|---|---|
| **1** | **Container binding is checkable on the wire.** The container header carries a container identity bound into `K_atomroot` (§3.7.3), and the reader verifies the outer signature over that header **before** decrypting any atom. Derivation binding alone gives no in-band signal in this mode (ANG-24): a transplanted atom yields garbage with nothing to say so. The signature is what turns that into a detected failure. |
| **2** | **Explicit counter-block placement.** ANG-21 implemented and vector-pinned. |
| **3** | **The keyed policy binding is present.** §5, under `K_bind`. With no atom tag, an implicit binding whose only failure signal is an AEAD failure is invisible: a swapped policy produces garbage plaintext with nothing to detect it. Zero-auth is the mode for which the 16-byte binding is the *only* in-band check that exists. |
| **4** | **The outer signature covers the header, not only the atoms**, and verify-before-decrypt is normative. Otherwise the access-control decision itself is forgeable. With GCM that ordering is enforced inside the decrypt call and cannot be got wrong; here it is an application responsibility replicated across every consumer, forever. That is a materially weaker guarantee and is documented as one. |
| **5** | **Caller attestation.** CoT is often unsigned UDP multicast; HL7 and most device messaging likewise; parquet has no standard object signature. The SDK cannot verify a container signature it never sees, so it requires an explicit, greppable attestation that one exists. |
| **6** | **Allocate-once identifier ranges.** ANG-16, ANG-17. |

> **ANG-28b — preconditions 1 and 4 are not evaluable at seal time.** They are
> properties of the consuming deployment. A writer cannot observe whether some
> future reader verifies an outer signature before decrypting, which is precisely
> why precondition 5 exists. They are carried by the precondition-5 attestation
> and MUST be reproduced verbatim in any inventory or audit output. An
> implementation MUST NOT report them as verified.
>
> **ANG-28c — the reader half, which ANG-28 cannot supply.** A reader MUST NOT
> release the plaintext, or any partial plaintext, of any atom in a context whose
> `TAG_PROFILE = 0` unless it has **first verified a signature, supplied by the
> enclosing container, over the container header bytes, against a trust anchor
> configured out of band at the reader**. A reader that has no such signature or
> no such anchor MUST fail closed with `ErrZeroAuthUnverifiedContainer`. An
> implementation MUST NOT expose a flag, option, configuration value or API
> parameter that proceeds without it, and MUST NOT accept the caller attestation
> of precondition 5 as a substitute — that attestation is a **writer-side** gate
> and carries no evidence a reader can check.
>
> **ANG-28d.** The signature of ANG-28c MUST be verified **before** `K_atomroot`
> is derived, and the derived key MUST NOT be cached across a failed
> verification.

Without ANG-28c the mode's entire integrity story is a set of writer-side
preconditions, two of which are reader behaviours. A fully conforming zero-auth
reader would return attacker-chosen plaintext with no error and no flag — which
§3.7.3 and §8.7.4 (No AAD) both identify as the mode's defining hazard ("in zero-auth mode
nothing announces that the garbage is garbage"). §5.4's ordering discipline is
enforced by GCM inside the decrypt call in every other mode; here it is, in
precondition 4's own words, "an application responsibility replicated across
every consumer, forever", and ANG-28c is what puts a requirement behind it.

The ordering paradox and its resolution are ANG-29 (§3.7.3).

**Negative evidence, on the record.** Of the six contexts angstrom names, at most
two (signed PDF, JWS-over-JSON) plausibly satisfy precondition 1. CoT has no
signature anywhere in the stack — 10 event attributes, 5 point attributes, 15
`CotEvent` protobuf fields, 7 `Detail` fields, none of them a signature [R]. HL7
v2 likewise. FHIR `Bundle.signature` is the one real exception and it is `0..1`,
so its presence must be *checked*, not assumed. For CoT and HL7 the honest answer
is angstrom-32 with a container-bound tag, or nano at 18 B/frame.

> **ANG-35 — the v1 gate, stated as reader and writer behaviour.**
> `TAG_PROFILE = 0` is a **registered** pattern: a profile word carrying it is
> well-formed and MUST NOT be rejected with `ErrUnregisteredAtomProfile`. What
> SCOPE NG-14 withholds from v1 is *use*, on both sides:
>
> - A **writer** MUST refuse to seal a zero-auth context unless ANG-28's
>   preconditions are met, with `ErrZeroAuthRefused`.
> - A **reader** MUST refuse to open an atom from a zero-auth context unless it
>   has been explicitly configured to permit zero-auth **for the named container
>   type**, with `ErrZeroAuthNotPermitted`, stage `parse`. The permission MUST be
>   an explicit per-call or per-container-type argument, never a global default,
>   and the refusal MUST fire before any key material is touched. This is in
>   addition to ANG-28c, not instead of it.
> - An implementation MAY claim `angstrom-r` / `angstrom-w` **without**
>   zero-auth. A claim that includes it MUST say so explicitly as
>   `angstrom-zeroauth-r` / `angstrom-zeroauth-w`.
>
> This preserves NG-14 without making a well-formed profile word unparseable, so
> a v1 reader can **diagnose** a zero-auth container rather than reporting it as
> corrupt. Any claim that all four tag profiles ship in v1 contradicts NG-14.

### 8.9 Overhead, rebuilt from the wire layout

Per D7 these are rebuilt from §8.3's layouts. **The draft's figures are not
carried forward.** Every row shows its arithmetic; every row must be pinned by a
vector before it may be quoted (OF-34). All arithmetic re-derived 2026-08-02 [M].

**CIP-A** — the pinned input for every absolute figure below: plaintext `P = 10`
bytes; narrow identifier in 1–63 (one base64-int character); wide `KID` and `IV`
each in 1–63; `KEY_MODE = 0`.

`T` = 0 / 4 / 8 / 12. `b64(n) = ceil(4n/3)` unpadded: `b64(10)=14`, `b64(14)=19`,
`b64(18)=24`, `b64(22)=30` [M].

#### 8.9.1 Narrow binary — `total = s + 4 + P + T`

| profile | sigil | arithmetic | total | overhead | ratio |
|---|---|---|---:|---:|---:|
| zero-auth | no | `0 + 4 + 10 + 0` | **14 B** | **4 B** | 1.4× |
| angstrom-32 | no | `0 + 4 + 10 + 4` | **18 B** | **8 B** | 1.8× |
| angstrom-64 | no | `0 + 4 + 10 + 8` | **22 B** | **12 B** | 2.2× |
| angstrom-96 | no | `0 + 4 + 10 + 12` | **26 B** | **16 B** | 2.6× |
| zero-auth | yes | `2 + 4 + 10 + 0` | 16 B | 6 B | 1.6× |
| angstrom-32 | yes | `2 + 4 + 10 + 4` | 20 B | 10 B | 2.0× |
| angstrom-64 | yes | `2 + 4 + 10 + 8` | 24 B | 14 B | 2.4× |
| angstrom-96 | yes | `2 + 4 + 10 + 12` | 28 B | 18 B | 2.8× |

#### 8.9.2 Wide binary — `total = s + 8 + P + T`

| profile | sigil | arithmetic | total | overhead | ratio |
|---|---|---|---:|---:|---:|
| zero-auth | no | `0 + 8 + 10 + 0` | **18 B** | **8 B** | 1.8× |
| angstrom-32 | no | `0 + 8 + 10 + 4` | **22 B** | **12 B** | 2.2× |
| angstrom-64 | no | `0 + 8 + 10 + 8` | **26 B** | **16 B** | 2.6× |
| angstrom-96 | no | `0 + 8 + 10 + 12` | **30 B** | **20 B** | 3.0× |
| zero-auth | yes | `2 + 8 + 10 + 0` | 20 B | 10 B | 2.0× |
| angstrom-32 | yes | `2 + 8 + 10 + 4` | 24 B | 14 B | 2.4× |
| angstrom-64 | yes | `2 + 8 + 10 + 8` | 28 B | 18 B | 2.8× |
| angstrom-96 | yes | `2 + 8 + 10 + 12` | 32 B | 22 B | 3.2× |

#### 8.9.3 Narrow string — `total = prefix + b64(P + T)`

`prefix = 4` with the sigil (default), `2` suppressed.

| profile | sigil | arithmetic | total | overhead | ratio |
|---|---|---|---:|---:|---:|
| zero-auth | yes | `4 + 14` | **18 B** | **8 B** | 1.8× |
| angstrom-32 | yes | `4 + 19` | **23 B** | **13 B** | 2.3× |
| angstrom-64 | yes | `4 + 24` | **28 B** | **18 B** | 2.8× |
| angstrom-96 | yes | `4 + 30` | **34 B** | **24 B** | 3.4× |
| zero-auth | no | `2 + 14` | 16 B | 6 B | 1.6× |
| angstrom-32 | no | `2 + 19` | 21 B | 11 B | 2.1× |
| angstrom-64 | no | `2 + 24` | 26 B | 16 B | 2.6× |
| angstrom-96 | no | `2 + 30` | 32 B | 22 B | 3.2× |

#### 8.9.4 Wide string — `total = prefix + b64(P + T)`

`prefix = 6` with the sigil (default), `4` suppressed.

| profile | sigil | arithmetic | total | overhead | ratio |
|---|---|---|---:|---:|---:|
| zero-auth | yes | `6 + 14` | **20 B** | **10 B** | 2.0× |
| angstrom-32 | yes | `6 + 19` | **25 B** | **15 B** | 2.5× |
| angstrom-64 | yes | `6 + 24` | **30 B** | **20 B** | 3.0× |
| angstrom-96 | yes | `6 + 30` | **36 B** | **26 B** | 3.6× |
| zero-auth | no | `4 + 14` | 18 B | 8 B | 1.8× |
| angstrom-32 | no | `4 + 19` | 23 B | 13 B | 2.3× |
| angstrom-64 | no | `4 + 24` | 28 B | 18 B | 2.8× |
| angstrom-96 | no | `4 + 30` | 34 B | 24 B | 3.4× |

To any of these add the **container header**, once per container:
**161 + 1 + `c`** bytes for CIP-1 with an inline locator and a sealed policy, or
**95 + 1 + `c`** for the reference-locator / reference-policy shape (§9.4), where
`c` is the width of the `container_id` field (ANG-29a). At ANG-29b's 16-byte
derived id that is **178 B** and **112 B** [D], amortised across every atom in
the container.

#### 8.9.5 What changed, and why the draft's numbers are gone

| source | narrow-binary angstrom-32 at P=10 | why it disagrees |
|---|---:|---|
| `ATOM-MODES-DRAFT.md` §7 | 19 B | assumed a 1-byte binary sigil in the default framing |
| `ATOM-MODES-DRAFT.md` §5.1 + tag | 20 B | assumed the 2-byte sigil in the default framing |
| `PRIOR-ART.md` §6.3 | 19–20 B | carried the unresolved discrepancy forward as a range |
| **this specification** | **18 B** | D4 removes the sigil from the binary default; 20 B is the sigil-opted-in row |

Register item **U10 is closed** [M]: the 1-byte discrepancy was an undeclared
assumption about the binary sigil's width, and D4 dissolves it by making the
binary default carry no sigil at all. The sigil is 2 bytes when present, in every
shape.

String-mode figures also move, because ANG-11 forbids padding. `PRIOR-ART.md`
§4.4 gives 20 / 24 / 28 B for narrow string at zero-auth / -32 / -64 assuming
padded base64; unpadded gives **18 / 23 / 28 B** [M] — a 2 B and a 1 B saving,
and no change at angstrom-64 where `4·⌈18/3⌉ = ⌈4·18/3⌉ = 24`.

#### 8.9.6 The ≤2× frontier

The field constraint angstrom exists to meet is `total ≤ 2 × payload`. At CIP-A's
10-byte payload, the shapes that meet it are exactly [M]:

| shape | zero-auth | angstrom-32 | angstrom-64 | angstrom-96 |
|---|---|---|---|---|
| narrow binary, no sigil | ✅ 1.4× | ✅ **1.8×** | ✗ 2.2× | ✗ 2.6× |
| narrow binary, sigil | ✅ 1.6× | ✅ 2.0× | ✗ 2.4× | ✗ 2.8× |
| wide binary, no sigil | ✅ 1.8× | ✗ 2.2× | ✗ 2.6× | ✗ 3.0× |
| narrow string, sigil | ✅ 1.8× | ✗ 2.3× | ✗ 2.8× | ✗ 3.4× |
| narrow string, no sigil | ✅ 1.6× | ✗ 2.1× | ✗ 2.6× | ✗ 3.2× |
| wide string, sigil | ✅ 2.0× | ✗ 2.5× | ✗ 3.0× | ✗ 3.6× |

**The sharp result, and it should not be softened:** at a 10-byte payload the ≤2×
constraint is met by zero-auth in every shape, and by an authenticated profile in
**narrow binary only**. This is the strongest argument that zero-auth has to
exist, and it is why the draft's "1.4× with a 32-bit tag" cannot be quoted.

Overhead is a constant per shape in the two **binary** shapes: `s + k + T`,
independent of `P`, which is what satisfies SCOPE G2 there. In the two **string**
shapes it is **not** constant —
`overhead(P) = prefix + ⌈4(P+T)/3⌉ − P`, growing by approximately `P/3`. For
narrow string with the sigil at zero-auth that is 8 B at `P = 10`, 38 B at
`P = 100`, and 21,850 B at ANG-26's 65,536 B ceiling [D]. **Every absolute
overhead figure in §8.9.3, §8.9.4 and §11.1 is therefore a figure at CIP-A's
`P = 10` and MUST NOT be quoted at any other payload size.** For those shapes the
≤2× question is genuinely a statement about payload size; for the binary shapes
it is a statement about the shape.

Smallest **representable** payload meeting ≤2×, exact [M]:

| profile | narrow bin | narrow bin + sigil | wide bin | narrow str | narrow str, no sigil | wide str |
|---|---:|---:|---:|---:|---:|---:|
| zero-auth | 4 B | 6 B | 8 B | 6 B | **4 B** | 9 B |
| angstrom-32 | **8 B** | 10 B | 12 B | 14 B | 11 B | 17 B |
| angstrom-64 | 12 B | 14 B | 16 B | 22 B | 19 B | 25 B |
| angstrom-96 | 16 B | 18 B | 20 B | 30 B | 27 B | 33 B |

The unconstrained solution for narrow string with the sigil suppressed is
`P = 3` (`2 + 4 = 6 ≤ 6`), which ANG-26a's 4-byte floor makes unrepresentable;
the cell shows the floor. Every other figure in this table is the smallest
representable payload and was re-derived exactly against §8.3's formulas [M].

Read the angstrom-32 row as the deployment rule: **a binary column of 8 bytes or
more gets real integrity inside the 2× budget; a text column needs 14.** The
8-byte figure is the one §11.8's decision tree turns on.

#### 8.9.7 Against the field

For context only; sources as labelled in `PRIOR-ART.md` §6.3.

| mechanism | total for a 10 B value | ratio | integrity |
|---|---:|---:|---|
| FPE — today's stated alternative | 10 B | 1.0× | **none** [R] |
| **angstrom zero-auth, narrow binary** | **14 B** | **1.4×** | none, external only [M] |
| **angstrom-32, narrow binary** | **18 B** | **1.8×** | ~2⁻³¹/attempt [M]/[D] |
| OSCORE, 5 B payload, 0 B kid, 8-byte tag | 11–12 B | — | 2⁻⁶⁴ [R] |
| **angstrom-64, narrow binary** | **22 B** | **2.2×** | ~2⁻⁵³ [M]/[D] |
| AWS DBESDK per-field | 28 B | 2.8× | 2⁻¹²⁸ [R] |
| v13 nano `N1` frame | 28 B | 2.8× | 2⁻⁹⁶, no key id [D] |
| Parquet Modular Encryption, one GCM module (4 B length + 12 B nonce + 16 B tag = **32 B overhead**) | **42 B** | 4.2× | 2⁻¹²⁸ [R] |

Two things to say to a reviewer before they say them:

- **Nothing shipped reaches 4 B of overhead.** OSCORE — the IETF's dedicated
  constrained-device object-security format, with every incentive to be small —
  bottoms out at 11–12 B and needed a 64-bit tag to do it. The only comparator
  that reaches 4 bytes is SRTP's 32-bit auth tag, which manages it by carrying
  neither a key identifier nor a nonce, because the RTP header already supplies
  SSRC and sequence number for unrelated reasons [R]. That is exactly angstrom's
  bet: the container already located the field, so the atom carries only what the
  container cannot supply.
- **The real head-to-head is AWS DBESDK at 28 B/field, not Parquet.** Parquet's
  granule is the *page* (~1 MB default), and its "1 byte per ~30,000 bytes" claim
  depends entirely on that; per-module it is 32 B [R]. **That 32 B is
  *overhead*, not a total: at a 10-byte cell the total is 42 B, and every other
  row of the table above is a total.** Do not cite Parquet as
  evidence that per-cell encryption is cheap. Against AWS, angstrom's only
  advantage is tag truncation — say that in those words, because a reviewer will
  find their design and ask.

---

## 9. References, the bundle, and worked byte maps

### 9.1 Why references are a first-class scheme

An inline KAS URL costs roughly one byte per character on **every** object; at
one million rows a tenant hostname 34 characters longer costs 34 MB [D]. A policy
carried inline costs its whole encoding on every object in a column that shares
one policy. References move both into a shared artifact.

> **OF-20 (restated).** A reference MUST be resolvable from a self-contained
> scope — the enclosing collection header or a pre-distributed bundle. A
> conforming reader MUST NOT perform a network fetch. An unresolvable reference
> MUST fail closed with `ErrUnresolvedReference`.

Offline resolution is not an optimisation. The format exists to work with no
key-service round trip at read time; a reference requiring a fetch destroys the
single property the format is for.

### 9.2 Two kinds of reference, deliberately different

| reference | body | integrity of the resolved value |
|---|---|---|
| **KAS locator**, scheme `0x1` | opaque identifier, 1–255 bytes | the bundle's own policy binding |
| **section reference**, disposition `0x3` / `0x6` / `0x9` | **exactly 32 bytes**: SHA-256 of the resolved value's deterministic-CBOR encoding | **the content address itself** |

> **PB-16.** A section reference body MUST be exactly 32 bytes, being SHA-256 of
> the resolved value's deterministic CBOR encoding. Any other length is
> `ErrPolicyMalformed`. After offline resolution the reader MUST recompute
> SHA-256 over the resolved bytes and compare in constant time; a mismatch is
> `ErrPolicyReferenceMismatch`. An unresolvable reference is
> `ErrPolicyReferenceUnresolvable`.

**Why a content address and not an opaque id.** The binding covers the section's
wire bytes, which for a reference is the identifier — not the value those bytes
name. An opaque identifier leaves the resolved value outside every integrity
mechanism in the format, and SCOPE G14 requires the binding to cover the resolved
value. Making the identifier the digest discharges G14 through the binding
transitively, with one mechanism instead of two.

Truncating the address to 16 bytes was considered and **not taken**:
second-preimage resistance would remain at 2¹²⁸, but collision resistance drops
to 2⁶⁴, which admits a malicious writer minting one object that resolves to a
benign policy for an auditor and a permissive one for a PEP. If the byte cost
proves blocking, that is the trade to argue about explicitly (§15, OPEN-3).

**Why the locator reference is *not* a content address.** The locator names a key
authority rather than a value. Its integrity is therefore **not** the referring
object's — it is exactly the integrity of the **signature** on the bundle that
resolves it (OF-37b). A reader that resolves a locator reference from an unsigned
or untrusted bundle has the predecessor's measured locator fail-open (§5.2.1):
the object still opens, but the client's key request, and the credential it
carries, are steered to an endpoint of the attacker's choosing. DEV-1 closes that
for an inline `https` locator; OF-37b is what closes it for a reference. A
32-byte content address in the locator would cost 30 bytes per object and would
still not close it, because a content address fixes a value and the thing at risk
here is *who chose* the value.

### 9.3 The bundle

> **OF-36.** A bundle is a v13 object with payload config `0x40` and **no
> payload**. Its metadata section carries the resolution dictionary. A reader
> MUST reject a bundle that declares any byte after the header
> (`ErrTrailingData`), and MUST reject a bundle whose metadata section is absent.

The dictionary is a deterministic-CBOR map (§6.3), carried in the **metadata**
section so that it inherits the binding, the sealing option and the
size-ceiling rules already defined — no new machinery, no new parse path.

```cddl
BundleDictionary = {
  ? 1: { * bstr => ResolvedLocator },  ; locator reference id -> FULL locator
  ? 2: { * bstr => bstr },     ; 32-byte content address -> deterministic-CBOR value
  ? 3: { * uint => bstr },     ; signer index -> 33-byte compressed P-256 public key
  ? 4: { * bstr => bstr }      ; collection id -> complete collection header bytes
}

ResolvedLocator = {
  1: uint,        ; locator config octet: [7-4 key-id class][3-0 scheme].
                  ;   scheme MUST be 0x0 (https) or 0x2 (none).
                  ;   scheme 0x1 (reference) MUST be rejected — no chaining.
  2: bstr,        ; locator body, subject to OF-18 verbatim
  ? 3: bstr       ; key identifier, present iff the class nibble is non-zero,
                  ;   and then exactly the width that nibble names (OF-17)
}
```

> **OF-20a — what resolving a locator reference produces.** A wire KAS locator is
> a **triple** (config octet, body, key identifier), not a body. Resolving a
> reference therefore replaces the **entire** locator with the resolved triple.
> The referencing header's own key-id class nibble MUST be `0x0` and its own key
> identifier MUST be absent; any other combination is `ErrInvalidLocator` at
> parse. A resolved locator MUST itself be validated against §2.6.1, §2.6.2 and
> OF-18 before use, and a resolved locator whose scheme is `reference` is
> `ErrInvalidLocator` — **reference chains are not permitted**.
>
> Without OF-20a, three readings of "locator body bytes" are each defensible —
> body-only with an implied `https` scheme, a complete serialized locator, or
> body-only with the wire key-id class still applying — and the PEP profile of
> §9.4.2, which sets key-id class `0x0`, resolves under two of them to an
> authority that cannot name a key. That is the highest-volume shape in the
> format and two implementations of it could not interoperate.

Rules:

- Key 2's map keys MUST each be exactly 32 bytes and MUST equal SHA-256 of the
  corresponding value. A reader MUST verify this on load and reject the bundle
  with `ErrPolicyReferenceMismatch` if any entry fails.
- Key 3's values MUST be 33-byte compressed SEC1 points and are validated per
  KS-11 on use.
- Key 4's values MUST each parse as a complete v13 header whose own binding
  verifies before any frame is opened under it (SN-26).
- A dictionary exceeding the 65535-byte section ceiling (OF-23) is a writer
  error. A deployment at that scale shards bundles by scope; sharding is a
  deployment concern and this specification defines no shard index.

> **OF-37.** A bundle carries its own policy section and its own binding tag, and
> a reader MUST verify that binding before trusting any dictionary entry. **The
> binding proves only that the bundle is internally consistent under the object
> secret of whoever encapsulated it. It does not establish authorship, and it
> creates no cryptographic relationship to the object that refers into the
> bundle** — that object's agreement, object secret and `K_bind` are all
> different. Any party holding the bundle recipient's public key can mint a
> bundle whose binding verifies perfectly.
>
> **OF-37b.** A bundle carrying dictionary key `1` (locator references) or key
> `3` (signer public keys) MUST carry a writer signature (§10.1), and a reader
> MUST verify it against a public key **configured at the reader out of band**. A
> reader MUST reject such a bundle with `ErrWriterSignatureRequired` if the
> signature is absent, and with `ErrSignatureInvalid` if it does not verify
> against a configured key. A reader MUST NOT accept a signer public key from key
> `3` of a bundle that it validated using a signer public key from key `3` of any
> bundle.
>
> **OF-37c.** Dictionary key `2` (content addresses) needs no signature: every
> entry is self-verifying against the 32-byte address that the referring object's
> own binding covers (PB-16). Key `4` (collection headers) needs none either:
> each header carries its own binding, verified per SN-26.

OF-37b closes two attacks that OF-37 alone does not. **Signer substitution:**
writer-signature class `0x00` carries a 2-byte index and resolves the actual
verification key from dictionary key 3, so an attacker who supplies a bundle maps
that index to their own key and every OF-29 untrusted-ingest check passes on a
forged object — the `INSERT`-passthrough attack OF-29 exists to stop, re-opened
one level up. **Locator redirection:** under scheme `0x1` the object's binding
covers only the opaque reference id, and the id→locator mapping lives in the
bundle, so an unauthenticated bundle reinstates the predecessor's measured
locator fail-open (§5.2.1) on the highest-volume shape in the format.

**DEV-2 — the bundle has no magic of its own.** SCOPE G26 scopes the bundle as an
artifact with "its own magic and profile". This specification gives it magic
`L1M` and profile `0x40`. The reason is that a distinct magic makes the probe a
multi-way table instead of the single three-byte comparison OF-3 rests on, and it
would duplicate the entire header parser for an artifact whose contents are
already three v13 sections. Recorded as a deliberate deviation so it is
re-decided, not inherited.

### 9.4 Worked byte maps

Two objects, byte by byte. These are the shapes an implementer should build
first. Both are **derived from the layouts above [D]** and every row is subject
to OF-34.

**CIP-1** — the pinned canonical input for standard and nano: suite `0`; no
metadata, key-access or writer signature; KAS URL `kas.example.com/kas/v13/rwp`
(27 bytes); 8-byte key identifier; CIP-1 policy, 49 B deterministic CBOR [M];
10-byte plaintext.

#### 9.4.1 Standard, profile `S1`, inline `https` locator, **sealed** CBOR policy

| offset | width | field | value |
|---:|---:|---|---|
| 0 | 3 | magic + version | `4C 31 4D` |
| 3 | 1 | binding config | `00` — suite 0, no optional sections |
| 4 | 1 | payload config | `10` — profile `S1` |
| 5 | 1 | locator config | `20` — key-id class `2` (8 B), scheme `0` (https) |
| 6 | 1 | locator body length | `1B` — 27 |
| 7 | 27 | locator body | `kas.example.com/kas/v13/rwp` |
| 34 | 8 | key identifier | 8 bytes, exact, unpadded |
| 42 | 1 | policy descriptor | `21` — policy sealed ‖ det-CBOR |
| 43 | 2 | policy body length | `00 41` — 65 |
| 45 | 65 | policy body | ciphertext(49) ‖ tag(16) |
| 110 | 16 | policy binding | `HMAC-SHA256(K_bind, bytes 0..109)[0:16]` |
| 126 | 33 | encapsulated key | `02`\|`03` ‖ X(32) |
| **159** | | **end of header** | |
| 159 | 3 | payload length | `00 00 16` — 22 = ciphertext(10) + tag(12) |
| 162 | 10 | ciphertext | |
| 172 | 12 | tag | |
| **184** | | **end of object** | |

Header **159 B**, object **184 B**, overhead **174 B** [D]. The bound range is
bytes `0..109` inclusive — one contiguous slice, MACed in place.

With a **plaintext** policy (descriptor `11`, body 49 B) the header is **143 B**
and the overhead **158 B** [D].

#### 9.4.2 Standard, profile `S1`, PEP shape — locator and policy both by reference

| offset | width | field | value |
|---:|---:|---|---|
| 0 | 3 | magic + version | `4C 31 4D` |
| 3 | 1 | binding config | `00` |
| 4 | 1 | payload config | `10` — profile `S1` |
| 5 | 1 | locator config | `01` — key-id class `0` (absent), scheme `1` (reference) |
| 6 | 1 | locator body length | `02` |
| 7 | 2 | locator body | opaque reference id |
| 9 | 1 | policy descriptor | `31` — policy reference ‖ det-CBOR |
| 10 | 2 | policy body length | `00 20` — 32 |
| 12 | 32 | policy body | SHA-256 content address |
| 44 | 16 | policy binding | `HMAC-SHA256(K_bind, bytes 0..43)[0:16]` |
| 60 | 33 | encapsulated key | |
| **93** | | **end of header** | |
| 93 | 3 | payload length | `00 00 16` |
| 96 | 22 | ciphertext ‖ tag | |
| **118** | | **end of object** | |

Header **93 B**, object **118 B**, overhead **108 B** [D].

The 2-byte locator body at offset 7 is a reference id that resolves, per OF-20a,
to a **complete `ResolvedLocator` triple** — config octet, body and key
identifier — not to a body alone. The header's own key-id class nibble is `0x0`
and its own key identifier is absent, which OF-20a requires; the resolved
triple's key identifier is what names the key. `canonical-standard-s1-pep-offsets`
pins the resolved triple's bytes alongside the object's.

> The 108 B figure is **not** the deployment's whole cost. Both references
> resolve against a bundle, and the honest figure is
> `108 B + (bundle bytes / objects sharing the bundle)`. **It MUST be quoted that
> way.**

> **This row supersedes SCOPE G1's 73 B PEP profile**, which was measured on the
> superseded tree with an 8-byte unkeyed binding and a 2-byte opaque policy
> identifier. The three deltas are: binding 8 → 16 B (+8), policy reference 2 →
> 32 B (+30), and the layout differences of the clean break. G1's ceiling must be
> re-declared against this layout before it is quoted (§15, OPEN-3).

#### 9.4.3 Derived overhead accounting

Every figure is arithmetic from §2.1's widths and §2.4.1's framing [D]. Every row
requires a vector (OF-34).

Every **absolute** row carries a stable kebab-case `row id`. CONF-35's coverage
gate is bidirectional against these ids and against nothing else.

| row id | configuration | header | framing | total overhead |
|---|---|---:|---:|---:|
| `std-s1-inline-sealed` | standard `S1`, inline locator + kid, **sealed** CBOR policy | 159 | 15 | **174** |
| `std-s1-inline-plain` | standard `S1`, inline locator + kid, **plaintext** CBOR policy | 143 | 15 | **158** |
| `std-s1-ref-ref` | standard `S1`, both by reference (PEP shape) | 93 | 15 | **108** |
| `std-s2-inline-sealed` | standard `S2`, inline locator + kid, sealed CBOR policy | 159 | 24 | **183** |
| `nano-n1-hdr-inline-sealed` | nano `N1` collection header, inline locator, sealed policy | 159 | — | 159 once |
| `nano-n1-hdr-ref-ref` | nano `N1` collection header, both by reference | 93 | — | 93 once |
| `nano-n1-frame` | nano `N1` per frame | — | 18 | **18** |
| `nano-n2-frame` | nano `N2` per frame | — | 23 | 23 |
| `nano-n3-frame` | nano `N3` per frame | — | 27 | 27 |
| `nano-n4-frame` | nano `N4` per frame | — | 32 | **32** |
| `angstrom-hdr-inline-sealed` | angstrom container header, inline locator, sealed policy, `container_id` of `c` bytes | 161 + 1 + `c` | — | once |
| `angstrom-hdr-ref-ref` | angstrom container header, both by reference, `container_id` of `c` bytes | 95 + 1 + `c` | — | once |
| `bundle-cip1-plain-dict` | bundle, payload-less, plaintext policy, one pinned 64 B dictionary body | 210 | — | 210 once |
| `bundle-cip1-sig-idx` | as above plus a bundle-indexed writer signature | 277 | — | 277 once |
| `bundle-cip1-sig-inline` | as `bundle-cip1-plain-dict` plus an inline-key writer signature | 308 | — | 308 once |

The three `angstrom-hdr-*` rows are parameterised on `c` because ANG-29a makes
`container_id` a variable-width wire field. Their vectors pin `c = 16`
(ANG-29b's `SHA-256(content)[0:16]`), giving 178 B and 112 B respectively; a
vector at any other `c` MUST state it.

**Additive modifiers — these are deltas, not rows.** They carry no row id and
**CONF-35 does not apply to them**. They MUST NOT be added to any `bundle-*` row,
whose metadata section is already counted (OF-36).

| modifier | delta |
|---|---|
| + metadata section (CBOR, plaintext), body `M` bytes | `+3 + M` |
| + key-access section (CBOR, plaintext), body `K` bytes | `+3 + K` |
| + writer signature, bundle-indexed signer | `+67` |
| + writer signature, inline signer key | `+98` |
| + angstrom per atom | §8.9 |

A delta is not a figure and OF-34 does not apply to it; what OF-34 gates is the
absolute row a delta is applied to.

> **The predecessor's measured 149 B standard object is struck.** It is not
> comparable field by field to the rows above: the binding grew from 8 to 16
> bytes, the 3-byte payload IV was removed, the ephemeral point moved, and the
> locator and policy contents differ. **Quoting 149 B against this layout is an
> error.** The predecessor's own draft and its own summary table disagreed by one
> byte across three rows [D]; that class of drift is what OF-34 exists to stop.

**Amortization worked example** [D], `N1`, PEP-shape header (93 B), 1,000 frames
of 64 B:

```
1,000 standard S1 objects :  1000 × (93 + 15 + 64)  =  172,000 B
one N1 collection         :  93 + 1000 × (18 + 64)  =   82,093 B
saving                    :  89,907 B  =  52.3 %
amortized frame overhead  :  18 + 93/1000  =  18.093 B
```

SCOPE G3 quotes 82,191 B for a **different** shape — an inline-locator collection
header, which SCOPE itself measures at 131 B, giving `131 + 82,000 = 82,131 B`,
not 82,191 B. **G3's number is superseded** and must be re-declared against this
table **naming the header shape** (§16.34). The v13 figure for G3's own
inline-locator shape is `159 + 82,000 = 82,159 B`.

---

## 10. Writer authentication and keyless inspection

### 10.1 The writer signature — present iff binding config bit 5

```
  off  width  field
  ---  -----  -------------------------------------------------
   +0    1 B  signer class
   +1  2/33 B signer identity, width from the class
   +N   64 B  ECDSA P-256 signature, raw fixed-width r ‖ s, low-S
```

| signer class | identity | width | total field |
|---:|---|---:|---:|
| `0x00` | signer index into the resolution bundle (§9.3 key 3) | 2 B | 67 B |
| `0x01` | inline compressed P-256 public key | 33 B | 98 B |
| `0x02`–`0xFF` | **reserved; MUST reject** | — | — |

**Signed input.** The signature covers **every byte of the object that precedes
the signer-class byte** — magic, both configuration bytes, the angstrom profile
word when present, the locator, all present sections, the binding tag, and the
encapsulated key. Including the binding tag is what makes the signature
**object-unique** rather than transplantable between objects sharing a policy.

This is the direct answer to NG-15's finding: DSP's assertion signature covers
`{signer_index, assertion-minus-binding, SHA-256(policy)}` with **no object
identity** [V], so under a PEP profile where one policy is referenced by every
cell in a column, every assertion in that column is interchangeable with every
other. v13 ships exactly one signature mechanism and it is object-unique.

```
sig = ECDSA-P256-SHA256( sk_writer, bytes[0 .. offset(signer class) − 1] )
```

> **OF-28b — what the signature does not cover.** The signature covers the header
> and **nothing else**. The payload, the payload length field, every nano frame
> and every angstrom atom are outside it, as they are outside the binding
> (PB-31). A party holding the object secret can therefore re-encrypt arbitrary
> plaintext under `K_payload` and emit an object carrying the original signer's
> **valid** signature over the original policy: the ciphertext is fresh, the
> header is untouched, and the signature verifies. A verifier MUST report the
> result as *"this signer wrote this header, including this policy"* and MUST NOT
> report it, name it, or document it as attestation of the object's **content**.
> An API MUST NOT expose the verification result under a name such as `Verified`,
> `Authentic` or `Trusted` without that qualification.
>
> The residual is **accepted rather than closed**: covering the payload would
> require the signature to follow it, which moves the field out of the header,
> breaks OF-9's presence-bit ordering for streamed nano collections, and makes
> the field unreachable to a header-only `Inspect`. A deployment that requires
> content attribution obtains it from a signature applied by the enclosing
> transport or container over the whole object, not from this field. That the
> re-encryption is nonce reuse under `K_payload` costs the forger nothing — they
> already hold the plaintext — and is undetectable by any reader who does not
> hold both objects.

> **OF-28.** An ECDSA signature is exactly **64 octets**: `r ‖ s`, each a 32-octet
> big-endian integer with leading zeros preserved. ASN.1 DER MUST NOT be emitted
> and MUST NOT be accepted; a signature field of any width other than 64 is
> `ErrSignatureMalleable`, and a verifier MUST NOT attempt a DER parse.
>
> Let `n` be the P-256 group order
> `ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551` [M]. A
> verifier MUST reject, with `ErrSignatureMalleable`:
> - `r == 0`, `s == 0`, `r ≥ n` or `s ≥ n`;
> - any signature with `s > (n − 1) / 2` ("high-S").
>
> A producer MUST emit `s ≤ (n − 1) / 2`, negating `s` to `n − s` where its
> signing primitive returns the high value. `(r, n − s)` is a valid signature over
> the same message, so this is a **normalization, not a re-sign**.
>
> **Neither target platform does this for you.** Measured in this tree,
> 2026-08-02: `crypto/ecdsa.Sign` on P-256 produced a high-S signature in
> **100 of 200** trials [M]; WebCrypto's ECDSA likewise returns raw `r ‖ s` with
> `s` unnormalized. Both platforms' *verifiers* accept high-S, so a verifier that
> delegates the check has no check. The boundary is written out because
> implementations that state only "low-S" disagree at exactly one value of `s`.

The predecessor shipped a length-prefixed encoding that disagreed with its own
spec's fixed 64-byte form [V], so an implementer following the written spec
produced objects nobody could read. Fixed width plus a single canonical `s` also
removes signature malleability as a second spelling of one signed object.

> **OF-29.** An ingest path that accepts objects from a producer it does not
> control MUST require this field and MUST reject an unsigned object with
> `ErrWriterSignatureRequired`.

OF-29 exists because keyless header inspection is unauthenticated by
construction: its only integrity check is a MAC under a key derivable only after
the object secret is recovered. A shipping deployment makes the header the
priority-1 policy source on an `INSERT` passthrough that stores client bytes
verbatim [V] — an attacker mints a well-formed object whose plaintext policy
names low-sensitivity attributes, the proxy stores it verbatim and derives its
row policy from a list the attacker chose. **No key is needed and no binding is
ever checked, because the attacker never intends anyone to open the object.**

> **OF-38.** The writer signature is presence-flagged and OPTIONAL in every other
> context. It is not required on objects from a trusted producer.

That closes the question of whether the signature is universally mandatory. The
consequence is conformance-shaped and is CF7's two-tier design: ECDSA cannot be
byte-reproduced, because the Go implementation hedges its per-signature nonce
with entropy the caller cannot supply [V]. **Signed objects are therefore covered
by `open` and `reject` vectors and by recipe-and-verdict tests, never by `seal`
vectors** (CONF-43). Making the signature universally mandatory would have
demoted the entire format's conformance suite to recipe-and-verdict; making it
presence-flagged confines that to the signed subset.

### 10.2 Keyless inspection

`Inspect` parses a header, validates its encoding, and returns the policy without
any key material and without any network access. It is what UC2 depends on and it
is what G4 requires.

> **OF-30 / PB-32.** The result of keyless header inspection MUST be returned
> with an explicit authenticity flag, and MUST NOT be the sole basis for an
> authorization or policy-persistence decision unless a writer signature
> verified.

| policy disposition | `Inspect` returns |
|---|---|
| `0x11` plaintext | the full FQN list, `Authenticated: false` unless a writer signature verified |
| `0x21` sealed | `PolicyEncrypted: true`, `Policy: nil`. MUST NOT infer anything from the ciphertext |
| `0x31` reference | the resolved policy if the bundle is held **and its content address verifies**, `Authenticated: false`; `ErrPolicyReferenceMismatch` if it does not; `ErrUnresolvedReference` if no bundle is held |

`Inspect` MUST run §5.4 steps 1, 2 and 3 — the full parse, the writer-signature
verification when the field is present, and, for a plaintext policy, the
determinism and normalized-form checks — because all three precede any use of key
material. For a **reference** policy it MUST additionally run step 7's content
address check, which is a SHA-256 and a constant-time comparison over bytes the
caller already holds and needs no key material either. It MUST NOT run steps 4, 5,
6 or 8.

Placing the address check inside `Inspect` matters because `Authenticated: false`
means "the binding was not checked". It does **not** mean "these bytes may not be
the bytes this object names", which is a different and much larger claim; a
resolved reference returned without its address verified would silently assert
the second.

**Why `Authenticated: false` is structural and not a gap to be patched.**
`K_bind` is available only after the key agreement (§3.6.2), so a keyless reader
cannot verify the binding. Keyless *authenticated* inspection is the writer
signature and nothing else.

> **PB-21 (restated).** A caller MUST NOT be able to read "no attributes,
> therefore unrestricted" out of a v13 object. A policy with zero namespaces,
> attributes or values is malformed, not public.

---

## 11. The bare profile (format-preserving encryption)

> ### ⛔ THIS SECTION IS BLOCKED AND MUST NOT SHIP
>
> **Blocking item: register entry U3 — "SP 800-38G Rev 1 finalised" is [U].** Two
> researchers independently failed to confirm finalisation;
> `/pubs/sp/800/38/g/r1/final` returned 404 on their pass [U]. Until U3 closes,
> this section MUST NOT be published, and no implementation may claim conformance
> to it.
>
> **U3 blocks this section only.** It does not block standard mode, nano mode or
> angstrom (D9.4, D10). The three modes ship without it. It blocks no vector in
> §12 other than the `bare/*` set: vectors pin bytes, and bytes do not change
> with the validation status of the document that describes them.
>
> **Why a citation blocks a technical section.** Every *technical* requirement
> below is deliberately set to the stricter of the 2016 final and the Rev 1
> second public draft, so no outcome of U3 can change a MUST here (§11.7.2). What
> U3 blocks is the **citation**: the two documents disagree on which algorithms
> exist and on the minimum domain, so a reader cannot be told which document
> governs until finalisation is known. Shipping a wrong normative citation is the
> exact defect class this format exists to eliminate.
>
> **To close U3:** determine whether SP 800-38G Rev 1 is final. Then (a) fix the
> citation in §11.7, (b) re-check the minimum domain in §11.5 against the
> finalised text, (c) re-check the FF1 AES key sizes in §11.4.2, (d) re-check the
> CAVP status in §11.7.3. If any of (b)–(d) is *stricter* than what is written
> here, this section is amended before it ships. If any is *laxer*, this section
> does not change.

### 11.1 What it is, and what it is not

The bare profile encrypts a value **in place, with zero expansion**, using
format-preserving encryption. A 9-digit SSN goes in; 9 digits come out. There is
no header, no magic, no version byte, no key identifier, no nonce, no tag and no
binding **in the protected bytes**. There is nothing there but ciphertext that
looks exactly like plaintext.

It is therefore **not a mode**.

| | standard | nano | angstrom | **bare** |
|---|---|---|---|---|
| self-contained object | yes | yes | atom + container header | **no** |
| magic `L1M` present | yes | yes | in container header | **no, anywhere in the data** |
| key identity | in-band | in-band | in-band (KID) | **sidecar only** |
| policy binding | in-band | in-band | container header | **sidecar only** |
| integrity of the protected value | 2⁻⁹⁶ | 2⁻⁹⁶ | 2⁻³²/2⁻⁶⁴/2⁻⁹⁶, or external | **none. zero. §11.2** |
| expansion | 174 B [D] | 18 B/frame [D] | 4–26 B/atom [D] | **0 B** |

> **BARE-1.** The profile is named the **bare profile**. An implementation MUST
> use that name in its public API, its documentation and its error strings. It
> MUST NOT be named as a mode, MUST NOT be numbered alongside the three modes,
> and MUST NOT be presented in a mode-selection enum.
>
> **BARE-2.** Documentation MUST state, at the point of first mention, that the
> bare profile is a **migration on-ramp and not a destination**: it is what a
> deployment uses *while a schema change is scheduled*.

The name is adversarial on purpose. "Bare" makes an implementer check twice; a
neutral name like `fpe` or `inplace` reads as a peer of the three modes, and it
is not one.

**Why it is in scope at all.** A `CHAR(9)` column that cannot be widened has
exactly two options today: plaintext, or FPE. Declining to specify FPE does not
make the column wider — it makes the deployment pick an unreviewed FPE library
with a hardcoded key. D9: *decide deliberately, or it arrives by accident.*

**Superseded document note.** SCOPE NG-19 records "**Decided: no**" for
format-preserving in-place encryption. That entry is **stale**; D9 scopes the
bare profile in, fenced. D9 wins. NG-19's *order-preserving* clause stands: v13
defines no order-preserving mode in any configuration.

The bare profile has **no profile identifier** in §2.4.1's registry, because bare
ciphertext is not a v13 object. Its sidecar is an ordinary standard-mode object
(`S1` or `S2`).

### 11.2 It has zero integrity. What that means operationally.

> **The bare profile provides confidentiality only. It provides no integrity, no
> authenticity, no key commitment and no tamper detection of any kind. Every
> string of the right shape is a valid ciphertext, and it decrypts — silently,
> with no error, ever — to some value in the domain.**

There is no tag because there is no room for one. That is not an oversight to be
fixed later; it is the definition of zero expansion. The consequences below are
**not hypothetical failure modes**. They are the guaranteed behaviour of a
correct implementation.

| an attacker or an accident does this | what happens | what any component detects |
|---|---|---|
| flips one bit / changes one digit in the cell | decrypts to a **different, valid, in-domain value** | **nothing** |
| overwrites the cell with any 9 digits they like | decrypts to some SSN | **nothing** |
| copies a cell from row A into row B (constant tweak) | row B now reads back **A's true plaintext** | **nothing** |
| copies a cell from row A into row B (record-bound tweak) | row B reads back an unrelated in-domain value | **nothing** |
| restores an old backup of the column against the current sidecar | every cell reads back a wrong, valid value | **nothing** |
| decrypts under the wrong key epoch, or an entirely wrong key | every cell reads back a wrong, valid value | **nothing** |
| truncates or pads the value | out of domain → **named refusal** (BARE-39) | shape only, never content |

> **BARE-3.** A deployment MUST NOT have two key epochs live over one
> bare-protected column at the same time. There is no room for an epoch marker
> and no way to detect decryption under the wrong epoch, so rekeying a bare
> column MUST be an atomic **whole-column rewrite**, never a lazy or rolling
> migration.
>
> **BARE-4.** A deployment MUST NOT expose a bare-profile decryption path to
> untrusted input. Zero integrity plus a reachable decrypt is a decryption oracle
> over a domain of 10⁹–10¹⁰; an adversary who can submit chosen ciphertexts and
> observe *any* downstream effect recovers plaintexts directly.
>
> **BARE-5.** Backup, restore, replication and point-in-time-recovery procedures
> MUST move the column and its sidecar **together and atomically**. Restoring one
> without the other yields a column of plausible, wrong, undetectably wrong
> values.
>
> **BARE-6.** An implementation MUST NOT report, log or return any indication
> that a bare-profile decryption "succeeded" or "verified". It did neither. It
> deciphered. `Decipher`, not `Open`; no boolean named `valid`; no log line
> containing the word `verified`.

**The honest mitigation is not a mitigation.** The only real fix for any row of
that table is a value that carries a tag — which is a value that got wider. That
is the schema change, and that is why §11.8's decision tree exists.

### 11.3 Preconditions — angstrom's six, plus two

Angstrom's zero-authentication mode is gated on six preconditions (ANG-28).
**Bare has strictly less integrity than zero-auth angstrom** — zero-auth angstrom
at least carries a key identifier and a container binding on the wire, and bare
carries nothing at all — so bare cannot have a laxer gate (D9.2).

> **BARE-7.** A writer MUST refuse to emit bare-profile ciphertext unless **all
> eight** preconditions below hold. Refusal is the default posture. The gate MUST
> NOT be satisfiable by a configuration file default, an environment variable, or
> any value the SDK can supply on the caller's behalf.

| # | precondition | how it is satisfied for bare |
|---|---|---|
| 1 | Container binding checkable on the wire | Impossible in-band — bare has no wire bytes. Satisfied instead by the mandatory sidecar (§11.3.1), whose descriptor names the exact column. **This is a materially weaker substitute and §11.3.3 records the residual.** |
| 2 | Explicit counter-block placement | **Not applicable.** FF1 is not a counter mode; ANG-21 does not apply. Recorded rather than dropped, so nobody reasons that its absence means the hazard was missed. |
| 3 | Keyed policy binding present | The sidecar carries the §5 binding under `K_bind`. Bare MUST NOT be emitted against a sidecar whose binding is absent or unkeyed. |
| 4 | Outer signature covers the header; verify-before-decrypt normative | The signed container MUST cover the sidecar object. §11.3.2 makes sidecar verification mandatory and orders it before the first cell is deciphered. |
| 5 | Explicit, greppable caller attestation | BARE-8, BARE-9. |
| 6 | Allocate-once key ranges | One sidecar per `(column, key_epoch)`, allocated once; a key epoch is never re-scoped over a different column (BARE-3). |
| **7** | **Resolvable sidecar** | BARE-10, BARE-13. New to bare — angstrom has a container header. |
| **8** | **Registered domain at or above the floor** | BARE-24, BARE-27. New to bare. |

**On SCOPE G22's seventh angstrom precondition (enforceable failure counting):**
it is **vacuous here and MUST NOT be listed as satisfied**. There is no
verification, so there are no failures to count. This is not bare clearing a bar
— it is bare being below the bar's reach. Any conformance checklist that ticks
G22.7 for the bare profile is wrong.

> **BARE-8.** The caller MUST supply a non-empty attestation string. The SDK MUST
> NOT generate, default, template or infer it. It MUST be stored verbatim in the
> sidecar descriptor and reproduced in any inventory or audit output.
>
> **BARE-9.** The attestation MUST name (a) the signed container or compensating
> control that supplies integrity around the data, and (b) the tracking
> identifier for the scheduled schema change that retires the bare profile for
> this column.

Requirement (b) is the fence that keeps an on-ramp from becoming a destination. A
deployment that cannot name a ticket has not scheduled the change, and a bare
column with no scheduled change is a permanent unauthenticated column. The string
is required to be greppable so that "which of our columns have no integrity?" is
a text search, not an investigation.

#### 11.3.1 The mandatory sidecar

> **BARE-10.** Every bare-protected column MUST have exactly one resolvable
> sidecar per `(column_id, key_epoch)`. A writer MUST refuse to emit a single
> byte of bare ciphertext unless it holds a sidecar it has already written,
> resolved and verified in this operation.
>
> **BARE-11.** The sidecar MUST be a complete, conforming v13 **standard-mode
> object** (§7). Its plaintext payload MUST be the descriptor of §11.3.1.1 and
> nothing else. It MUST carry the policy that governs the protected column, and
> its policy binding MUST verify.

The key **is** identified, the policy **is** bound, and the binding **is** keyed
— just not in-band. Making the descriptor the sidecar's *payload* gives the
parameters real cryptographic protection: the descriptor is sealed under
`K_payload` with a 96-bit tag, and the policy is bound under `K_bind`. **The data
has no integrity; the parameters that govern the data have full integrity.** Those
are different claims and MUST NOT be conflated in any summary of this profile.

##### 11.3.1.1 The descriptor

Deterministic CBOR per §6.3, integer keys.

| key | name | type | value |
|---:|---|---|---|
| 1 | `desc_version` | uint | `1`. Any other value → `ErrBareUnsupportedDescriptor` |
| 2 | `algorithm` | uint | §11.4.1 registry. Only `1` accepted in v1 |
| 3 | `domain` | uint | §11.6 registry id |
| 4 | `tweak_mode` | uint | `1` record-bound, `2` column-constant (§11.4.3) |
| 5 | `tweak_ref` | tstr (mode 1) / bstr (mode 2) | mode 1: the container-scoped name of the field supplying the tweak. mode 2: the literal constant tweak octets |
| 6 | `column_id` | tstr | container-scoped identity, e.g. `public.persons.ssn` |
| 7 | `key_epoch` | uint | monotonic; BARE-3 |
| 8 | `attestation` | tstr | BARE-8, verbatim, non-empty |
| 9 | `nulls_present` | uint | `0` or `1` — see PB-24: major type 7 is forbidden, so booleans are encoded as small unsigned integers |

> **BARE-12.** A reader MUST reject a descriptor with any required key absent,
> any unrecognised key present (`ErrUnknownPolicyField`), or a re-encode under
> §6.3 that differs bytewise from the received bytes (`ErrNonDeterministicCBOR`).

**Radix and length are deliberately absent.** They are implied by `domain`, and
the registry is their single source. A redundant copy on the wire is a second
place for them to be wrong, and a reader that trusts the copy over the registry
is a reader an attacker can retarget by editing one integer.

##### 11.3.1.2 Resolvability

> **BARE-13.** "Resolvable" means: every party that can read the protected column
> can obtain and verify the sidecar using **only** the credentials and network
> reach it already needs for the column itself. A writer MUST verify
> resolvability by actually resolving the sidecar it just wrote, from the
> reader's configured resolution path, before emitting ciphertext. A
> configuration value asserting that a sidecar exists is not resolution.

An unresolvable sidecar is a column of permanently unrecoverable data that looks
like readable data. The failure is silent until someone tries to decipher, which
may be years later.

#### 11.3.2 Verification order — the only integrity check in the profile

> **BARE-14.** Before deciphering the first cell of a column, a reader MUST, in
> this order:
> 1. Resolve the sidecar for `(column_id, key_epoch)`.
> 2. Parse it and perform key agreement (§3).
> 3. **Verify the §5 policy binding.** Fail closed with
>    `ErrPolicyBindingMismatch`.
> 4. Open the sealed payload and recover the descriptor. Fail closed with
>    `ErrIntegrity`.
> 5. Check `desc_version`, `algorithm`, `domain` and `tweak_mode` against this
>    specification. Fail closed by name.
> 6. Only then derive `K_bare` and decipher.
>
> A reader MUST NOT decipher any cell if any step fails.
>
> **BARE-15.** A reader that caches a resolved sidecar MUST key the cache on
> `(column_id, key_epoch)` and MUST re-run steps 3 and 4 on every cache load. It
> MUST NOT cache across key epochs.

Steps 3 and 4 are the **entire** cryptographic integrity surface of the bare
profile. Skipping them — a reasonable-looking optimisation, since the descriptor
rarely changes — leaves the construction with no integrity check anywhere.

#### 11.3.3 Residual: the cell↔sidecar binding is schema-level only

Recorded, not papered over. The ciphertext carries **zero** bytes, so nothing in
a cell points at its sidecar. The association is positional: *this column* uses
*that sidecar*.

- An adversary with write access to the schema or the resolution path who swaps
  two columns' sidecars causes both columns to read back wrong, valid values, and
  **no check detects it**. Precondition 1 is satisfied in name, not in strength.
- `column_id` in the descriptor is a **stated intent**, not an enforced binding.
  An attacker who can swap sidecars can also write the `column_id` they want.

> **BARE-16.** A reader that resolves a sidecar whose `column_id` does not equal
> the column it is reading MUST fail closed with `ErrBareColumnMismatch`. **This
> catches accidents. It does not catch attacks, and MUST NOT be documented as if
> it does.**

### 11.4 The algorithm: FF1 only, never FF3-1

#### 11.4.1 Algorithm registry — closed

| id | algorithm | verdict |
|---:|---|---|
| 0 | — | reserved; MUST reject |
| **1** | **FF1 with AES-256** | **the only accepted value in v1** |
| **2** | **FF3** | **PERMANENTLY REJECTED** — `ErrBareFF3Rejected` |
| **3** | **FF3-1** | **PERMANENTLY REJECTED** — `ErrBareFF3Rejected` |
| 4–255 | — | reserved; MUST reject |

> **BARE-17.** A writer MUST NOT emit `algorithm` other than `1`. A reader MUST
> reject every other value. Ids `2` and `3` are permanently allocated as
> **rejected**; a future revision MUST NOT reassign them to any algorithm.

Ids 2 and 3 are burned rather than left unassigned so that an implementation
meeting an FF3-family descriptor returns a *specific* error naming FF3, instead
of a generic "unknown algorithm" a developer will read as version skew and work
around.

**Why FF3 and FF3-1 are refused outright.** FF3 was broken (Durak–Vaudenay). NIST
issued FF3-1 in 2019 as the fix. FF3-1's tweak schedule was then attacked by
Beyne, and FF3-1 is **deleted** in the SP 800-38G Rev 1 second public draft [R].
The 2019 fix lasted six years. An entire algorithm family in this standard has
been broken twice, and vendors shipping FF3-1 since 2019 have no approved forward
path [R]. There is no configuration, no compatibility flag and no deployment
argument that admits it here.

Most general-purpose FPE libraries expose FF1 and FF3-1 side by side, and several
default to FF3-1 because it is faster. **An implementation MUST pin FF1
explicitly at the call site and MUST NOT rely on a library default.**

#### 11.4.2 Key derivation

> **BARE-18.** The FF1 key MUST be the distinct labelled subkey
> `K_bare = Export("nanotdf:v13:bare-fpe", 32)` (§3.6.1 label 7), derived from
> the sidecar object's HPKE export. It MUST NOT equal `K_payload`, `K_policy`,
> `K_metadata`, `K_keyaccess`, `K_bind` or `K_atomroot`, and an implementation
> MUST NOT construct it by truncating or re-hashing any of them.

This is not tidiness. **FF1's PRF is AES-CBC-MAC.** Keying a CBC-MAC with the key
AES-GCM is using is structurally identical to the GMAC-under-the-DEK construction
RED-TEAM R12 rejected, and violates KS-23's one-key-one-purpose rule.

**AES key size** is pinned at 256 bits for consistency with the rest of the
format. That SP 800-38G admits AES-128/192/256 for FF1 is [R] and is a
confirm-on-close item for U3. Pinning the largest cannot become non-conformant
under either revision.

#### 11.4.3 The tweak — mandatory, declared, never defaulted

FF1 takes a tweak. **NIST's Appendix C guidance requires a varying tweak, or
equal plaintexts encipher identically** [R]. If no adjacent data can serve as a
tweak, you must store one — and storing one is expansion, which is the entire
thing the bare profile exists to avoid. The tweak choice is not a tuning knob; it
is the trade that defines what the profile leaks.

> **BARE-19.** `tweak_mode` MUST be present and MUST be `1` or `2`. An
> implementation MUST NOT supply a default; a caller that does not choose gets
> `ErrBareTweakModeUnset`.
>
> **BARE-20.** The tweak MUST NOT be derived, in whole or in part, from the value
> being enciphered. A decipherer must be able to reconstruct the tweak without
> the plaintext.
>
> **BARE-21.** In mode 1 a reader MUST fail closed with
> `ErrBareTweakUnavailable` if it cannot obtain the field named by `tweak_ref`.
> It MUST NOT substitute an empty tweak.
>
> **BARE-22.** In mode 1 the deployment MUST use a field whose stored octets are
> stable across its own read/write path. A field that is re-serialised in transit
> is not stable.
>
> **BARE-23.** A writer MUST NOT select mode 2 unless the caller's attestation
> explicitly states that column-level equality and frequency disclosure is
> acceptable for this column.

**Mode 1 — record-bound.** The tweak is the **exact stored octets** of the
container field named by `tweak_ref` (typically the row's primary key). No
normalisation, no case folding, no NFC, no trimming.

The stability requirement is load-bearing and is violated in practice: a TAK
server round-trips CoT XML → protobuf → XML [R], so field ordering and whitespace
are not preserved. An unstable tweak is not a security problem — it is
**permanently undecipherable data**, discovered later.

**Mode 2 — column-constant.** The tweak is the literal octets in `tweak_ref`,
identical for every row.

What each mode does to the database, stated exactly, because deployments choose
on these properties and get them wrong:

| property | mode 1 (record-bound) | mode 2 (column-constant) |
|---|---|---|
| equal plaintexts → equal ciphertexts | no | **yes** |
| frequency analysis over the column | resists | **fully exposed** |
| equality predicate / hash index / equality join | **broken** | works |
| `UNIQUE` constraint | **can spuriously conflict** — two distinct plaintexts in different rows can encipher to the same value | preserved exactly (FF1 is a bijection on the domain) |
| foreign key across two tables | **broken** — different rows, different tweaks | works, if both sides share key, domain and tweak |
| ordering / B-tree range scan | broken | **broken** |
| `LIKE` / prefix / substring | broken | broken |

Neither mode preserves ordering. **No configuration of this profile preserves
ordering.** Order-preserving encryption is a different primitive with a much
worse leakage profile and is out of scope (NG-19).

### 11.5 The hard minimum domain size

> **BARE-24.** The domain size MUST be at least **1,000,000**:
> `radix^length ≥ 10⁶`. A writer MUST refuse anything below it with
> `ErrBareDomainTooSmall`, naming the computed domain size and the floor. **The
> refusal MUST NOT be overridable by any flag, option, attestation or
> configuration.**
>
> **BARE-25.** The SDK MUST refuse rather than oblige, and its refusal MUST say
> why.
>
> **BARE-26.** Every registered domain MUST satisfy
> `domain size = radix^length` **exactly**. Cycle-walking MUST NOT be used unless
> a future revision specifies it normatively, including its termination bound and
> its timing behaviour.

[S] SP 800-38G Rev 1 second public draft §4 requires `radix^minlen ≥ 1,000,000`.
This floor is the stricter of the two revisions, so U3's outcome cannot raise or
lower it.

Concretely refused, with the arithmetic, because these are exactly what people
ask for:

| field | domain | vs floor | verdict |
|---|---:|---:|---|
| boolean | 2 | 500,000× short | refuse |
| 3-digit CVV | 10³ | 1,000× short | refuse |
| 2-letter state code | 26² = 676 | 1,479× short | refuse |
| 4-digit PIN | 10⁴ | 100× short | refuse |
| 5-digit ZIP | 10⁵ | 10× short | refuse |
| 6-digit code | 10⁶ | at floor | size passes; still requires registry admission |

**Say the honest thing to the caller.** For a sub-10⁶ field there is **no
approved algorithm at all** — not "an approved algorithm without integrity" [R].
And Appendix A.1's guessing bound is `g / radix^length`, which is **independent
of key length** [R]: a 4-digit PIN under AES-256 FPE is guessed in expectation in
5,000 tries, exactly as it is under AES-128. At those sizes FPE is closer to
obfuscation than to encryption, and an SDK that quietly encrypts it anyway has
produced a compliance artifact rather than a security control.

BARE-26 is why PAN is hard: a credit-card number's Luhn check digit makes valid
PANs a strict subset of `10^length`, so an FPE construction over PANs needs
either cycle-walking or a check-digit-recompute scheme, and neither is designed
here.

### 11.6 The closed domain registry

> **BARE-27.** The domain registry is **closed**. A writer MUST refuse any domain
> not in the table below with `ErrBareDomainRefused`. Free-form, caller-described
> and schema-inferred domains MUST be refused.
>
> **BARE-29.** Each refusal MUST return a **distinct, specific** error naming the
> refused domain and, where the table gives one, the recommended alternative. A
> generic "invalid domain" is a conformance failure: it sends the developer
> looking for a typo instead of reading the reason.

| id | domain | radix | length | size | notes |
|---:|---|---:|---:|---:|---|
| 1 | **SSN, 9 digits** | 10 | 9 | 10⁹ | the canonical driving case |
| 2 | **Phone, 10 digits** | 10 | 10 | 10¹⁰ | |
| 3 | **INT32** | 65536 | 2 | 2³² | BARE-28 |
| 4 | **INT64** | 65536 | 4 | 2⁶⁴ | BARE-28 |

| domain | verdict | why, and what to use instead |
|---|---|---|
| **UTF-8 free text** | **refuse** | Unbounded length over a huge alphabet. No fixed `radix^length`, so BARE-26 cannot be satisfied, and the "format" being preserved is not a format. **Use angstrom string mode.** |
| **base64 blobs** | **refuse** | The column is already expandable — that is what base64 means. The entire justification for the profile is absent. **Use angstrom string mode.** |
| **FLOAT / DOUBLE** | **refuse** | No clean domain. NaN, ±Inf, ±0 and denormals have no sane cipher. |
| **PAN / credit card** | **not in v1** | PCI DSS territory with its own rules on rendering a PAN unreadable, its own key management, and a Luhn check digit that violates BARE-26. **Shipping a blessed PAN domain invites every reader to assume we performed that analysis. We did not.** |

> **BARE-28.** For domains 3 and 4 the writer MUST surface, and the deployment
> documentation MUST state, that the mapping **does not preserve ordering**: any
> index, range query, `ORDER BY`, `BETWEEN`, `MIN`/`MAX`, histogram or
> range-partitioning over the column **breaks**. A positive input can and will
> map to a negative output (BARE-37).
>
> **BARE-30.** Domain ids **65024–65535** are private use. A writer MUST refuse a
> private-use domain unless the caller supplies an additional explicit
> attestation naming the registering authority (for PAN: the deployment's PCI
> assessor). A private-use domain MUST satisfy BARE-24 and BARE-26 and MUST use
> `algorithm = 1`. Failure is `ErrBarePrivateDomainUnattested`.
>
> **BARE-31.** An object using a private-use domain is **not interoperable** and
> MUST NOT be described as conforming to the registry. An implementation MUST NOT
> ship a built-in definition for any private-use id.

The private range exists solely so that a deliberate, assessed, local
registration has a code point that cannot collide with a future assignment. It is
not a hole in the closed registry — the SDK still refuses by default, and the
caller still has to name a human who signed off. It is this specification's
reconciliation of D9's two sentences: "a closed domain registry, free-form
domains are refused" and "a deployment registers PAN deliberately, with its
assessor" (§15, OPEN-6).

### 11.7 Domain encodings and citation discipline

FPE operates on numeral strings, not on integers and not on bytes. Every mapping
below is pinned because every one is a place an implementation guesses.

> **BARE-32.** Numeral strings are **most-significant numeral first**. Numeral
> index 1 is the leftmost numeral. An implementation MUST NOT reverse the numeral
> order.
>
> **BARE-33.** The SSN and phone domains are **digit strings, not integers**. An
> implementation MUST NOT round-trip the value through an integer type.
> `012345678` is a distinct, valid domain element from `12345678`, and an `int64`
> round trip destroys it.
>
> **BARE-34.** Separators are not in the domain. `123-45-6789` MUST be refused
> with `ErrBareNotInDomain`. An implementation MUST NOT strip them silently,
> because the stripped form and the original are different column values and a
> silent strip is a lossy write.
>
> **BARE-35.** FPE preserves **format, not validity**. Output is uniform over all
> 10⁹ nine-digit strings and will include values that are not issuable SSNs (area
> `000`, `666`, `900`–`999`, group `00`, serial `0000`). A deployment whose column
> has a validity `CHECK` constraint, a validating trigger, or a downstream
> consumer that validates, MUST remove that validation from the protected column
> or it will reject roughly a fifth of all writes, nondeterministically.

BARE-35 is the single most common bare-profile deployment failure. The column
accepts most writes, then rejects one, and the rejection looks like a
data-quality problem rather than a design consequence.

Domain 2 is identical to domain 1 at length 10, domain 10¹⁰; BARE-33, BARE-34 and
BARE-35 apply verbatim. Output will include strings beginning `0` or `1` and area
codes no numbering plan issues; format is preserved, dialability is not.

> **BARE-36.** INT32 and INT64 are enciphered as the **two's-complement
> big-endian bit pattern**, split into 16-bit numerals, radix 65536,
> most-significant numeral first. INT32 is 2 numerals; INT64 is 4.
>
> ```
> INT32:  b   = uint32(v)
>         X   = [ b >> 16 , b & 0xFFFF ]
>         Y   = FF1.Encrypt(K_bare, T, X)
>         out = int32( (Y[0] << 16) | Y[1] )
>
> INT64:  b   = uint64(v)
>         X   = [ b>>48 & 0xFFFF, b>>32 & 0xFFFF, b>>16 & 0xFFFF, b & 0xFFFF ]
>         Y   = FF1.Encrypt(K_bare, T, X)
>         out = int64( Y[0]<<48 | Y[1]<<32 | Y[2]<<16 | Y[3] )
> ```
>
> **BARE-37.** A writer MUST surface that a non-negative input can produce a
> **negative** output. A column with a `CHECK (x >= 0)` constraint, an unsigned
> application type, or an auto-increment/identity property cannot hold
> bare-protected INT32 or INT64 and MUST be refused.
>
> **BARE-38.** FF1 output MUST be byte-identical across implementations for
> identical `(K_bare, tweak, domain, plaintext)`. Unlike angstrom's allocator,
> there is no write-side-only freedom here: the reader inverts, so every
> parameter is interop-visible and every one is vectored.
>
> **BARE-39.** A non-NULL value not in the declared domain MUST be refused with
> `ErrBareNotInDomain`, naming the domain and the offending value's *shape* —
> never its content in a log. An implementation MUST NOT pass such a value
> through unchanged: silent pass-through writes **plaintext into a column the
> deployment believes is protected**, a failure that is invisible until a breach.
>
> **BARE-40.** NULL is not a domain element and MUST pass through as NULL. This
> discloses which rows are NULL and the profile cannot remove that disclosure.
> The writer MUST set `nulls_present` to reflect the column, so the disclosure is
> a decision on the record rather than an accident. The empty string, if the
> column permits it, is not NULL and is refused under BARE-39.

**Implementation note [R]:** at radix 65536 with `m = 1` all FF1 arithmetic
reduces mod 2¹⁶, and at INT64's `m = 2` it reduces mod 2³². **No
arbitrary-precision integer arithmetic is required anywhere in domains 3 and 4**
— contrary to what one expects from an FPE specification — and FF1's PRF is a
short AES-CBC-MAC obtainable from WebCrypto `AES-CBC` with a zero IV. Domains 1
and 2 at radix 10 and lengths 9–10 need integers up to 10¹⁰, which exceeds 32
bits but fits a `uint64`; no BigInt is required there either.

#### 11.7.1 Citation discipline

> **BARE-41.** Any description of the bare profile — in this specification, in
> SDK documentation, in API doc comments, in log messages, in error strings, in
> release notes, in a slide — MUST name **both the document and the revision**
> whenever the standard is cited.
>
> **BARE-42.** The phrase **"NIST-approved FPE"**, unqualified, MUST NOT appear
> anywhere. Nor may "FIPS FPE", "NIST FPE", "approved format-preserving
> encryption", or any construction that asserts approval without naming what
> approved what.

**Acceptable:** "FF1 as specified in NIST SP 800-38G (2016), constrained to the
parameters of the SP 800-38G Rev 1 second public draft"; "FF1, SP 800-38G Rev 1
second public draft §4 minimum domain".

**Unacceptable:** "NIST-approved FPE", "FIPS-validated FPE", "the NIST FPE
standard".

#### 11.7.2 Why every MUST here survives U3 either way

| requirement | 2016 final | Rev 1 2pd | this section |
|---|---|---|---|
| algorithms | FF1, FF3 | FF1 (FF3-1 deleted [R]) | **FF1 only** — in both |
| minimum domain | lower [R] | `radix^minlen ≥ 10⁶` [S] | **10⁶** — the stricter |
| FF3 family | present | deleted | **permanently rejected** |

U3's outcome cannot invalidate a MUST here. What it determines is which document
this section **cites as normative**, and that is not something to guess at.

#### 11.7.3 There is no FIPS-validated FPE module claim

[R] FF1 is not CAVP-testable as of the last check: the block-cipher CAVP list is
AES, TDES and Skipjack, and the Rev 1 second public draft says testing *"will be
conducted"* — future tense.

> **BARE-43.** An implementation MUST NOT claim FIPS validation for the bare
> profile, and MUST NOT allow the bare profile to be presented as satisfying a
> FIPS-140 obligation. A deployment under such an obligation cannot use this
> profile.

This is a hard gate for at least one plausible caller and must be surfaced before
they build on it, not after.

### 11.8 The decision tree

The one question, from D9:

> **Can this column grow by 8 bytes?**

```
                    Can this column grow by 8 bytes?
                                 │
             ┌───────────────────┴────────────────────┐
            YES                                       NO
             │                                        │
   ┌─────────▼──────────┐                  ┌──────────▼──────────┐
   │  USE ANGSTROM      │                  │  "No" for a reason  │
   │  lowest-overhead   │                  │  that is a *fact*   │
   │  configuration:    │                  │  about the schema,  │
   │  binary → no sigil │                  │  not a preference?  │
   │  string → suppress-│                  └──────────┬──────────┘
   │           sigil    │                    ┌────────┴────────┐
   │                    │                   NO               YES
   │  Real integrity.   │                    │                 │
   │  Real key identity.│           ┌────────▼───────┐         │
   │  In-band policy    │           │ GO WIDEN THE   │         │
   │  binding. STOP.    │           │ COLUMN. STOP.  │         │
   └────────────────────┘           └────────────────┘         │
                                                               │
                            ┌──────────────────────────────────▼───┐
                            │ Is the field's domain in §11.6 AND   │
                            │ ≥ 10⁶ AND exactly radix^length?      │
                            └──────────────┬───────────────────────┘
                                  ┌────────┴────────┐
                                 NO                YES
                                  │                 │
                     ┌────────────▼─────────┐       │
                     │ REFUSE. There is no  │       │
                     │ approved algorithm   │       │
                     │ at this size, and    │       │
                     │ nothing here to sell │       │
                     │ you. Do not encrypt  │       │
                     │ it with this SDK.    │       │
                     └──────────────────────┘       │
                                                    │
                     ┌──────────────────────────────▼───────────────┐
                     │ Is there a signed container / compensating   │
                     │ control, a resolvable sidecar, a named       │
                     │ schema-change ticket, and a caller willing   │
                     │ to attest to all three in writing?           │
                     └──────────────┬───────────────────────────────┘
                            ┌───────┴────────┐
                           NO               YES
                            │                │
              ┌─────────────▼──────┐  ┌──────▼──────────────────────┐
              │ REFUSE. (BARE-7)   │  │ BARE PROFILE.               │
              └────────────────────┘  │ Zero integrity (§11.2).     │
                                      │ Sidecar mandatory (§11.3.1).│
                                      │ Rekey = whole-column        │
                                      │ rewrite (BARE-3).           │
                                      │ Retire it on the ticket.    │
                                      └─────────────────────────────┘
```

**On the number 8.** It is angstrom's **narrow-binary, no-sigil, angstrom-32**
row: 8 B of overhead at any payload (§8.9.1, §8.9.6). D9's shorthand attributed
it to narrow string, which §8.9.3 measures at 13 B; the binary row is the correct
source and the number is unchanged. Per OF-34 the tree uses the vector-pinned
figure; if `angstrom/overhead-CIP-A` produces something other than 8 B, the tree
uses that.

**The framing that keeps this profile in its place** — quote it whenever the
profile is discussed:

> angstrom over a column widened by 8 bytes is **strictly better than FPE on
> every axis**. There is no axis on which the bare profile wins other than "we
> did not change the schema."

The bare profile is what a deployment uses **while the schema change is
scheduled**. Framing it otherwise is the actual risk, because it is always the
easiest short-term option and the schema change is always easy to defer one more
quarter.

---

## 12. Conformance and the vector suite

### 12.1 Why this section is long

The predecessor formats did not fail because their cryptography was wrong. They
failed because nothing mechanically checked that two implementations agreed on
bytes.

- Neither nanoTDF v12 nor DSP Binary TDF shipped cross-SDK byte vectors [V].
  Several defects survived for years inside that gap.
- The predecessor spec's own worked example did not parse in the SDK that shipped
  alongside it [V]. The example was typed by hand.
- An implementation that picks the wrong "canonical" CBOR mints objects every
  conforming reader rejects — **while passing all 25 vectors the tree ships
  today** [M]. A vector suite that does not contain a discriminating input is not
  evidence.

The suite is not a test asset. It is the normative definition of the format's
observable behaviour: **where this section and the prose elsewhere in this
specification disagree about bytes, the vector wins**, and the prose is a defect.

### 12.2 Conformance classes and claims

An implementation claims **reader** conformance, **writer** conformance, or both.
They are different properties and reader vectors do not test the writer.

> **CONF-1.** An implementation MUST NOT describe itself as "conformant" without
> naming its role. A reader-only implementation MUST report `reader-conformant`,
> never `conformant`.

Encode divergence is the risk reader vectors structurally cannot see. In this
tree the 788/788 cross-language assertion figure is **reader** conformance: the
TypeScript SDK parses and verifies but does not seal, and its vector file is
exported from Go [V]. The 1,040-case differential harness caught symmetric-KEK
byte divergence *while the whole vector suite was green* [V].

| class token | role | obliges |
|---|---|---|
| `core-r` | reader | Standard mode. Suite 0. Deterministic CBOR policy. Keyed binding. All reject paths. |
| `core-w` | writer | Standard mode. Byte-exact seal from a pinned recipe. |
| `nano-r` / `nano-w` | either | `core-*` **plus** collection headers and frames. |
| `angstrom-r` / `angstrom-w` | either | `core-*` **plus** every registered angstrom profile in the claim, **excluding** zero-auth. |
| `angstrom-zeroauth-r` / `angstrom-zeroauth-w` | either | as above **plus** `TAG_PROFILE = 0`, which NG-14 withholds from v1 (ANG-35). |
| `bundle-r` / `bundle-w` | either | `core-*` **plus** §9's bundle and both reference kinds. |
| `bare-r` / `bare-w` | either | §11. **Gated on U3 — presently unclaimable.** |

> **CONF-2.** `core-r` is mandatory for every conformance claim. An
> implementation MUST NOT claim any other class without also claiming the
> corresponding `core-*` class.

There is no "legacy" or "compact" class. v13 is a clean break: one magic, one
wire version, two mandatory suites (0 and 1). A tier that omitted the binding or the
deterministic encoding would reintroduce the negotiate-down surface the clean
break was taken to delete.

> **CONF-3.** Every class MUST implement, and MUST NOT make optional:
> 1. **Suites 0 and 1** — DHKEM(P-256) + HKDF-SHA256 + export-only and
>    DHKEM(P-384) + HKDF-SHA384 + export-only, HPKE base mode.
> 2. **RFC 8949 §4.2.1** deterministic encoding, bytewise lexicographic on the
>    *encoded* map key, for every security-bearing CBOR structure.
> 3. **The exporter labels of §3.6.1** with the **bare** (unprefixed) context for
>    labels 1–5 and 7, and the **length-prefixed** context of KS-35 for label 6.
> 4. **HMAC-SHA256 policy binding truncated to 16 bytes**, over
>    `HeaderPrefixAndSections`, verified before any plaintext is released.
> 5. **AES-256-GCM** with 96-bit and 128-bit tags.
> 6. **Fail-closed rejection** with a distinct registered error token per
>    rejection path (§13).
>
> **CONF-4.** Suite 2 is reserved and MUST be rejected **by name** by an
> implementation that does not implement it. Suites 3–7 MUST be rejected
> unconditionally. An implementation MUST NOT reject suite 2 with an error
> indistinguishable from a malformed-object error.
>
> **CONF-5.** AES-CTR MUST be rejected at seal and at open in v1, in every mode,
> with `ErrUnsupportedCipher`. Its code point is reserved (§8.2). The
> counter-block construction is nonetheless normative and vector-pinned
> (`angstrom/counterblock-adjacent`) so the rule is already binding on the day
> CTR is proposed.
>
> **CONF-6.** A conformance claim MUST be expressed verbatim as:
> ```
> BTDFv13 <class>[+<class>...] suites=<n>[,<n>...] suite-hash=<64 hex>
> ```
> A claim without a suite hash is not a claim: it names no evidence.

Example: `BTDFv13 core-r+core-w+nano-r suites=0 suite-hash=9f2c…`.

### 12.3 Behavioural requirements no vector can pin

Some requirements are write-side state machines, API contracts, or deployment
constraints; no byte vector can pin them. They are conformance requirements,
asserted by the named harness assertion or review gate, and each MUST appear in
`MANIFEST.behavioural`. **This register is closed: an id in neither `vectors` nor
`behavioural` is a suite defect (CONF-37).**

| id | asserted_by |
|---|---|
| CONF-7 / ANG-18 | cross-container DEK reuse harness |
| CONF-8 / SN-30…SN-36 / ANG-17 | instrumented durable-store ordering harness |
| CONF-9 / ANG-16 | allocator range-growth harness |
| KS-14, KS-16 | API-surface review gate: no accessor returns the ephemeral scalar; `Seal` rejects a malformed recipient key |
| KS-21 | static gate: the only `Export` call sites are the seven registered labels at `L = 32`, and the only second-stage expansions are rows 8 and 9 |
| KS-22, PB-28, PB-33, PB-34, OF-33, SN-16, SN-33, SN-40, SN-41, ANG-29b | documented API-contract review gate, one assertion per id |
| SN-38 | instrumented block-counter harness: the running total advances per frame and rotation fires at the bound, with a scaled-down test ceiling |
| PB-8, PB-16, ANG-25 (comparison clauses) | timing-variance harness (dudect-style) over the comparison, plus a static gate forbidding early-exit compare. The residual JavaScript timing exposure is recorded here, not claimed away (PB-8) |
| ANG-27 | short-tag mediator-attestation gate: refusal is observed, and a configuration default is observed **not** to satisfy it |
| ANG-27b | failed-verification budget harness, including the across-restart statement |
| ANG-28b | audit-output gate: preconditions 1 and 4 are reproduced verbatim and never reported as verified |
| OF-28b | API-naming gate: no verification result is exposed as `Verified` / `Authentic` / `Trusted` without the header-only qualification |
| KS-30, KS-31, KS-32 | **out of scope for this suite (§12.10).** Recorded so the ids are not silently unmapped; they are obligations on deliverable G27 and MUST appear in its suite |

> **CONF-7.** A DEK MUST NOT be reused across containers (ANG-18).
>
> **CONF-8.** Counters MUST be reserved ahead of use, or the sealer MUST fail
> closed on restart (SN-30…SN-36, ANG-17). SP 800-38D §9.1(3) is the specified
> failure mode [S].
>
> **CONF-9.** An identifier range MUST be allocated once and MUST NOT be grown in
> place (ANG-16).

Enumerating the register is what makes CONF-37 satisfiable on day one. Before it,
at least twenty-two ids carried a MUST in Appendix A with neither a vector nor a
`behavioural` entry — three of them (KS-30/31/32) structurally unvectorable
because §12.10 places the key-release service outside this suite — and CONF-28's
sibling rule would have obliged the harness to fail every run.

### 12.4 The suite: layout and self-containment

```
vectors/
  MANIFEST.json          the index, the digests, and the declared holes
  ERRORS.json            the closed error-token registry, mirrored from §13
  v/<id>.json            one vector per file; filename stem == id
```

> **CONF-10.** The suite MUST be consumable with no code from any
> implementation. A vector file MUST NOT reference a function, symbol, package,
> struct name or source path in any language. Everything needed to reproduce the
> bytes MUST be a value inside the file or a rule in this specification.

This is the requirement the existing tree fails: its vectors carry
`rand_seed_hex` and a draw order defined only by Go's `CreateWithRand` [V].

> **CONF-11.** A vector file MUST be strict RFC 8259 JSON: UTF-8 without BOM, LF
> line endings, two-space indentation, one trailing LF, no comments, no trailing
> commas, no `NaN`/`Infinity`.
>
> **CONF-12.** Every number MUST be a JSON integer in `[0, 2⁵³−1]`. Floats and
> exponent notation MUST NOT appear; any non-integer quantity MUST be a hex
> string.
>
> **CONF-13.** Every byte string MUST be lowercase hexadecimal, even length, no
> `0x` prefix, no separators. The empty byte string is `""`. A member whose name
> ends `_hex` MUST hold such a string; one whose name does not end `_hex` MUST
> NOT.
>
> **CONF-14.** Object member order MUST follow the order of the schema tables in
> §12.5. This keeps a one-field change to a one-line diff, which is what makes a
> vector reviewable.

### 12.5 The vector document

| member | type | required | meaning |
|---|---|---|---|
| `schema` | string | MUST | Exactly `"btdf-vector/1"` |
| `id` | string | MUST | `^[a-z0-9]+([-/][a-z0-9]+)*$`; MUST equal the filename stem |
| `kind` | string | MUST | `seal`, `open`, `reject`, `derive`, `encode`, `behavioural` |
| `description` | string | MUST | One sentence: what this vector pins |
| `classes` | array | MUST | ≥1 class token |
| `covers` | array | MUST | ≥1 requirement id (`OF-n`, `KS-n`, `PB-n`, `SN-n`, `ANG-n`, `BARE-n`, `CONF-n`, `overhead-table:<row-id>`) |
| `entropy` | array | seal only | Ordered, named, explicit random draws |
| `input` | object | MUST | Kind-specific |
| `expect` | object | MUST | Kind-specific |
| `notes` | string | MAY | Prose for a human. Never load-bearing |

> **CONF-15.** A vector MUST NOT carry a `provisional` flag and no vector in the
> suite may be provisional. Where a required vector cannot yet be produced, the
> **manifest** records the hole explicitly (CONF-28).

The predecessor's vectors were marked provisional at creation and stayed
provisional for the life of the format [V]. A per-file escape hatch converts "we
have not finished" into a property of a file nobody re-reads.

#### 12.5.1 The six kinds

| kind | inputs | asserts | needs crypto? |
|---|---|---|---|
| `seal` | full recipe + entropy | exact object bytes, sizes, derived keys | yes |
| `open` | pinned bytes + private key | exact plaintext + exact parsed fields | yes |
| `reject` | pinned bytes | exact error token, and the **stage** at which it fires | partly |
| `derive` | key-schedule inputs | exact key/keystream bytes, and distinctness | KDF only |
| `encode` | a CBOR value model | exact encoded bytes, and rejected alternates | no |
| `behavioural` | a named harness scenario | ordered events and operation counts, **never bytes** | varies |

`derive` and `encode` exist so that the two most defect-prone constructions — the
key schedule and the deterministic encoder — are testable **before** an
implementation can seal anything. Finding an encoder bug from an eight-byte
comparison is worth more than finding it from a 184-byte object mismatch.

#### 12.5.2 `entropy` — explicit draws, never a seed

> **CONF-16.** `entropy` MUST be present for `kind: "seal"` and MUST NOT be
> present for any other kind. It is an ordered array of `{name, hex}`.
>
> **CONF-17.** The harness MUST supply these values, in array order, to the
> implementation's deterministic seam (SCOPE G17: public, fenced, with the
> ordinary `Create` path unreachable with a caller-supplied reader), and the
> implementation MUST consume them in that order.
>
> **CONF-18.** An implementation that requests more draws than the array supplies
> MUST fail the vector and MUST NOT fall back to a system entropy source. One
> that consumes fewer draws MUST also fail the vector.
>
> **CONF-19.** A `seal` vector for a standard-mode object MUST carry
> **exactly one** entropy entry: `hpke-ephemeral-scalar` (32 bytes) for suite 0,
> or `hpke-ephemeral-scalar-p384` (48 bytes) for suite 1. The seam consuming it
> MUST be the sender-side `Encap` of §3.5 (KS-37), **not** a library-internal
> key generator; an implementation whose HPKE library generates the ephemeral
> key internally MUST NOT satisfy this by mutating a process-global randomness
> source.

A seed is only meaningful together with the expansion function and the draw
order, and both live in code. Pinning the draws directly makes the vector
self-contained *and* turns the draw count into an assertion: v13 uses the
deterministic IV construction everywhere and the RBG construction nowhere [S], so
an implementation needing a second draw for a payload IV is using the RBG
construction and is non-conformant.

Registered entropy names, closed: **`hpke-ephemeral-scalar`, 32 B** (suite 0,
P-256) and **`hpke-ephemeral-scalar-p384`, 48 B** (suite 1, P-384). That is the
whole registry. `kek-wrap-nonce-*` is **deleted**: v13 defines no symmetric-KEK
path (KS-19, §2.3). Angstrom adds none, because identifier allocation is
sequential (D6) — which is precisely what makes angstrom byte-pinnable; the
keyed-permutation allocator D6 removed would have made every angstrom seal vector
non-reproducible.

*(Measured, and it decided against the earlier text: `crypto/hpke` exposes
`NewSender(pk, kdf, aead, info)` and nothing else on the sender side — no
randomness parameter, no exported `Encap` [M]. Seal vectors therefore require the
sender-side reimplementation KS-37 now mandates. CONF-19's draw count is
unchanged. OPEN-5 is closed, negatively.)*

#### 12.5.3 `expect` by kind

**`seal`**

| member | required | meaning |
|---|---|---|
| `object_hex` | standalone object | every byte |
| `header_hex`, `frames_hex` | collection | header, then frames in order |
| `atoms_hex` | angstrom | container header, then atoms in emission order |
| `sizes` | MUST | `{header, overhead, total}` |
| `info_hex` | MUST | the reconstructed purpose statement |
| `binding_input_hex` | MUST | `HeaderPrefixAndSections`, exactly as emitted |
| `binding_hex` | MUST | the 16-byte tag |
| `derived_keys` | MAY | `[{label, ctx_hex, length, key_hex}]` |
| `must_not_equal` | MAY | `[{field, hex, why}]` |

> **CONF-20.** `sizes.overhead` MUST equal `sizes.total − len(plaintext)`, and a
> harness MUST assert it. An arithmetic inconsistency inside a vector file is a
> suite defect and MUST fail the run.
>
> **CONF-21.** Where `must_not_equal` is present the harness MUST assert
> inequality against every entry and MUST report a match as a distinct, **named**
> failure — never as a generic mismatch.

**`must_not_equal` is the most valuable field in the schema.** Several of this
format's worst failure modes produce output that is *self-consistent and
round-trips perfectly*: the naive counter block; sealing three sections under one
key; folding the policy into `info`; compressing `enc` on both sides. Against
those, "your bytes differ from ours" is a diagnostic dead end. `must_not_equal`
carries **the exact bytes the known-wrong construction produces**, so the harness
says *"you implemented the naive counter block"* instead of *"byte 41 differs"*.

**`reject`**

| member | required | meaning |
|---|---|---|
| `object_hex` | MUST | the exact bytes fed in |
| `error` | MUST | one token from `ERRORS.json` |
| `error_detail_contains` | MAY | a substring the diagnostic MUST contain |
| `stage` | MUST | `parse`, `binding`, or `decrypt` |
| `by_class` | MAY | overrides, keyed by class token |

> **CONF-22.** A `reject` vector MUST assert that the implementation returned no
> plaintext, no partial plaintext, no stream prefix and no unwrapped key. A
> non-empty output alongside an error fails the vector regardless of the token.
>
> **CONF-23.** `stage` MUST be verified by **differential re-run**:
> - `parse` — re-run with `recipient_private_hex` **withheld**; the identical
>   error token MUST be observed. A parse-stage rejection that needs the private
>   key is not a parse-stage rejection.
> - `binding` — re-run with **all ciphertext the object governs** replaced by an
>   equal-length run of `0x00`; the identical error token MUST be observed.
>   "Ciphertext the object governs" is: the payload, for a standard object;
>   **every frame body supplied to the harness**, for a collection header;
>   **every atom body supplied to the harness**, for an angstrom container
>   header; and, for an object with no payload and no dependants (a bundle), the
>   **sealed-section bodies** — with the re-run additionally asserting that no
>   sealed section was decrypted and no dictionary entry was returned.
> - `decrypt` — no re-run.
>
> For a collection header, an angstrom container header or a bundle, the vector
> MUST supply the dependent frames, atoms or dictionary consumers in `input`, so
> that the binding-stage re-run has something to zero and the harness can assert
> that **zero of them were opened**. Without that, the three cases where the
> binding is the sole gate over an entire collection or container —
> `bundle-binding-required`, `nano-binding-verified-before-any-frame`,
> `angstrom/binding-before-atoms` — have no executable verification procedure,
> and a reader that opens every frame first and checks the header binding
> afterwards returns the same token and passes.

Validation *order* is invisible in a single-run result: an implementation that
decrypts first and checks the binding afterwards returns exactly the same token.
The re-runs are the only external view of the verify-before-decrypt property,
which is the entire value of the binding to a PEP.

**`derive`** — `outputs: [{name, hex}]`, optional `distinct: [[name,…]]`,
optional `must_not_equal`.

> **CONF-24.** Where `distinct` is present the harness MUST assert pairwise
> inequality across each group and MUST report a collision as a named failure.
> This is the mechanical form of KS-23.

**`encode`** — `cbor_hex` (the one correct encoding), optional
`reject_hex: [{hex, why}]` (encodings of the *same logical value* a conforming
decoder MUST refuse).

**`open`** — `plaintext_hex`, and `fields`: a flat map of parsed header field
name → value, drawn from the closed vocabulary of §12.5.5.

**`behavioural`** — `scenario` (a name from §12.3's register), `events`: an
ordered array of event names the harness MUST observe in that order, and
`counters`: assertions over the counter set of §12.7. It MUST NOT assert bytes.

#### 12.5.4 The CBOR value model

JSON cannot express a CBOR map keyed by `-1`, and a vector that cannot express
`{24: …, -1: …}` cannot test the one thing §6.3 requires. The model is a closed
tagged union:

| model | CBOR produced |
|---|---|
| `{"int": n}` | major type 0 if `n ≥ 0`, else major type 1 |
| `{"bytes": "<hex>"}` | major type 2 |
| `{"text": "…"}` | major type 3 (UTF-8) |
| `{"array": [ item, … ]}` | major type 4 |
| `{"map": [[k, v], …]}` | major type 5 |
| `{"tag": [n, item]}` | major type 6 — **encode-side only, for `reject_hex`** |
| `{"simple": n}` | major type 7 — **encode-side only, for `reject_hex`** |

> **CONF-25.** `map` MUST be an array of two-element `[key, value]` arrays, in
> the author's order, and that order MUST NOT be the §4.2.1 order. The encoder is
> what sorts. A model that arrives pre-sorted cannot distinguish an
> implementation that sorts correctly from one that does not sort at all.
>
> **CONF-26 / CONF-27.** Floating-point and indefinite-length items MUST NOT
> appear as *valid* model values and MUST be rejected on parse (PB-24). They
> exist in the model only so that `reject_hex` can carry them.

#### 12.5.5 The `fields` vocabulary — closed

`open` vectors assert against exactly these names. Byte-valued members end `_hex`
(CONF-13); enumerations are the integer wire value; booleans are `0` / `1`.

| name | type | source |
|---|---|---|
| `suite` | int | binding config bits 2–0 |
| `has_metadata`, `has_key_access`, `has_writer_signature` | int 0/1 | binding config bits 3, 4, 5 |
| `profile` | int | payload config byte |
| `angstrom_profile_word` | int | offsets 5–6; absent when profile ≠ `0x30` |
| `container_id_hex` | hex | §3.7.3 ANG-29a; absent when profile ≠ `0x30` |
| `locator_scheme`, `locator_key_id_class` | int | §2.6 nibbles |
| `locator_body_hex`, `locator_key_id_hex` | hex | §2.6, verbatim |
| `policy_disposition`, `policy_encoding` | int | §4 descriptor nibbles |
| `policy_body_hex` | hex | §4, as received |
| `metadata_*`, `key_access_*` | as policy | absent when the section is absent |
| `binding_hex`, `enc_hex` | hex | §5, §3.4 |
| `signer_class`, `signer_identity_hex`, `signature_hex` | int, hex, hex | §10.1 |
| `policy_fqns` | array of strings | §6.2.3, canonical order |
| `authenticated`, `policy_encrypted` | int 0/1 | §10.2 |
| `nonce_hex` | hex | the reconstructed AEAD nonce (§7.3.1, §8.7) |

> **CONF-49.** A vector MUST NOT use a name outside this table, and a harness
> MUST fail a vector that does. An implementation MUST expose the mapping from
> its own representation to these names. **The names are the suite's, not any
> implementation's** — without a closed vocabulary the first implementation to
> author an `open` vector freezes its own struct names into the normative suite,
> which is the defect CONF-10 exists to prevent.

### 12.6 `MANIFEST.json`

```json
{
  "schema": "btdf-manifest/1",
  "suite_version": 1,
  "format": "BTDFv13",
  "suite_sha256": "<64 hex>",
  "vectors":    [ { "id": "…", "file": "v/….json", "kind": "…",
                    "classes": ["…"], "sha256": "<64 hex>" } ],
  "missing":    [ { "id": "…", "blocks": ["bare-r"], "blocked_on": "U3",
                    "why": "SP 800-38G Rev 1 finalisation unconfirmed" } ],
  "behavioural":[ { "id": "CONF-7", "why": "write-side state machine",
                    "asserted_by": "cross-container DEK reuse harness" } ]
}
```

> **CONF-28.** Every required vector that does not exist MUST appear in
> `missing`, with a `blocked_on` naming a register entry or open-item id. A
> required vector in neither `vectors` nor `missing` is a suite defect and the
> harness MUST fail the run.
>
> **CONF-29.** Every conformance requirement that no byte vector can pin MUST
> appear in `behavioural`, with the assertion that does cover it. Silence about a
> gap is forbidden; a listed gap is acceptable.
>
> **CONF-30.** `suite_sha256` MUST be computed as follows, over `vectors` only:
>
> 1. Sort the `vectors` array by the `id` member, **bytewise ascending over its
>    UTF-8 octets**. The `file` member takes no part in the sort.
> 2. For each entry in that order, emit `id_utf8 ‖ 0x00 ‖ digest`, where
>    `id_utf8` is the `id` member's UTF-8 octets **with no path prefix** and no
>    terminator beyond the single `0x00`, and `digest` is the **32 raw octets** of
>    SHA-256 over the vector file's bytes — **not its hex spelling**.
> 3. `suite_sha256 = SHA-256(` the concatenation of step 2 `)`, rendered in the
>    manifest as 64 lowercase hex characters.
>
> `missing` and `behavioural` are **not** included — adding a vector must change
> the hash, closing a hole must change the hash, and rewording a rationale must
> not. A harness MUST recompute `suite_sha256` from the files on disk and MUST
> fail the run if it differs from the manifest's value.
>
> Steps 1 and 2 are spelled out because raw-versus-hex and id-versus-path are
> each a silent fork: two conformant harnesses over the identical vector set
> would emit claims that do not match, defeating the only mechanism CONF-6 offers
> for comparing implementations.

`missing` is a required data structure because the absent-artifact defect is
invisible to every test that exists. Making the hole an element of an array makes
it countable, greppable, diffable and failable. **This is the single structural
change that distinguishes this suite from the ones that preceded it.**

### 12.7 The harness contract

An implementation under test exposes exactly seven operations. Nothing else is
needed to run the suite, and a third-language port needs no further reading.

| operation | input | output |
|---|---|---|
| `seal` | `input`, `entropy` (ordered) | bytes, sizes, derived keys, `info`, binding input, binding |
| `open` | bytes, `recipient_private_hex` | plaintext, parsed fields (§12.5.5), or an error token |
| `derive` | `input` | named byte strings |
| `encode` | a CBOR value model | bytes |
| `decode` | bytes | accepted, or an error token |
| `marshal` | bytes | the same object re-emitted from its parsed form, or an error token |
| `counters` | *(none — read after any other operation)* | `{asymmetric_ops, key_service_calls, kdf_calls, aead_ops, aead_open_attempts, cbor_decodes, network_calls, durable_writes}`, all monotonic since the last reset |

**`marshal`** — parse `object_hex`, re-emit from the parsed representation, and
assert byte equality with the input. A harness MUST run `marshal` on every `open`
vector and on the produced bytes of every `seal` vector, and MUST report a
difference as a distinct named failure `ErrMarshalNotByteIdentical`, never as a
generic mismatch.

> **CONF-47.** An implementation that has no re-emission path MUST report
> `marshal` as unsupported and MUST NOT claim any `*-w` class. **OF-12 is
> unmeasurable without it**: `open` returns plaintext and parsed fields and
> `decode` returns accepted-or-error, so a reader that lowercases the locator
> body or NUL-trims the key identifier on re-emission passes every other vector,
> and the failure surfaces as a binding mismatch at some later consumer — which
> is precisely the predecessor defect §2.6.2 records. `locator-body-spelling-rules`
> and `kid-exact-width-no-trimming` both assert across parse → marshal and are
> unauthorable without this operation.
>
> **CONF-46.** An implementation claiming any class MUST expose `counters` and
> MUST reset it at the start of each vector. A `behavioural` vector asserts over
> `counters` and over an ordered event log; it MUST NOT assert bytes. Without
> `counters`, SN-21's normative attempt order and SN-39's per-frame work budget
> are unobservable through the specified interface, and CONF-44's five assertions
> have no channel to travel on.

**`seal`** — load; run the deterministic seal with the entropy array bound to the
seam in order; compare each present `expect` member for byte equality; assert
`must_not_equal`; assert `sizes` arithmetic; then **re-open the produced bytes
with `recipient_private_hex` and assert the plaintext round-trips.** A vector
that seals correctly but does not re-open is a suite defect.

**`reject`** — feed `object_hex`; assert the token, the optional detail
substring, and empty output; run the `stage` differential re-run.

> **CONF-31.** A harness MUST run every vector in the manifest and report a
> per-vector verdict. Skipping is permitted only for a vector whose `classes` are
> disjoint from the claim, and a skipped vector MUST be reported as `skipped`
> with the class that caused it — **never as `passed`**.
>
> **CONF-32.** A harness MUST emit a machine-readable report:
> ```json
> { "schema": "btdf-report/1", "claim": "BTDFv13 …", "suite_sha256": "…",
>   "results": [ { "id": "…", "verdict": "passed|failed|skipped",
>                  "detail": "…" } ] }
> ```

### 12.8 Coverage obligations

Each is a CI gate.

> **CONF-33.** Enum and reserved-bit coverage is a **harness gate, not a
> vector**. The harness MUST enumerate the implementation's registered parser
> tables **at run time** and MUST fail the run if any registered value or
> reserved bit position has no vector in `MANIFEST.vectors` whose `covers` names
> it. The gate reads implementation state; vector **files** remain pure functions
> of themselves (CONF-40).

A hand-maintained list only catches someone who adds to the list and forgets the
vector — a tautology. Deriving from the parser catches someone who adds to the
*parser*, which is the actual event. It is a gate rather than a vector because a
file whose content is a function of the implementation under test is the exact
opposite of CONF-10's "consumable with no code from any implementation".

> **CONF-48.** The **single-bit-flip sweep** is likewise a harness gate. For one
> canonical object per mode the harness flips every bit in turn and asserts that
> each flip either fails to parse, fails to open, or derives a different key. The
> exemption list MUST be a file in the suite (`v/bitflip-exemptions.json`),
> listing each exempt bit **structurally** — field name plus bit index within
> that field, **never an absolute offset** — with a `why`. An exempt bit with no
> `why` fails the run. Regions are resolved against the pristine object (CONF-41,
> CONF-42) before any flip is applied. This is the standing regression for DEV-1
> and for OF-16.
>
> **CONF-45.** Every token in `ERRORS.json` MUST be raised by at least one
> vector, or appear in `MANIFEST.behavioural` with the assertion that raises it.
> **A token raised by nothing is an untested rejection path and is a suite
> defect.** `ErrAtomIntegrity` was registered in §13.1 and raised by no vector in
> Group H: an implementation that treated `TAG_PROFILE` 1, 2 and 3 as zero-auth —
> decrypting and returning plaintext without computing or comparing any tag —
> passed every vector in the group, every seal vector, and every round trip.
>
> A token whose only raising vector is listed in `MANIFEST.missing` satisfies
> CONF-45 **only while that vector's `blocked_on` is open**. At first publication
> this covers the `ErrBare*` set alone (§11 is blocked on U3), and three of them —
> `ErrBareSidecarUnresolvable`, `ErrBareDomainNotExactPower`,
> `ErrBareFIPSClaimRefused` — have no vector in Group L at all and MUST acquire
> one before U3 closes.

> **CONF-34.** Every reserved bit MUST have a `reject` vector asserting the bit
> is **refused, not masked off** (OF-32).
>
> **CONF-35.** Every **absolute** row of §9.4.3's overhead table — every row
> carrying a `row id` and an integer — MUST have a vector whose
> `expect.sizes.overhead` reproduces it exactly, linked by
> `covers: overhead-table:<row-id>`. **A row without one MUST NOT ship.** The
> coverage gate MUST fail if the table has a row id no vector covers, or a vector
> covers a row id the table does not have. The **additive modifiers** table
> carries no row ids and CONF-35 does not apply to it.
>
> - For rows **with a payload**, the vector is `kind: seal` and overhead MUST be
>   asserted identical at payload sizes `{0, 11, 32, 64, 1048576}` (G2).
> - For **payload-less** rows (`nano-n1-hdr-*`, `angstrom-hdr-*`, `bundle-*`) the
>   vector is `kind: seal` with no payload and **no size sweep**;
>   `sizes.total` equals `sizes.header` and `sizes.overhead` equals
>   `sizes.header`.
> - For the two **writer-signature** rows (`bundle-cip1-sig-idx`,
>   `bundle-cip1-sig-inline`), CONF-43 forbids a `seal` vector because ECDSA
>   cannot be byte-reproduced. They are pinned instead by an `open` vector
>   asserting `sizes.header` over pinned signed bytes, plus a `behavioural`
>   assertion that the sealer's emitted field width is 67 or 98 bytes for the
>   declared signer class. `covers` carries the same
>   `overhead-table:<row-id>`.
>
> **CONF-36.** Every byte sequence in this specification that is a **claim about
> v13's wire bytes** MUST be extracted from a vector file at build time; it MUST
> NOT be typed by hand, and CI MUST fail if such a literal has no vector of
> origin. Two categories are exempt and MUST be marked so the gate can skip them:
>
> - **Illustrative layouts**, where a placeholder occupies a variable field. A
>   placeholder MUST NOT be a plausible hex value that is illegal in that field —
>   §7.3.1's diagrams use `cc` for a counter octet and show `frame_flags` only
>   with its two legal values, replacing the earlier `FF`, which SN-18 forbids a
>   writer from ever emitting and no vector could ever produce.
> - **Measurements of third-party behaviour** ([M] evidence about a library, as
>   in §6.5's decoder table). These MUST carry the tool and version inline and
>   MUST be reproduced by a named measurement script in the tree, cited at the
>   table.
>
> Every other hex literal is in the first category and has no exemption. The
> nonce diagrams of §7.3.1 are extracted from `nano-final-frame-flag` and
> `standard-has-no-wire-iv`.
>
> **CONF-37.** Every normative requirement in this specification carries a stable
> id (Appendix A), and the manifest MUST map each id to the vectors that hold it
> down or to a `behavioural` entry. An id with neither is a suite defect.
>
> **CONF-38.** Writer conformance MUST be measured by a **second implementation**
> sealing from the pinned recipe and producing identical bytes, across at least
> 100 configurations. A vector file exported *from* an implementation MUST NOT be
> cited as evidence that that implementation is writer-conformant.

CONF-36 is the predecessor's hand-typed-example defect, closed by construction:
extraction makes the example and the format the same artifact.

**Status, stated plainly [V]: no second sealer exists in this tree.** The
TypeScript SDK parses, verifies and decrypts; it does not seal, and
`vectors/ts/vectors.json` is exported from Go. **Therefore `core-w` and every
other `*-w` class is currently unclaimable by anyone**, and the 788/788 figure
must not be quoted against writer conformance. This is a fact about today, not a
weakening of CONF-38.

### 12.9 Vector construction rules

> **CONF-39.** Every key, scalar and identity in the suite MUST be test-only and
> MUST be labelled as such in the file.
>
> **CONF-40.** Every vector MUST be a pure function of its file: no clock, no
> ambient randomness, no filesystem, no network, no environment.
>
> **CONF-41.** A `reject` vector MUST apply exactly one named mutation to a named
> base vector, and the mutation MUST name the field **structurally** —
> `policy_body`, `binding`, `binding_config`, `locator_body` — never a raw byte
> offset. Regions are resolved against the **pristine** object before the
> mutation is applied.
>
> **CONF-42.** A region capture that appears more than once in the object MUST be
> rejected by the generator, not guessed at.
>
> **CONF-43.** A vector whose expected bytes cannot be reproduced
> deterministically MUST NOT be a `seal` vector. It is an `open` vector plus a
> `derive` vector, or it does not exist.

A mutation naming "byte 118" silently starts hitting a different field the day
the locator grows a key identifier, and the test stays green while testing
nothing. The one known CONF-43 case is the ECDSA writer signature: `crypto/ecdsa`
hedges its per-signature nonce and consumes an unpredictable number of reader
bytes [V]. Signed objects are covered by `open` and `reject` vectors and by
round-trip and tamper tests, never by `seal`. This is a stated exemption with a
named mechanism — not a licence to mark a vector provisional.

### 12.10 What the suite deliberately does not do

- **It does not test performance.** Overhead is bytes; latency is not
  conformance. The one exception is CONF-44 below, which counts *operations*, not
  time.
- **It does not test policy evaluation.** See PB-34: the codec does not evaluate
  entitlement. The suite MUST NOT contain a vector that implies v13 supports
  offline policy *evaluation*.
- **It does not test the key-release service.** G27 is a named deliverable with
  its own wire encoding and its own vector suite. A `core-*` claim says nothing
  about it.

> **CONF-44.** A conformance test MUST instrument a 1,000-frame seal-and-open and
> assert `asymmetric_ops == 1`, `key_service_calls == 1`, `cbor_decodes == 1`,
> `network_calls == 0`, `aead_ops == 1000` on seal and `1001` on open (SN-39). A
> per-frame regression in this property is invisible to a byte-level vector and
> is the failure that destroys nano's reason to exist.

---

## 13. Error registry

Every failure is a distinct, typed, wrapped sentinel. **No rejection path may
return partial plaintext, a stream prefix, or an unwrapped key** (G13). Each token
below is mirrored into `ERRORS.json` (§12.4); a token named differently in an
implementation invalidates every `reject` vector that references it.

### 13.0 Error precedence

> **OF-40.** Where one input violates more than one requirement, a reader MUST
> return the token of the **earliest** violated check in the order below, and
> MUST NOT return a later one. The order is normative so that a `reject`
> vector's single `error` member is determinate.
>
> 1. Magic and probe — `ErrLegacyFormatUnsupported`, `ErrNotBinaryTDF`
> 2. Buffer bounds at any point — `ErrTruncated`
> 3. Reserved bits, in field order (binding config, then payload config, then
>    the angstrom profile word) — `ErrReservedBitSet`
> 4. Enumeration validity, in field order — `ErrUnregisteredProfile`,
>    `ErrUnsupportedSuite`, then within the angstrom word `ErrUnsupportedCipher`,
>    `ErrUnsupportedAllocation`, then `ErrUnregisteredAtomProfile` for any
>    residual unregistered combination
> 5. Locator validity — `ErrUnsupportedLocatorScheme`,
>    `ErrUnsupportedKeyIDClass`, `ErrInvalidLocator`
> 6. Section descriptors — `ErrUnsupportedDisposition`, then
>    `ErrUnsupportedEncoding`
> 7. Trailing data — `ErrTrailingData`
> 8. CBOR structure — `ErrUnsupportedCBORItem`, `ErrNonDeterministicCBOR`,
>    `ErrDuplicateMapKey`, then schema errors
>    (`ErrUnknownPolicyField`, `ErrUnsupportedAttributeRule`,
>    `ErrPolicyStringCharset`, `ErrPolicyMalformed`, `ErrKeyAccessMalformed`)
> 9. Writer signature — `ErrSignatureMalleable`, then `ErrSignatureInvalid`
> 10. Binding — `ErrPolicyBindingMismatch`
> 11. Framing — `ErrFraming`, `ErrInvalidFrameCounter`
> 12. AEAD — `ErrIntegrity`, `ErrAtomIntegrity`

Without OF-40 the angstrom profile-word sweep alone is indeterminate: most of the
65,424 rejected patterns violate several rules at once — `0x8601` sets a reserved
bit, sets `CIPHER = 1` **and** sets `PERMUTED_ALLOC = 1` — and ANG-3, ANG-4 and
§13.2 each name a different token for it. Four requirements, one input, four
defensible answers, across thousands of vectors.

### 13.1 Tokens

| token | raised when |
|---|---|
| `ErrLegacyFormatUnsupported` | probe classified the input as PROTECTED-BUT-UNSUPPORTED (OF-4) |
| `ErrNotBinaryTDF` | the three magic bytes are not `4C 31 4D` and the input is not a known legacy magic |
| `ErrTruncated` | a declared length exceeds the bytes remaining in a header field (OF-11) |
| `ErrTrailingData` | bytes remain after the declared payload, after a bundle header, **after an angstrom container header**, or after a top-level CBOR item |
| `ErrReservedBitSet` | any reserved bit is set (OF-32) |
| `ErrUnsupportedSuite` | binding-config bits 2–0 name a suite this reader does not implement (KS-2). MUST name the suite |
| `ErrUnregisteredProfile` | payload config byte not in §2.4.1 (OF-14) |
| `ErrUnsupportedLocatorScheme` | locator scheme nibble `0x3`–`0xF` |
| `ErrUnsupportedKeyIDClass` | locator key-id class nibble `0x4`–`0xF` |
| `ErrInvalidLocator` | OF-18 or OF-19 violated |
| `ErrMultipleKeyAuthorities` | creation attempted where a policy's attributes span more than one authority (OF-35) |
| `ErrUnsupportedDisposition` | descriptor high nibble not registered for that section's position (PB-6, PB-12) |
| `ErrUnsupportedEncoding` | descriptor low nibble unregistered (OF-22) |
| `ErrSectionTooLarge` | a section body would exceed 65535 bytes (OF-23) |
| `ErrSealedSectionImmutable` | in-place rewrite of a sealed section attempted (KS-26) |
| `ErrPolicyBindingMismatch` | the 16-byte tag does not match, **or** a received policy is not in normalized form (PB-9, PB-29) |
| `ErrIntegrity` | an AEAD tag failed — payload, frame, or sealed section |
| `ErrAtomIntegrity` | an atom's truncated tag failed (angstrom-32/-64/-96) |
| `ErrFraming` | `length < W+T` / `< T`, exceeds remaining input or the configured maximum, or a plaintext exceeds SN-37 |
| `ErrInvalidFrameCounter` | counter is 0 or above the profile ceiling (SN-12, SN-13) |
| `ErrCollectionTruncated` | a terminated collection ended with no verified final frame (SN-23) |
| `ErrStreamExhausted` | seal attempted at or past the ceiling, or past SN-38's data bound |
| `ErrCollectionUnresumable` | durable high-water record absent, unreadable, or 0 (SN-31) |
| `ErrKeyFailureState` | counter reuse possible under this key; **permanent, survives restart** (SN-35) |
| `ErrNonDeterministicCBOR` | map ordering or shortest-form violation (PB-26) |
| `ErrDuplicateMapKey` | two equal encoded map keys |
| `ErrUnsupportedCBORItem` | tag, float, simple value, indefinite length, or reserved additional-information |
| `ErrUnknownPolicyField` | an unrecognized integer key in a policy or descriptor structure (PB-22) |
| `ErrUnsupportedAttributeRule` | rule key 3 absent, `0`, or outside 1–3 (PB-17) |
| `ErrPolicyStringCharset` | a policy string contains a byte outside §6.2's set |
| `ErrPolicyMalformed` | bounds violation, zero namespaces/attributes/values, rule 3 without key 4, key 4 without rule 3, key 2 ⊄ key 4, or a reference body ≠ 32 bytes |
| `ErrUnresolvedReference` | a locator reference cannot be resolved offline (OF-20) |
| `ErrPolicyReferenceUnresolvable` | a section reference cannot be resolved offline |
| `ErrPolicyReferenceMismatch` | the resolved value's SHA-256 ≠ the 32-byte reference body (PB-16) |
| `ErrUnsupportedSignerClass` | writer-signature signer class `0x02`–`0xFF` |
| `ErrSignatureMalleable` | ECDSA signature is DER-encoded or high-S (OF-28) |
| `ErrSignatureInvalid` | the writer signature does not verify |
| `ErrWriterSignatureRequired` | an untrusted-ingest path received an unsigned object (OF-29) |
| `ErrAtomContainerMissing` | atom presented without a resolvable container context (ANG-1) |
| `ErrUnregisteredAtomProfile` | profile word outside the 112 registered patterns, or a registered-fields combination ANG-5/ANG-5b forbid (ANG-3) |
| `ErrUnsupportedAllocation` | `PERMUTED_ALLOC = 1` (ANG-4) |
| `ErrUnsupportedCipher` | angstrom `CIPHER ≠ 0` (ANG-23, CONF-5) |
| `ErrAtomIdentifierNonCanonical` | base64-int with a leading `A` (ANG-10) |
| `ErrAtomIdentifierRange` | identifier > 6 chars, or decoding to 0 or ≥ 2³² |
| `ErrAtomValueReserved` | binary identifier / `KID` / `IV` equal to 0 (ANG-15) |
| `ErrAtomBodyNonCanonical` | `=` present, non-zero trailing bits, or length ≡ 1 (mod 4) (ANG-11) |
| `ErrAtomScanBound` | identifier delimiter not found inside its 7-byte window (ANG-12) |
| `ErrAtomTooLarge` | ciphertext over the profile ceiling (ANG-26) |
| `ErrAtomSpaceExhausted` | class counter range exhausted, or counter exceeds ANG-5d's 65,536-atom cap under `KEY_MODE = 1` + angstrom-64 (ANG-19, ANG-5d) |
| `ErrAtomTooSmall` | atom plaintext below the 4-byte floor, or a string shape whose decoded `P` is < 4 or negative (ANG-26a) |
| `ErrKeyAccessMalformed` | key-access array outside 1..8 entries, a duplicate triple, a key-id width mismatch, or an unregistered key (PB-35) |
| `ErrZeroAuthRefused` | zero-auth requested without the writer-side preconditions attested (ANG-28) |
| `ErrZeroAuthUnverifiedContainer` | a zero-auth atom was presented without a verified container-header signature (ANG-28b) |
| `ErrZeroAuthNotPermitted` | a zero-auth context met by a reader not explicitly configured to permit it (ANG-35) |
| `ErrShortTagUnmediated` | angstrom-32 or angstrom-64 requested without the mediator attestation (ANG-27) |
| `ErrShortTagBudgetExhausted` | the per-class-key failed-verification budget is spent (ANG-27b) |
| `ErrMarshalNotByteIdentical` | parse → marshal did not reproduce the input bytes (OF-12, CONF-47) |
| `ErrBareNoSidecar` | seal attempted without a resolved, verified sidecar (BARE-10) |
| `ErrBareSidecarUnresolvable` | writer could not resolve its own sidecar (BARE-13) |
| `ErrBareColumnMismatch` | descriptor `column_id` ≠ the column being read (BARE-16) |
| `ErrBareNoAttestation` | attestation absent, empty, or SDK-generated (BARE-8) |
| `ErrBareDomainRefused` | domain not in the registry (BARE-27) |
| `ErrBareDomainTooSmall` | `radix^length < 10⁶` (BARE-24) |
| `ErrBareDomainNotExactPower` | domain size ≠ `radix^length` (BARE-26) |
| `ErrBareFF3Rejected` | `algorithm` is `2` or `3` (BARE-17) |
| `ErrBareUnsupportedAlgorithm` | `algorithm` is any other non-`1` value |
| `ErrBareUnsupportedDescriptor` | `desc_version` ≠ 1 |
| `ErrBareTweakModeUnset` | `tweak_mode` absent (BARE-19) |
| `ErrBareTweakUnavailable` | mode 1, `tweak_ref` field not obtainable (BARE-21) |
| `ErrBareNotInDomain` | non-NULL value outside the declared domain (BARE-39) |
| `ErrBarePrivateDomainUnattested` | private-use id without the §11.6 attestation (BARE-30) |
| `ErrBareFIPSClaimRefused` | caller requested a FIPS-mode assertion over the bare profile (BARE-43) |

### 13.2 Reserved patterns and their sentinels

| location | reserved | sentinel |
|---|---|---|
| binding config bits 7, 6 | any set bit | `ErrReservedBitSet` |
| binding config bits 2–0 | suite `2`–`7` | `ErrUnsupportedSuite` |
| payload config | any value not in §2.4.1 | `ErrUnregisteredProfile` |
| angstrom word bits 15–11 | any set bit | `ErrReservedBitSet` |
| angstrom word bits 10–9 | `CIPHER` `1`–`3` | `ErrUnsupportedCipher` |
| angstrom word bits 3–2 | mask `3` with a narrow encoding; mask `0`–`2` with a wide encoding | `ErrUnregisteredAtomProfile` |
| angstrom word bits 8, 5–4 | `KEY_MODE = 1` with `TAG_PROFILE = 1` | `ErrUnregisteredAtomProfile` (ANG-5b) |
| angstrom word bit 0 | set | `ErrUnsupportedAllocation` |

Where an angstrom profile word violates more than one row, **OF-40 selects the
token**. These rows name the sentinel for each condition in isolation; they do
not order them.
| locator scheme nibble | `0x3`–`0xF` | `ErrUnsupportedLocatorScheme` |
| locator key-id class nibble | `0x4`–`0xF` | `ErrUnsupportedKeyIDClass` |
| section disposition nibble | `0x0`, `0xA`–`0xF`, or a value registered to another section | `ErrUnsupportedDisposition` |
| section encoding nibble | `0x0`, `0x2`–`0xF` | `ErrUnsupportedEncoding` |
| writer signature signer class | `0x02`–`0xFF` | `ErrUnsupportedSignerClass` |
| policy CBOR keys | any unregistered integer key; `24`–`26` reserved for CWT time bounds | `ErrUnknownPolicyField` |
| bare `algorithm` | `2`, `3` | `ErrBareFF3Rejected` |
| bare `algorithm` | `0`, `4`–`255` | `ErrBareUnsupportedAlgorithm` |
| bare `domain` | not in §11.6 | `ErrBareDomainRefused` |

---

## 14. Deliberate deviations from ratified decisions

Three, all recorded, all reversible, each with its close-out named. Nothing else
in this document departs from `DECISIONS.md`.

### DEV-1 — the binding input is `HeaderPrefixAndSections`, not the three sections alone

**Ratified (D1):** `binding = HMAC-SHA256(K_bind, policy_raw ‖ metadata_raw ‖
key_access_raw)[0:16]`.
**Specified (PB-3):** the same construction over
`bytes[0 .. end of last present section]`.

**Cost:** zero wire bytes, one argument. **Buys:** the KAS locator, the payload
config byte, the angstrom profile word and both presence bits move from
unbound-or-transitively-bound to directly bound, closing a measured fail-open [M]
that contradicts the format-defining goal G5. Full analysis and the two rejected
alternatives at §5.2.1. **Reversion:** one argument, plus an enumerated G5
exemption list. **Requires owner ratification before the header freeze.**

### DEV-2 — the bundle uses magic `L1M` and profile `0x40`, not its own magic

**Scoped (G26):** the detached bundle is an artifact with "its own magic and
profile". **Specified (§9.3):** magic `L1M`, profile `0x40`.

**Reason:** a distinct magic turns the probe into a multi-way table instead of
the single three-byte comparison OF-3 rests on, and duplicates the header parser
for an artifact whose contents are already three v13 sections. **Reversion:** add
a fourth probe row and a second magic constant; the body layout is unaffected.

### DEV-3 — the label registry has seven entries, not five

**Ratified (D2):** five exporter labels. **Specified (§3.6.1):** seven —
`nanotdf:v13:atom-root` for angstrom and `nanotdf:v13:bare-fpe` for the bare
profile.

**Reason:** D2's five cover the standard/nano header. Angstrom needs a
container-scoped root (a per-atom key cannot be derived from `K_payload` without
violating KS-23's one-key-one-purpose rule), and FF1's AES-CBC-MAC PRF cannot be
keyed with the AEAD key (BARE-18, RED-TEAM R12). KS-21's argument that bare
labels are safe holds only because no label carries a variable-length context;
label 6 does, so KS-35 imposes `PRIOR-ART.md` §3.2's length-prefixed construction
on it and only on it. **Reversion:** none available — the alternative is key
reuse. The registry remains closed at **seven exporter contexts and two
second-stage expansions** (rows 8 and 9, KS-36) — the latter being HKDF
expansions of `K_atomroot` rather than `Export` calls, so KS-21's closure
argument about the exporter is untouched by them.

---

## 15. Open items

Marked because they are genuinely open, not because they are hard. Each names
what it blocks and what would close it. **Nothing in this list is a licence to
ship two readings.**

> ### OPEN-1 — DEV-1 requires owner ratification. **Blocks the header freeze.**
>
> §5.2.1. The specification ships one construction —
> `BindingInput = HeaderPrefixAndSections` — and the reversion is one argument.
> What is open is the owner's ratification, not the engineering. The vector
> `binding-covers-locator` exists under either disposition and simply inverts its
> verdict, so the property is measured whichever ships.

> ### OPEN-2 — register entry U2. **Blocks §3's FIPS story only.**
>
> Whether RFC 9180's labelled key schedule has an approved-mode / CAVP path, and
> whether Go's FIPS 140-3 module covers `crypto/hpke`, is **[U]**. HKDF alone is
> covered by SP 800-140D [R]. §3 is written assuming U2 closes affirmatively; if
> it does not, D2's choice of HPKE is reopened and §3 changes wholesale. **It
> blocks no vector** — vectors pin bytes, and bytes do not change with the
> validation status of the module that produced them.

> ### OPEN-3 — SCOPE G1's size ceilings must be re-declared. **Blocks the size gate.**
>
> Three independent changes move every G1 row: the binding grew 8 → 16 B; the
> policy reference became a mandatory 32-byte content address (PB-16), so the PEP
> profile is **108 B**, not 73 B (§9.4.2); and PB-20's lowercase-ASCII charset
> re-spells CIP-1's pinned input from `…/value/SECRET` to `…/value/secret`.
> **G1's canonical input profile and its ceilings must be re-declared against
> §9.4.3 before either is quoted.** If 108 B proves blocking, the trade to argue
> explicitly is truncating the content address to 16 B — second-preimage stays at
> 2¹²⁸, collision resistance drops to 2⁶⁴ (§9.2).
>
> Also open under this heading, and needing owner sign-off rather than an
> implementer's judgement: PB-20 makes non-ASCII attribute values, and values
> containing spaces or `+`, **unrepresentable**. Those deployments are unserved.

> ### OPEN-4 — two v1 scope calls recorded so they are re-decided, not inherited
>
> **(a) Per-frame classification marking.** A monotonic classification high-water
> mark is satisfied per *collection*, not per frame: `N1` accounts for all 18 of
> its bytes and one policy binds one header, so an escalation mints a new
> collection. A per-frame policy index would change `N1`'s framing and require
> new profile-registry entries (§2.4.1). **Not in v1.**
>
> **(b) Terminated-vs-unterminated declaration.** §7.3.4 makes it a
> reader-construction assertion, not a wire bit. A profile-registry bit was
> declined because it doubles the standard and nano rows for a property the
> producer already knows. **Not in v1.**
>
> Both **block the header freeze** only in the sense that reversing either after
> the freeze is expensive.

> ### OPEN-5 — **CLOSED, negatively [M].** The Go sender is hand-built.
>
> `crypto/hpke` (Go 1.26) exposes `NewSender(pk, kdf, aead, info)` and nothing
> else on the sender side: no randomness parameter, no exported `Encap`, no
> exported `DeriveKeyPair` [M], `GOTOOLCHAIN=go1.26.0 go doc crypto/hpke`,
> 2026-08-02. There is no seam to inject the ephemeral scalar into. **Seal
> vectors are therefore not blocked — they require the sender-side
> reimplementation KS-37 mandates**, over `crypto/ecdh` and `crypto/hkdf`, with
> the scalar as an explicit argument and KS-38's agreement vector against
> `crypto/hpke`'s recipient. CONF-19's draw count is unchanged at one.
>
> What remains open under this heading is narrower and is **not** a blocker:
> §3's "the Go side MUST NOT reimplement" posture now holds for the recipient
> only, so §3.9's two-independent-implementations argument covers the sender by
> KS-38's vector rather than by construction. The corresponding
> `MANIFEST.missing` row in Appendix B.1 is **deleted**.

> ### OPEN-6 — the bare profile's private-use range. **Blocks §11 only.**
>
> §11.6's ids 65024–65535 with mandatory attestation are this document's
> reconciliation of D9's two sentences — "a closed domain registry, free-form
> domains are refused" and "a deployment registers PAN deliberately, with its
> assessor". If the intent was that PAN is simply unavailable in v1 with **no**
> local escape hatch, delete BARE-30 and BARE-31.
>
> Also under this heading: **register entry U3** (§11's banner), **BARE-18's AES
> key size** ([R], not verified from the document), **§11.3.3's sidecar-swap
> residual** (is a table-level digest maintained outside the column an acceptable
> compensating control, or is the residual accepted as-is?), **BARE-36's INT64
> radix** (65536 × 4 numerals chosen for uint64 arithmetic; a decimal-radix
> alternative was not evaluated and must be settled before vectors freeze), and
> **§11.7.3's FIPS gate** (if any deployment driving the bare profile is under a
> FIPS-140 obligation, the profile is unavailable to it and that requirement is
> unmet by any option in v13 — confirm before shipping, because the answer may
> change whether shipping it is worthwhile at all).

> ### OPEN-7 — register entry U5. **Blocks no vector; blocks one sentence.**
>
> The angstrom-32 per-attempt forgery probability is disputed [D]: surveyor
> 2⁻³¹–2⁻³⁰, verifier 2⁻³² (2⁻³¹ with the length-extension trick); neither
> re-derived. §8.8.1 uses ~2⁻³¹ and labels it [D]. **Derive it once from Ferguson
> §3.4/§4/§6 and pin it.** No angstrom-32 vector's description may quote a figure
> until then. The operative cumulative figure — ~2⁻¹⁰ per key (AR1) — does not
> depend on the resolution.

> ### OPEN-8 — deliverables named here but specified elsewhere
>
> **G27, the v13 key-release service.** §3.8 fixes only the value that crosses
> the boundary (KS-30/31/32). Everything else — wire encoding, authentication,
> its own vector suite — is out of scope for this document and MUST NOT be
> inferred from it. D0's consequence stands: decisions 1 and 2 together delete
> both key-release paths v13 inherited, so this is in scope as new work, not
> assumed.
>
> **Java v13.** Two PEPs share one database and one column; a clean break cannot
> be executed by the Go side alone. This is a release gate on any shared datastore
> (G31), not a spec item.
>
> **SCOPE K24's symmetric-KEK refusal.** K24 assumes symmetric-KEK key-access
> objects exist and requires a key service to refuse them by name. v13 defines no
> symmetric-KEK path at all (KS-19), so **K24's refusal is the whole story** and
> no PSK-mode suite is registered. Recorded so it is not re-raised.

> ### OPEN-9 — angstrom's base64 alphabet is a flag day once vectors ship
>
> §8.4 uses the RFC 4648 **§4** alphabet (`+`, `/`), because the sigil analysis,
> the detector regex and the 0.39 %/1.55 % measurements all reference it. `+` is
> a space in a URL query and `/` is a path separator, so a string atom pasted
> into a URL path is corrupted. **Base64url (`-`, `_`) would be safe in every
> named container at identical size and identical probabilities.** Decide before
> the first angstrom string vector is minted; afterwards it is a flag day.

> ### OPEN-10 — UC17 has no payload sample. **Blocks one size claim.**
>
> No CoT or HL7 payload sample exists anywhere in the corpus [V]. Its size is the
> single number deciding whether angstrom's overhead is 4 bytes or 10 for that
> use case. **No size target may be attributed to UC17 until a sample exists**,
> and no angstrom number has ever been measured from a running implementation
> (AR10) — every figure in §8.9 is exact arithmetic from §8.3's layouts [M], not
> a measurement of emitted bytes.

---

## 16. Reconciliation record

What the seven specialist drafts disagreed about, and how it was resolved. Listed
so a reviewer can audit the merge rather than re-derive it. **Nothing was left as
two readings.**

### Byte-layout conflicts

**16.1 — Section descriptor registries.** The framing draft specified one shared
descriptor registry across all three sections (dispositions `0x0` plaintext /
`0x1` sealed / `0x2` reference); the binding draft specified disjoint registries
(policy `0x11`/`0x21`/`0x31`, metadata `0x41`, key-access `0x51`) to close a
presence-bit-swap attack. **Resolved:** the attack is real and the shared
registry is live to it, so disjointness wins — but the binding draft's numbering
gave metadata and key-access only one disposition each, contradicting D2's
per-section sealing keys. §4.1 adopts a **disjoint disposition-nibble space that
preserves all three dispositions for all three sections**: policy `0x1`–`0x3`,
metadata `0x4`–`0x6`, key-access `0x7`–`0x9`. The binding draft's policy octets
survive verbatim; metadata plaintext stays `0x41`; key-access plaintext moves
from `0x51` to `0x71`.

**16.2 — Policy reference body.** Framing draft: 2-byte opaque id. Binding draft:
mandatory 32-byte SHA-256 content address. **Resolved:** the content address, on
SCOPE G14's requirement that the binding cover the *resolved* value (§9.2). The
**locator** reference stays opaque, because it names an authority rather than a
value and the bundle carrying it has its own binding. Consequence: the PEP
profile is 108 B, not 78/73 B — OPEN-3.

**16.3 — Sealed-section tag length in the worked byte map.** The framing draft's
byte map showed a 12-byte tag on a sealed policy; the key-schedule and binding
drafts both require 16. **Resolved:** 16 bytes; §9.4.1's map recomputed (policy
body 65 B, header 159 B).

**16.4 — Angstrom parameter carrier.** Framing draft: one byte at offset 5, with
a *relative* "sigil override" flag and no room for `KEY_MODE`. Angstrom draft: a
16-bit profile word with absolute `SIGIL_PRESENT` and `KEY_MODE`. **Resolved:**
the 16-bit word at offsets 5–6. A flag whose polarity inverts with another
field's value is a parser trap; `KEY_MODE` is load-bearing for columnar scale;
and the conformance suite requires a reserved AES-CTR code point that neither
draft had a home for, so `CIPHER` is allocated at bits 10–9 and the reserved span
narrows to bits 15–11. §8.2.

**16.5 — Angstrom nonce under per-atom keys.** D5 states the counter block
unconditionally; `PRIOR-ART.md` §4.3 specifies an all-zero nonce under per-atom
derivation. **Resolved:** ANG-20 makes the nonce identifier-derived in **every**
profile, so D5 is literally satisfied everywhere and PRIOR-ART's zero nonce
becomes a case that is never taken. Zero wire cost, and it makes a
key-schedule-collapse port bug produce a wrong answer rather than a keystream
disclosure.

**16.6 — Standard mode: IV present or absent, counter 0 or 1.** Framing draft:
standard profiles carry no wire IV and the invocation counter is *zero*. Nano
draft: a standard object's payload *is* one frame with counter **1** and the
final-frame flag set, byte-identical to a one-frame collection. The conformance
draft carried a vector asserting a zero invocation field. **Resolved, three
ways:** (a) no wire IV in standard profiles — the 3 bytes carry no information
and their absence makes the non-conformant random sub-96-bit IV unrepresentable
(OF-6); (b) the reconstructed counter is **1**, not 0, because SN-12's "0 is what
absence produces" argument is independent of framing and stronger than the
symmetry argument; (c) a standard object is therefore **not** byte-identical to a
one-frame collection — it is 3 bytes shorter — and the nano draft's
`header + 18 = 149` identity is struck along with every other superseded-tree
figure. The `reject-nonzero-single-payload-iv` vector is deleted as moot and
replaced by `standard-has-no-wire-iv`.

**Amended.** (b) resolved the counter's *value* and left in place a nonce formula
parameterised on the wire IV width `W`, which at `W = 0` produces a zero-width
counter field and therefore an all-zero invocation — the arithmetic still yielding
0 under a resolution that chose 1. §7.3.1's formula is now a fixed 10-byte
invocation field in every profile (SN-11c), the standard nonce is the pinned
constant `00 01 00×9 01` (SN-11d), and `standard-has-no-wire-iv` pins those twelve
octets with the counter-0 spelling in `must_not_equal`.

**16.7 — Sealed-section nonce.** Key-schedule draft: 12 zero bytes for all three.
Binding and nano drafts: a domain byte `0x01`/`0x02`/`0x03`. **Resolved:** the
domain byte (2 of 3, and the key-schedule draft's own text concedes the value is
arbitrary). It is free, and it preserves explicit nonce-domain separation against the
nonce-reuse / zero-IV weakness in prior stream formats.

**16.8 — Sealed-section AAD.** Key-schedule draft: empty. Binding draft: the 3
framing bytes. **Resolved:** the 3 framing bytes. Zero cost, makes the sealed body
non-transplantable across disposition and length, and the key-schedule draft
explicitly conceded algorithm and AAD to §Sections.

**16.9 — Nano profile naming.** The framing draft's `N1`–`N4` codepoints and the
nano draft's `tight`/`large-object`/`long-stream`/`both` names describe identical
widths. **Resolved:** codepoints normative, names retained as aliases (§2.4.1).

**16.10 — `ErrUnsupportedFormat` vs `ErrUnregisteredProfile`.** Two tokens for
one condition. **Resolved:** `ErrUnregisteredProfile`.

### Key-schedule conflicts

**16.11 — Zero-auth preconditions: six, seven or eight.** SCOPE G22 says seven;
D9.2 says six; the angstrom draft says six plus a relocated seventh; the bare
draft says eight. **Resolved:** **six** gate zero-auth (ANG-28). G22's seventh —
enforceable failure counting — is vacuous where there is no tag and no failures
to count, so it is relocated to ANG-27 as a constraint on angstrom-32/-64, where
it is meaningful. Bare's eight is six plus two bare-specific additions (BARE-7),
which is consistent. **A conformance checklist that ticks G22.7 for zero-auth or
for bare is wrong.**

**Amended.** The relocation was into a bare MUST with no machinery behind it,
which moved the precondition from a place where it was vacuous into a place where
it was unenforced. ANG-27 now carries a per-call attestation, a writer refusal
(`ErrShortTagUnmediated`), a reader-side budget (ANG-27b,
`ErrShortTagBudgetExhausted`) and a vector. Separately, the six preconditions are
**not all writer-evaluable**: 1 and 4 are reader behaviours, and ANG-28 binds
only the writer. ANG-28b records that, and ANG-28c/28d state the reader half that
ANG-28 structurally cannot.

**16.12 — `base_nonce`.** The nano draft rejected it with three arguments; the
key-schedule draft forbade deriving any sixth key. Both marked it open.
**Resolved and closed:** not adopted, label not registered (§3.7.2, KS-18,
KS-21). D2's five-label table is consistent with rejection and the nano draft's
§8.3-exemption argument is decisive.

**16.13 — The label registry's size.** KS-21 closes it at five; the bare draft
requires `nanotdf:v13:bare-fpe`; the conformance draft references
`nanotdf:v13:atom-root`. **Resolved:** seven exporter labels plus two
second-stage HKDF expansions of `K_atomroot` (DEV-3, KS-36), with KS-21's closure
argument preserved by restricting bare (unprefixed) contexts to the six
context-free labels and imposing `PRIOR-ART.md` §3.2's length prefix on the one
context-bearing label (KS-35). The conformance draft's CONF-3, which required the
length-prefixed form for *all* labels, is corrected.

**16.14 — SCOPE OQ8, `atom_value` for the wide encoding.** The conformance draft
listed `angstrom-ctr-adjacent-atoms-wide` as blocked on OQ8. **Resolved:** ANG-20
defines `atom_value` as the identifier bytes — 4 B narrow, 8 B wide (`KID ‖ IV`)
— everywhere, including the derivation context (§3.7.3). **OQ8 is closed and the
wide vector is unblocked.**

**16.15 — Register entry U11, FQN case.** The conformance draft listed
`policy-fqn-case-normalisation` as blocked on U11. **Resolved:** PB-20's
lowercase-ASCII charset makes the divergence unrepresentable. **U11 is closed**;
the vector becomes `reject-policy-uppercase-fqn`, and the cost is recorded in
OPEN-3.

**16.16 — Symmetric-KEK entropy draw.** The conformance draft registered a
`kek-wrap-nonce-<i>` entropy name. v13 defines no symmetric-KEK path (KS-19,
§2.3). **Resolved:** deleted from the entropy registry.

### Policy-encoding conflicts

**16.17 — Tree versus flat policy encoding (the binding draft's OI-5).**
`PRIOR-ART.md` §6.4 measured flat at 75 B against 91 B for the tree [R] and
recommends flattening; SCOPE G10 requires the tree. **Resolved: the tree.** G10
carries the MUST and the falsifiable test, and SCOPE **CF13 independently settles
it in the tree's favour** — the tree is pure compression and wins as soon as
there are two values under one attribute (+3 B per value against +48 B per
namespace [M]). CF13 was not cited in the drafts that argued the point; it is
dispositive. **Closed.**

**16.18 — The attribute rule: mandatory or advisory.** The binding draft makes
key 3 mandatory and argues for offline evaluation; SCOPE CF13 makes rule
structure "explicitly ADVISORY, a cache hint, never authoritative"; NG-13 forbids
entitlement decisions inside the codec. **Resolved:** mandatory **presence**
(PB-17), non-authoritative **semantics** (PB-34). An optional field whose absence
degrades an access decision is a defect; a codec that evaluates entitlement is a
different defect. Both are avoided. The binding draft's warning stands: do not
claim offline policy *evaluation*.

**16.19 — The D8 divergence vector cannot be minted from a valid policy.** The
binding draft's OI-6 notes that the v13 policy schema uses keys 1–4 only, all
inside the region where §4.2.1 and §4.2.3 agree, so the vector D8 requires cannot
come from a conforming policy. **Resolved two ways:** the vector
`cbor-det-24-neg1` is minted against a **synthetic** map driven through the same
encoder and validator path (`kind: "encode"`, which needs no object); and
§6.2.2's reserved CWT time-bound keys are placed at **24–26**, deliberately above
23, so any future v13.x policy carrying one lands in the divergent region and is
caught by an existing encoder rather than shipping into it unnoticed.

### Structural and scope conflicts

**16.20 — Angstrom has no header-level binding.** The binding draft states
angstrom's integrity is "the per-atom AEAD tag plus the enclosing signed
container" with no header binding; the angstrom draft requires the profile word
to be covered by the header binding and lists the keyed binding as zero-auth
precondition 3. **Resolved:** angstrom's container header **is** an ordinary v13
header with a policy section and a 16-byte binding tag, verified once before any
atom is opened (§5.3, §8.1). The binding draft's sentence is wrong and is
corrected.

**16.21 — MUST-BIND-COVERAGE versus the header layout.** The binding draft
requires every steering field to sit inside a bound section, which would move the
KAS locator into a mandatory key-access section. The framing draft proposes
extending the binding input instead. **Resolved:** DEV-1 (§5.2.1). Moving the
locator costs +3 B on every object and inverts §2.1 property 1 — a reader would
have to walk a section list before it knows which authority to ask. The
zero-byte extension achieves strictly more coverage.

**16.22 — The bundle's magic.** DEV-2 (§14). **16.23 — The bundle's body
layout.** Every draft cross-referenced a "§Bundle" that no draft wrote.
**Resolved:** §9.3 specifies it minimally — a payload-less header with the
resolution dictionary in the metadata section, so it inherits the binding, the
sealing option and the size ceiling with no new machinery.

**16.24 — Writer signature: universally mandatory or presence-flagged.** The
framing draft left it open (its OPEN-5) because ECDSA is not byte-reproducible.
**Resolved:** presence-flagged, required only on untrusted-producer ingest
(OF-29, OF-38). Making it universal would demote the whole format's conformance
suite to recipe-and-verdict; presence-flagging confines that to the signed subset
(CF7, CONF-43). **Closed.**

**16.25 — Reclassifying a sealed policy (the binding draft's OI-2).** A
generation counter in the exporter context would restore it at zero wire cost.
**Resolved: not adopted in v13** — it re-opens the closed label registry, and the
escape hatch (dispositions `0x11` and `0x31`) is free. §4.4.1 records it as
considered and declined. **Closed.**

**16.26 — Nano frame ceiling for 8-byte IVs.** SCOPE G7 mandates
`min(width, 2³²−1)` citing SP 800-38D §8.3; `PRIOR-ART.md` §4.2 then shows [S]
that §8.3 does not apply and tables nano at 2⁶⁴. **Resolved:** the ceiling stands
at `min(width, 2³²−1)` (SN-13) with G7's **rationale corrected** — it rests on
the field width and on SN-38's data bound, not on §8.3. 2⁶⁴ would be a new
registered profile, not a relaxation. **Closed.**

**16.27 — `must_not_equal` and the naive-counter-block vector.** The conformance
draft and the angstrom draft specify the same vector under different names.
**Resolved:** one vector, `angstrom/counterblock-adjacent`, appearing once in
§Appendix B.

**16.28 — U10, the 1-byte angstrom discrepancy.** Draft §7 says 19 B, draft §5.1
+ tag says 20 B, PRIOR-ART carries 19–20 B as a range. **Resolved and closed:**
the sigil is 2 bytes in every shape, and D4 removes it from the binary default
entirely, so the disputed byte does not exist in the default framing. Narrow
binary angstrom-32 at P=10 is **18 B** (§8.9.5).

**16.29 — String-mode ratios.** `PRIOR-ART.md` §4.4's 20/24/28 B assume padded
base64. **Resolved:** ANG-11 forbids padding; the figures are 18/23/28 B (§8.9.5).

**16.30 — SCOPE NG-19 versus D9.** NG-19 records "Decided: no" for
format-preserving encryption; D9 scopes the bare profile in. **Resolved:** D9
wins; NG-19 is superseded on the FPE clause and **stands on the order-preserving
clause** (§11.1).

**16.31 — The "8 bytes" in D9's decision tree.** The bare draft attributed it to
"the angstrom narrow-string row at a 32-bit tag", which §8.9.3 measures at 13 B.
**Resolved:** 8 B is the **narrow-binary, no-sigil, angstrom-32** row (§8.9.1).
The number is unchanged; the attribution was wrong and is corrected (§11.8).

**16.32 — Bare's `nulls_present` as a CBOR boolean.** PB-24 forbids major type 7
entirely, so a CBOR `true`/`false` is not encodable. **Resolved:** key 9 is a
small unsigned integer, `0` or `1` (§11.3.1.1).

**16.33 — Superseded-tree measurements.** The nano draft's 131 B / 135 B / 112 B
/ 370 B header figures and the 149 B standard object are all [M] on the
superseded tree. **Resolved:** struck throughout, replaced by [D] figures derived
from this layout (§9.4.3), all gated by OF-34 and CONF-35.

**16.34 — SCOPE G3's 82,191 B.** Recomputed from G3's own inputs — SCOPE G1's
**131 B** collection header and 18 B frame [V] — the figure is
`131 + 1000 × (18 + 64) = 82,131 B`. **82,191 B is a transcription error in SCOPE
for 82,131 B**, off by 60 B; it does **not** imply a 191 B header, and SCOPE
states none anywhere. The figure is separately superseded because it was measured
on the superseded tree.

**It is also not comparable to §9.4.3's 82,093 B, which is a different shape:**
that example uses the 93 B PEP-**reference** header, while G3's uses an inline
locator. The v13 figure for G3's own shape is `159 + 1000 × 82 = 82,159 B`
(§9.4.3). G3 must be re-declared against §9.4.3 **naming the header shape**, with
G1 (OPEN-3). The earlier resolution here inferred a 191 B header from a
mis-transcribed number and compared it against a correct number for a different
configuration; that inference is withdrawn.

**16.35 — Conformance CONF-3's exporter-context construction.** Required the
length-prefixed form for all labels, contradicting KS-20. **Resolved:** corrected
to bare for labels 1–5 and 7, length-prefixed for label 6 (§12.2).

**16.36 — `ErrUnsupportedPolicyMode`.** The binding draft's whole-octet sentinel.
**Resolved:** retired in favour of `ErrUnsupportedDisposition` /
`ErrUnsupportedEncoding`, which generalise across all three sections. Whole-octet
*validation* is retained (PB-12).

### Not reconciled — carried forward as open

Four items resisted resolution here and are carried into §15 rather than papered
over: **OPEN-1** (DEV-1 needs owner ratification, not an editorial decision);
**OPEN-2** (U2 is an external fact, unverified, and stays [U]); **OPEN-3** (G1's
ceilings are an owner's budget, and the ASCII charset's cost to non-ASCII
deployments needs sign-off); **OPEN-5** (the `crypto/hpke` randomness-injection
path is unverified in this tree and no amount of editing establishes it).
**OPEN-6, OPEN-7, OPEN-9 and OPEN-10** are likewise external or
measurement-blocked, not merge conflicts.

### 16.52 — Disputed review findings

Five adversarial reviews were run against the pre-freeze draft. Every finding was
either applied or is recorded here with the reason for rejecting it, because an
unaddressed finding is worse than a wrong one: it is invisible.

**16.52.1 — "The `angstrom/dense-sequential-allocation` vector expects counter 0,
contradicting ANG-14; fix the vector to 257 / 513 / 769."** Raised by three
reviews independently. **The direction is disputed; the underlying ambiguity is
accepted and fixed the other way.**

The three reviews were right that ANG-14 and its vector contradicted each other,
and right that §12.1 would make the vector win. They were wrong about which one
to change. Under "class indices from 1, counters from 1" the smallest legal
narrow identifier is `(1 << 8) | 1` = **257** at `ALLOC_MASK = 0`, 65,537 at
mask 1 and 16,777,217 at mask 2. That makes **unreachable**, simultaneously:

- §8.4.1's first table row — identifiers 1–63, one base64-int character, 4-byte
  narrow-string prefix;
- CIP-A's pinned input, "narrow identifier in 1–63";
- every absolute figure in §8.9.3 and §8.9.4 resting on a 4-byte prefix, and the
  `narrow string, sigil ✅ 1.8×` row of §8.9.6;
- §8.6's own writer guidance, "the first sixteen classes below 4,096", which is
  true for classes 0–15 and false for classes 1–16.

A fourth review reached the opposite conclusion for exactly these reasons and is
adopted: ANG-14 now composes `identifier = (class_index << a) | counter` with
**both components dense from 0** and the **composed value 0** reserved by ANG-15
and skipped. That makes the vector correct as originally written, makes §8.6's
guidance correct as written, and preserves every headline figure. §8.6.1's two
reasons for reserving value 0 are both properties of the *composed* identifier
and are unaffected. SCOPE G7's "counters start at 1" governs the nano **frame**
counter, whose field is transmitted whole; the angstrom class counter is a
bit-field of a composed value and is a different object. The vector is extended
to pin the first *two* identifiers of each class, and both wrong spellings ride
in `must_not_equal`.

**16.52.2 — "Amend `three-sections-distinct-keys` so its object uses scheme
`https`."** Applied, but not for the reason given. The finding framed it as
avoiding an object the suite would otherwise mint under OF-19b. The vector's
scheme was never stated, so there was nothing to contradict; the amendment pins
`https` so the vector cannot drift into the incoherent shape later.

**16.52.3 — "Replace §7.3.1's `FF` placeholder with `..`, a token that is not
valid hex."** Partially disputed. The hazard is real and is fixed, but by showing
the flags octet with **both of its legal values on adjacent lines** rather than
by introducing a third notation. A diagram whose purpose is to be transcribed
should contain the bytes a writer emits; `..` requires the reader to look
elsewhere for what to put there, which is the same failure one step removed.
CONF-36's exemption clause carries the general rule for placeholders, and `cc`
remains the counter placeholder because a counter genuinely has no fixed value.

**16.52.4 — "`ErrAtomIntegrity` is raised by no vector"** and **"CONF-37 cannot
be satisfied on day one."** Both applied in full. Recorded here only to note that
they are the same defect at two altitudes — a registry entry with no obligation
behind it — and that CONF-45 now closes the general case, so a future token added
to §13.1 without a vector fails the run rather than waiting for a sixth review.

**16.52.5 — "SP 800-38D Appendix C's budget is why `N3`/`N4` carry the 128-bit
tag."** The finding that this is a misattribution is accepted and applied.
Recorded here because the corrected text now states an arithmetic reason
(2³² · 2⁻⁹⁶ = 2⁻⁶⁴) where none was stated before, and a reviewer comparing
revisions will see a new number rather than a corrected citation.

### 16.53 — Corrections after publication

**16.53.1 — angstrom-64's ceiling and the Appendix C row (2026-11-26).** As
published, ANG-26 capped angstrom-32 at 32 bytes and every other profile at
65,536, while ANG-5c and ANG-27b gave angstrom-64 a budget of 2³² citing
SP 800-38D Appendix C Table 2. That figure is the table's 2¹⁵-byte row; at
2¹⁶ bytes the applicable row is 2²⁹. The structure was right — a ceiling, a
counted budget, mandatory rotation, a mediator attestation — and one constant was
taken from the wrong row. Two corrections were available: lower the budget to
2²⁹, or lower the angstrom-64 ceiling to 2¹⁵ bytes. The ceiling was lowered,
because angstrom exists for small values and because 2²⁹ is one pass over the
class-key column that `KEY_MODE = 1` exists to serve. Changed: ANG-26 and its
Appendix A row, the two §8 definitions of an atom's size, the angstrom-64
row of §8.8.1's forgery table (2,049 blocks, 12 coefficients, ~2⁻⁵³) and the
matching figure in §8.9.7's comparison table, and ANG-5c's citation. Unchanged:
every wire byte, ANG-13's scan bound (it is derived from the general ceiling, as
it already was for angstrom-32, and the profile ceiling is enforced by ANG-26
once the body is delimited), and the budgets themselves. No published vector is
affected. Appendix B pins the angstrom-32 cap (`angstrom/angstrom32-length-cap`)
and the general ceiling (`angstrom/atom-over-64kib`), both still correct as
written, and now adds `angstrom/angstrom64-length-cap` (32,768 accepted; 32,769
refused at seal and rejected at open with `ErrAtomTooLarge`), tracked in
Appendix B, `INDEX.json`, and `MANIFEST.json`.

**16.53.2 — angstrom-64 class-key atom cap (2026-11-27).** ANG-5c bounds
decryption invocations per class key at 2³² under `KEY_MODE = 1` with
`TAG_PROFILE = 2` (angstrom-64), and that count includes ordinary reads. Full
read passes over a class are therefore 2³² ÷ class size: 8 for a 500 M-atom
column and 1 for a full wide class. ANG-5d caps each angstrom-64 class key at
**65,536 (2¹⁶) atoms** so a class key serves 65,536 full read passes at a cost
of one HKDF-Expand per 65,536 atoms and zero wire bytes. Narrow counters start
at 0, so the rule is `counter < 2¹⁶` (`0 ≤ counter ≤ 65535`; `ALLOC_MASK ∈ {0, 1}`
satisfy it by construction, and `ALLOC_MASK = 2` stays registered — preserving
the 112 registered profile-word patterns — with an explicit counter check). Wide
`IV` starts at 1 (ANG-15), so the rule is `1 ≤ IV ≤ 65536` (`IV − 1 < 2¹⁶`).
Exceeding the cap is refused at seal and rejected at open before key derivation
with `ErrAtomSpaceExhausted`. ANG-5c's 2³² invocation bound stays in force;
angstrom-96 and zero-auth are unaffected. Changed: added ANG-5d (§8.2,
Appendix A), updated ANG-19 (§8.6), §8.7.3, §13.1 (`ErrAtomSpaceExhausted`),
and added `angstrom/angstrom64-class-atom-cap` to Appendix B, `INDEX.json`,
and `MANIFEST.json`. No wire byte or emitted vector changes.

**16.53.3 — neutralising IV-0 terminology (2026-11-28).** Editorial wording
update (no normative change): replaced predecessor-pointing IV-0 phrasing in
§4.4, §7.3.1, §7.3.3, §8.6.1, and §16.7 with neutral technical language
(*"nonce-reuse / zero-IV weakness in prior stream formats"*).

---

## Appendix A — consolidated normative-requirements index

A conformance tester's checklist. Every id here is stable and every one MUST map,
in `MANIFEST.json`, to at least one vector or to a `behavioural` entry (CONF-37).

### A.1 Framing and header — `OF-n`

| id | requirement | § |
|---|---|---|
| OF-1 | All multi-byte integers are big-endian, everywhere | 0.5 |
| OF-2 | Bit 7 is MSB; mask columns are literal byte/word values | 0.5 |
| OF-3 | Classify by all three magic bytes; no version dispatch, no 2-byte prefix | 1.1 |
| OF-4 | A write path receiving a legacy magic fails closed, never treats it as plaintext | 1.2 |
| OF-5 | Standard = exactly one payload; trailing bytes rejected | 1.3 |
| OF-6 | A standard header MUST NOT seal a second payload | 1.3 |
| OF-7 | A nano frame is never a standalone object | 1.3 |
| OF-8 | An atom in isolation fails closed; encoding is declared, never sniffed | 1.3 |
| OF-9 | Every presence bit precedes the field it declares | 2.1 |
| OF-10 | The three sections are contiguous; the binding tag immediately follows | 2.1 |
| OF-11 | Bounds-check every length before consuming; never allocate from an unvalidated length | 2.2 |
| OF-12 | No reader-side mutation; parse → marshal is byte-identical | 2.2 |
| OF-13 | Refuse an unimplemented suite by name (= KS-2) | 3.2 |
| OF-14 | Reject an unregistered profile byte before touching key material | 2.4.1 |
| OF-15 | Tag length is a property of the profile, never per payload/frame/atom | 2.4.1 |
| OF-16 | The angstrom profile word feeds `K_atomroot` | 3.7.3 |
| OF-17 | The key identifier is fixed-width and exact; no padding, no trimming | 2.6.2 |
| OF-18 | `https` locator body rules; lowercase host; verbatim, never normalized | 2.6.3 |
| OF-19 | Scheme `none` biconditional with a key-access section | 2.6.3 |
| OF-19b | A key-access section carrying the only release path is never sealed; `0x81` + scheme `none` rejected | 2.6.3 |
| OF-20 | References resolve offline only; no network fetch; unresolvable fails closed | 2.6.3, 9.1 |
| OF-20a | A locator reference resolves to a full triple; no chaining; referencing kid class MUST be 0 | 9.3 |
| OF-21 | No two encryptions under one derived key share a nonce (= KS-23) | 3.7 |
| OF-22 | Section encoding is declared; never guessed, sniffed or defaulted | 4.2 |
| OF-23 | Section body ≤ 65535 B; writer fails rather than truncating or switching | 4.5 |
| OF-24 | Absent section ≠ present-but-empty section | 4.5 |
| OF-25 | Binding verified before any plaintext release; constant-time compare (= PB-8) | 5.3 |
| OF-26 | The encapsulated key is unconditionally present, 33 B for suite 0 | 3.4 |
| OF-27 | Point decompression fails closed on every degenerate case (= KS-11) | 3.4.2 |
| OF-28 | ECDSA raw `r ‖ s`, exactly 64 B, `0 < r,s < n`, `s ≤ (n−1)/2`; never DER | 10.1 |
| OF-28b | The writer signature covers the header only; it never attests content | 10.1 |
| OF-29 | Untrusted-producer ingest MUST require the writer signature | 10.1 |
| OF-30 | Keyless inspection returns an authenticity flag; never sole basis for authz | 10.2 |
| OF-31 | Writers clear every reserved bit; emit no unregistered enum value | 2.7 |
| OF-32 | Readers reject reserved bits and unregistered values; never mask or preserve | 2.7 |
| OF-33 | No forward-compatibility carrier exists | 2.7 |
| OF-34 | No overhead figure ships without a vector producing exactly those bytes | 0.2, 9.4.3 |
| OF-35 | One key authority per object; multi-authority fails creation | 2.6.3 |
| OF-36 | A bundle has profile `0x40`, no payload, and a mandatory metadata section | 9.3 |
| OF-37 | A bundle's own binding MUST verify before any dictionary entry is trusted — and proves no authorship | 9.3 |
| OF-37b | A bundle carrying dictionary key 1 or 3 MUST be signed and verified against an out-of-band anchor | 9.3 |
| OF-37c | Dictionary keys 2 and 4 are self-verifying and need no signature | 9.3 |
| OF-38 | The writer signature is presence-flagged and optional outside untrusted ingest | 10.1 |
| OF-39 | A present writer signature MUST be verified, in every context | 5.4, 10.1 |
| OF-40 | Error precedence: the earliest violated check names the token | 13.0 |
| OF-41 | An angstrom container header is payload-less; surplus bytes are `ErrTrailingData` | 8.1 |

### A.2 Key agreement and schedule — `KS-n`

| id | requirement | § |
|---|---|---|
| KS-1 | Writers emit suite id 0 (default) or suite id 1 (P-384) | 3.2 |
| KS-2 | Reject an unimplemented suite by name, before key agreement | 3.2 |
| KS-3 | Never fall back to suite 0 | 3.2 |
| KS-4 | Every export uses `L = 32`, in every suite, for every label | 3.2.1 |
| KS-5 | Check the wire `enc` length against the suite before curve arithmetic | 3.2.3 |
| KS-6 | The format-name component of `info` is exactly `BTDFv13` | 3.3 |
| KS-7 | `info` carries no object-varying value | 3.3 |
| KS-8 | Every `info` input is a version constant or reconstructible from existing bytes | 3.3.2 |
| KS-9 | Compression is framing-layer only; the KEM always sees 65 bytes | 3.4.1 |
| KS-10 | Never put a compressed point into `kem_context`, in either position | 3.4.1 |
| KS-11 | `enc` validation: length, prefix, `X < p`, on-curve — before the private key | 3.4.2 |
| KS-12 | Never accept a 65-byte `0x04` `enc` on the wire | 3.4.2 |
| KS-13 | Fresh ephemeral per object; randomized `Encap` only | 3.4.4 |
| KS-14 | Never retain the ephemeral private key; never reuse it for signing | 3.4.4 |
| KS-15 | Never share an object secret across two objects | 3.4.4 |
| KS-16 | Validate the recipient public key before `Encap` | 3.4.4 |
| KS-17 | Empty-salt `Extract` uses `Nh` zero bytes as the HMAC key | 3.5 |
| KS-18 | Derive no `key`/`base_nonce`; invent no substitute | 3.5 |
| KS-19 | `mode_base` only; no PSK, no sender-auth | 3.5 |
| KS-20 | Exporter contexts for labels 1–5 and 7 are bare ASCII, byte-exact | 3.6.1 |
| KS-21 | The label registry is closed; `L` is always 32; no eighth root key | 3.6.1 |
| KS-22 | Never release `K_bind` to a party not entitled to the object | 3.6.2 |
| KS-23 | **No two encryptions under one derived key share a nonce** | 3.7 |
| KS-24 | Sealed-section parameters: key, domain-byte nonce, 128-bit tag, framing AAD, body `ciphertext ‖ tag` | 4.4 |
| KS-24a | A sealed section body is ≥ 17 B; the length check precedes the subtraction | 4.4 |
| KS-25 | A sealed section is encrypted exactly once and never re-encrypted | 4.4 |
| KS-26 | In-place rewrite refuses sealed sections by name; never silently re-encrypts | 4.4 |
| KS-27 | One nonce space per object under `K_payload` | 3.7.2 |
| KS-28 | Angstrom counter-block uniqueness reduces to `atom_value` uniqueness | 3.7.2 |
| KS-29 | The container is the nonce-space unit | 3.7.2 |
| KS-30 | A key-release service releases the object secret, nothing lower | 3.8 |
| KS-31 | Never release `dh`, `shared_secret`, or the recipient private key | 3.8 |
| KS-32 | The service derives `info` from the object's suite selector, never from the requester | 3.8 |
| KS-33 | Never use WebCrypto's one-shot HKDF for any part of the schedule | 3.9 |
| KS-34 | Build `Extract`/`Expand` directly on HMAC-SHA256 | 3.9 |
| KS-35 | Label 6's exporter context is length-prefixed on its variable part | 3.6.1 |
| KS-36 | Rows 8 and 9 are RFC 5869 `HKDF-Expand`, never HPKE `LabeledExpand`; label bytes pinned | 3.6.1 |
| KS-37 | The Go sender path is hand-built over `crypto/ecdh`+`crypto/hkdf`; never a global RNG seam | 3.9 |
| KS-38 | The hand-built sender and `crypto/hpke`'s recipient agree, by vector | 3.9 |

### A.3 Binding and policy — `PB-n`

| id | requirement | § |
|---|---|---|
| PB-1 | `HMAC-SHA256(K_bind, BindingInput)[0:16]`, leftmost, 16 B, every mode | 5.1 |
| PB-2 | `K_bind` is a dedicated 32-byte subkey; no truncation, no reuse | 5.1 |
| PB-3 | `BindingInput = HeaderPrefixAndSections` (**DEV-1**) | 5.2 |
| PB-4 | MAC the received/emitted bytes; never a re-encoding | 5.2 |
| PB-5 | `BindingInput` is never empty; writers fail closed on partial state | 5.2 |
| PB-6 | The three section disposition registries are disjoint | 4.1 |
| PB-7 | *(MUST-BIND-COVERAGE — subsumed by PB-3; steering fields are bound directly)* | 5.2.1 |
| PB-8 | Verify before any plaintext release; constant-time, all 16 bytes | 5.3 |
| PB-9 | A mismatch is `ErrPolicyBindingMismatch`, never a generic error, never retried | 5.3 |
| PB-10 | The open path follows §5.4's order | 5.4 |
| PB-11 | The seal path follows §5.4's mirror order; emitted bytes == bound bytes | 5.4 |
| PB-12 | Validate the whole descriptor octet, not each nibble | 4.3 |
| PB-13 | Never infer encoding from body bytes | 4.2 |
| PB-14 | Sealed-policy parameters (= KS-24) | 4.4 |
| PB-14a | Sealed section body minimum 17 B (= KS-24a) | 4.4 |
| PB-15 | `K_policy` encrypts exactly one plaintext per object (= KS-25) | 4.4 |
| PB-16 | A section reference body is exactly 32 B, a verified SHA-256 content address | 9.2 |
| PB-17 | Attribute rule key 3 is mandatory; `0` and >3 rejected | 6.1.1 |
| PB-18 | Key 4 present iff rule 3; key 2 ⊆ key 4; key 4 entries unique | 6.1.2 |
| PB-19 | Key 4 is rank order, index 0 highest, never sorted; key 2 is sorted | 6.1.2 |
| PB-20 | Policy strings are lowercase ASCII from the named sets | 6.2 |
| PB-21 | An empty policy is malformed, never "public" | 6.2.1 |
| PB-22 | Unrecognized integer keys are rejected | 6.2.2 |
| PB-23 | RFC 8949 §4.2.1 bytewise; the bare word "canonical" is forbidden | 6.3 |
| PB-24 | Tags, floats, simple values, indefinite lengths and reserved AI are rejected | 6.3.1 |
| PB-25 | Run an explicit determinism check; never trust decoder strictness | 6.5 |
| PB-26 | The determinism pass, six steps, as specified | 6.5.1 |
| PB-26a | PB-26 runs over every CBOR body; step 6's bounds are per section | 6.5.3 |
| PB-26b | Unknown-key rejection scope: policy, dictionary, key-access, bare descriptor — not metadata | 6.5.3 |
| PB-27 | Compare encoded key bytes, never decoded values | 6.5.1 |
| PB-28 | The re-encode method is permitted only under its three preconditions | 6.5.2 |
| PB-29 | Received policies must already be in normalized form, checkable structurally without an encoder | 6.4 |
| PB-29a | Normalization applies to the policy only; metadata and key-access are never rewritten | 6.5.3 |
| PB-30 | The writer signature is not a policy binding and never substitutes for one | 5.1 |
| PB-31 | The payload is deliberately outside the binding | 5.2.2 |
| PB-32 | Inspect results carry an authenticity flag (= OF-30) | 10.2 |
| PB-33 | Key-access entries are alternative paths to one object secret, not recipients | 4.6 |
| PB-34 | The rule field is carried, not evaluated; the codec decides no entitlement | 6.1.1 |
| PB-35 | Key-access array: 1..8 entries, no duplicates, kid width matches the class nibble, order is semantic | 4.6 |

### A.4 Standard and nano — `SN-n`

| id | requirement | § |
|---|---|---|
| SN-1 | A frame is valid only inside a collection (= OF-7) | 1.3 |
| SN-2 | The collection header is the standard header, byte for byte | 2.5 |
| SN-3 | The length field counts what follows it and nothing else | 7.2 |
| SN-4 | Reject undersized, over-long and over-maximum lengths with `ErrFraming` | 7.2 |
| SN-5 | A configured maximum exists and is enforced before allocation | 7.2 |
| SN-6 | Zero-length payloads round-trip with unchanged overhead | 7.2 |
| SN-7 | Unregistered profiles rejected before key material (= OF-14) | 2.4.1 |
| SN-8 | Tag width is fixed by the profile, never an independent axis (= OF-15) | 2.4.1 |
| SN-9 | Framing failures are `ErrFraming`, never `ErrIntegrity`; never resynchronise | 7.2 |
| SN-10 | No partial plaintext release, per frame | 7.2 |
| SN-11 | The IV field is a big-endian counter in every profile | 7.3.1 |
| SN-11c | `W` is a wire width, never a nonce width; the invocation field is 10 B in every profile | 7.3.1 |
| SN-11d | The standard-mode nonce is the constant `00 01 00×9 01`; never a zero-width invocation | 7.3.1 |
| SN-12 | Counter starts at 1; 0 is permanently invalid | 7.3.3 |
| SN-13 | Ceiling `min(2^(8W)−1, 2³²−1)`; never wrap; reader and writer agree | 7.3.3 |
| SN-14 | On exhaustion: stop, or rotate with a fresh encapsulation | 7.3.3 |
| SN-15 | The ceiling frame carries the final-frame flag | 7.3.3 |
| SN-16 | Remaining-frame count computed against the ceiling, not the field width | 7.3.3 |
| SN-17 | SP 800-38D §8.2.1 deterministic construction, exclusively | 7.3.1 |
| SN-18 | `frame_flags` values other than `0x00`/`0x01` are never emitted | 7.3.1 |
| SN-19 | The final-frame flag is set on, and only on, the last frame | 7.3.4 |
| SN-20 | One frame of lookahead is required for a bounded stream | 7.3.4 |
| SN-21 | The reader's two-attempt order is normative | 7.3.4 |
| SN-22 | Standard mode uses counter 1 and the final flag; no trial | 7.3.4 |
| SN-23 | Terminated collections report truncation; unterminated ones say they cannot | 7.3.4 |
| SN-24 | *(A standard payload is one payload — see OF-5, SN-22)* | 1.3 |
| SN-25 | Per-frame AAD is zero-length, always | 7.4 |
| SN-26 | Verify the collection binding before opening any frame | 5.3 |
| SN-26b | Re-verify the new header's binding after a rotation; verification does not cross an epoch | 5.3 |
| SN-27 | No API opens a frame without a verified header in scope | 5.3 |
| SN-28 | Frames open statelessly, out of order, with losses | 7.4.2 |
| SN-29 | `K_payload` is never used by two concurrent sealers | 7.4.2 |
| SN-30 | Persist the high-water mark **before** sealing at or below it | 7.5 |
| SN-31 | No seal on a failed/absent/zero durable read | 7.5 |
| SN-32 | No seal on an unconfirmed reservation write | 7.5 |
| SN-33 | Reject resume counters of 0 or above ceiling; state the caller warranty | 7.5 |
| SN-34 | A newly minted collection reserves before its first seal | 7.5 |
| SN-35 | Possible counter reuse ⇒ permanent key failure state, no override | 7.5 |
| SN-36 | Rotate on restart where reserve-ahead cannot be guaranteed | 7.5 |
| SN-37 | Per-invocation plaintext ≤ 2³⁹−256 bits | 7.6 |
| SN-38 | ≤ 2⁴⁸ blocks under one `K_payload`; track and rotate | 7.6 |
| SN-39 | No asymmetric op, KDF call, key-service call, I/O or CBOR decode per frame | 7.7 |
| SN-40 | Frame↔header association is the transport's; rotation is ordered | 7.4.1 |
| SN-41 | `Epoch` is local bookkeeping, never an authenticated wire property | 7.4.1 |
| SN-42 | Every profile row and header size is vector-pinned before being quoted | 7.7 |

### A.5 Angstrom — `ANG-n`

| id | requirement | § |
|---|---|---|
| ANG-1 | An atom without container context fails closed; never guess | 1.3 |
| ANG-2 | Every context declares one 16-bit profile word, covered by the header binding | 8.2 |
| ANG-3 | Unregistered profile words rejected before key material | 8.2 |
| ANG-4 | Reserved bits, `PERMUTED_ALLOC = 1` and `CIPHER ≠ 0` are rejected | 8.2 |
| ANG-5 | Narrow ⇒ mask 0–2; wide ⇒ mask 3 | 8.2 |
| ANG-5b | `KEY_MODE = 1` MUST NOT be combined with `TAG_PROFILE = 1` | 8.2 |
| ANG-5c | Under `KEY_MODE = 1` + angstrom-64, bound decryption invocations per class key at 2³² | 8.2 |
| ANG-5d | Under `KEY_MODE = 1` + angstrom-64, one class key covers ≤ 65,536 atoms (narrow `counter < 2¹⁶`; wide `1 ≤ IV ≤ 65536`); `ErrAtomSpaceExhausted` at seal and open | 8.2 |
| ANG-6 | Encoding, cipher, tag, mask and key mode come from the header (= OF-8) | 1.3 |
| ANG-7 | A sigil inconsistent with the declared encoding is a rejection, not a re-parse | 8.3.5 |
| ANG-8 | The sigil is exactly two bytes in every shape | 8.3.5 |
| ANG-8b | Binary defaults to no sigil; string defaults to sigil present | 8.2 |
| ANG-9 | Angstrom carries no length field | 8.3 |
| ANG-10 | Minimal-length base64-int; leading `A` and out-of-range rejected | 8.4.1 |
| ANG-11 | Unpadded base64; zero unused bits; length ≢ 1 (mod 4) | 8.4.2 |
| ANG-12 | 7-byte scan bound per identifier field | 8.5 |
| ANG-13 | Bounded body scan; no allocation from an unterminated scan | 8.5 |
| ANG-2c | An angstrom container header is payload-less (= OF-41) | 8.1 |
| ANG-14 | `identifier = (class_index << a) \| counter`; classes and counters dense from 0; no bit-reversal | 8.6 |
| ANG-15 | Identifier / `KID` / `IV` value 0 is reserved | 8.6 |
| ANG-16 | `ALLOC_MASK` is fixed for the life of a context; never grow a range | 8.6 |
| ANG-17 | Reserve counters ahead of use, or fail closed on restart | 8.6 |
| ANG-18 | One identifier space per `(DEK, container)`; never reuse a DEK | 8.6 |
| ANG-19 | Class exhaustion returns an error; counters never wrap | 8.6 |
| ANG-20 | The nonce is the identifier bytes, right-zero-extended, in every profile | 8.7 |
| ANG-21 | **Counter block = `nonce ‖ block_index`, identifier in the HIGH bits** | 8.7.1 |
| ANG-22 | ANG-21 is proven by a two-adjacent-atom ciphertext vector, never a round trip | 8.7.1 |
| ANG-23 | AES-CTR is reserved and rejected in v13 | 8.7.2 |
| ANG-24 | Angstrom passes no AAD in any profile | 8.7.4 |
| ANG-25 | Tag length is per context; truncate leftmost; constant-time compare | 8.8 |
| ANG-26 | angstrom-32 ≤ 32 B ciphertext; angstrom-64 ≤ 32,768 B; all profiles ≤ 65,536 B | 8.8.1 |
| ANG-26a | An atom's plaintext is ≥ 4 B; string shapes check `P` before deriving a key | 8.8.1 |
| ANG-27 | angstrom-32/-64 require a per-call mediator attestation; refusal is the default | 8.8.2 |
| ANG-27b | A reader counts failed atom-tag verifications per context and stops at the budget | 8.8.2 |
| ANG-28 | Zero-auth writer refusal: mechanically verify 2, 3, 6; receive the 5 attestation | 8.8.3 |
| ANG-28b | Preconditions 1 and 4 are not seal-time evaluable and MUST NOT be reported as verified | 8.8.3 |
| ANG-28c | A zero-auth reader verifies the container signature before releasing any atom plaintext | 8.8.3 |
| ANG-28d | That signature is verified before `K_atomroot` is derived; no caching across failure | 8.8.3 |
| ANG-29 | Container identity is pre-signature content or a caller-supplied opaque id | 3.7.3 |
| ANG-29a | `container_id` is a 1..255 B length-prefixed wire field at offset 7, inside the binding | 3.7.3 |
| ANG-29b | It is fixed before the first atom is sealed; `SHA-256(content)[0:16]` where derived | 3.7.3 |
| ANG-30 | No angstrom overhead figure ships without a vector (= OF-34) | 8.9 |
| ANG-31 | On rejection: no plaintext, no key, and the scan does not resume | 8.5 |
| ANG-32 | Zero-auth is realised with an AES-256 CTR primitive at `inc32(J0)`, 32-bit counter field | 8.7.2 |
| ANG-33 | `CIPHER = 1` is a wire code point, not a prohibition on counter-mode primitives | 8.7.2 |
| ANG-34 | A browser reader MUST NOT depend on `tagLength` < 96; the portable construction is normative | 8.8 |
| ANG-35 | The v1 zero-auth gate, stated as reader and writer behaviour; `angstrom-zeroauth-*` | 8.8.3 |
| ANG-36 | `class_index` is the class ordinal, right-aligned; never the masked identifier | 3.7.3 |

### A.6 Bare profile — `BARE-n` *(BLOCKED, §11)*

| id | requirement | § |
|---|---|---|
| BARE-1 | Named "bare profile"; never presented as a mode | 11.1 |
| BARE-2 | Documented at first mention as an on-ramp, not a destination | 11.1 |
| BARE-3 | Never two live key epochs over one column; rekey = whole-column rewrite | 11.2 |
| BARE-4 | No bare decryption path exposed to untrusted input | 11.2 |
| BARE-5 | Column and sidecar move together and atomically | 11.2 |
| BARE-6 | Never report or log a bare decipher as "succeeded" or "verified" | 11.2 |
| BARE-7 | All eight preconditions; not satisfiable by configuration | 11.3 |
| BARE-8 | Non-empty caller attestation, never SDK-generated, stored verbatim | 11.3 |
| BARE-9 | The attestation names the compensating control and the retirement ticket | 11.3 |
| BARE-10 | One resolvable, verified sidecar per `(column_id, key_epoch)` | 11.3.1 |
| BARE-11 | The sidecar is a conforming standard-mode object carrying the descriptor | 11.3.1 |
| BARE-12 | Descriptor completeness, unknown-key rejection, deterministic re-encode | 11.3.1.1 |
| BARE-13 | Resolvability is proven by resolving, not asserted by configuration | 11.3.1.2 |
| BARE-14 | The six-step verification order before the first cell | 11.3.2 |
| BARE-15 | Cache on `(column_id, key_epoch)`; re-verify on every load | 11.3.2 |
| BARE-16 | `column_id` mismatch fails closed — and catches accidents only | 11.3.3 |
| BARE-17 | FF1 only; ids 2 and 3 permanently rejected and never reassigned | 11.4.1 |
| BARE-18 | `K_bare` is a distinct labelled subkey, never derived from another | 11.4.2 |
| BARE-19 | `tweak_mode` mandatory; no default | 11.4.3 |
| BARE-20 | The tweak is never derived from the value being enciphered | 11.4.3 |
| BARE-21 | Mode 1 fails closed on an unobtainable tweak; never an empty tweak | 11.4.3 |
| BARE-22 | Mode 1 requires a byte-stable tweak field | 11.4.3 |
| BARE-23 | Mode 2 requires explicit attestation of equality/frequency disclosure | 11.4.3 |
| BARE-24 | Domain ≥ 10⁶; refusal is not overridable | 11.5 |
| BARE-25 | Refuse rather than oblige, and say why | 11.5 |
| BARE-26 | `domain size = radix^length` exactly; no cycle-walking | 11.5 |
| BARE-27 | The domain registry is closed | 11.6 |
| BARE-28 | INT32/INT64 do not preserve ordering; surface it | 11.6 |
| BARE-29 | Each refusal names the domain and the alternative | 11.6 |
| BARE-30 | Private-use ids require an additional attestation | 11.6 |
| BARE-31 | Private-use domains are not interoperable; ship no built-in definition | 11.6 |
| BARE-32 | Most-significant numeral first; never reversed | 11.7 |
| BARE-33 | Digit-string domains never round-trip through an integer type | 11.7 |
| BARE-34 | Separators are refused, never silently stripped | 11.7 |
| BARE-35 | Format is preserved, validity is not; remove validating constraints | 11.7 |
| BARE-36 | INT32/INT64 numeral encoding, radix 65536, MSB-first two's complement | 11.7 |
| BARE-37 | Non-negative input can produce negative output; refuse constrained columns | 11.7 |
| BARE-38 | FF1 output is byte-identical across implementations | 11.7 |
| BARE-39 | Out-of-domain values are refused, never passed through | 11.7 |
| BARE-40 | NULL passes through; `nulls_present` records the disclosure | 11.7 |
| BARE-41 | Always name the document and the revision | 11.7.1 |
| BARE-42 | "NIST-approved FPE" and equivalents are forbidden | 11.7.1 |
| BARE-43 | No FIPS validation claim for the bare profile | 11.7.3 |

### A.7 Conformance — `CONF-n`

| id | requirement | § |
|---|---|---|
| CONF-1 | Name the role; reader-only reports `reader-conformant` | 12.2 |
| CONF-2 | `core-r` is mandatory for every claim | 12.2 |
| CONF-3 | The six mandatory-to-implement constructions | 12.2 |
| CONF-4 | Suites 1–2 rejected by name; 3–7 unconditionally | 12.2 |
| CONF-5 | AES-CTR rejected in v1; its counter-block rule still vector-pinned | 12.2 |
| CONF-6 | The claim string, verbatim, with a suite hash | 12.2 |
| CONF-7 | Never reuse a DEK across containers *(behavioural)* | 12.3 |
| CONF-8 | Reserve counters ahead of use, or fail closed *(behavioural)* | 12.3 |
| CONF-9 | Allocate ranges once; never grow in place *(behavioural)* | 12.3 |
| CONF-10 | The suite is consumable with no code from any implementation | 12.4 |
| CONF-11 | Strict RFC 8259 JSON, fixed formatting | 12.4 |
| CONF-12 | Integers only, in `[0, 2⁵³−1]` | 12.4 |
| CONF-13 | Lowercase hex; `_hex` naming convention is normative | 12.4 |
| CONF-14 | Member order follows the schema tables | 12.4 |
| CONF-15 | No `provisional` flag anywhere in the suite | 12.5 |
| CONF-16 | `entropy` present iff `kind: "seal"` | 12.5.2 |
| CONF-17 | Entropy supplied in array order to the fenced deterministic seam | 12.5.2 |
| CONF-18 | Over- or under-consumption fails the vector; no system-entropy fallback | 12.5.2 |
| CONF-19 | Exactly one ephemeral scalar (`hpke-ephemeral-scalar`, 32 B for suite 0; `hpke-ephemeral-scalar-p384`, 48 B for suite 1) per standard-mode seal | 12.5.2 |
| CONF-20 | `sizes` arithmetic is asserted; inconsistency is a suite defect | 12.5.3 |
| CONF-21 | `must_not_equal` matches are reported as named failures | 12.5.3 |
| CONF-22 | Reject vectors assert empty output alongside the error | 12.5.3 |
| CONF-23 | `stage` verified by differential re-run | 12.5.3 |
| CONF-24 | `distinct` groups asserted pairwise | 12.5.3 |
| CONF-25 | CBOR model maps arrive in author order, not sorted order | 12.5.4 |
| CONF-26 | Floats are invalid model values; rejected on parse | 12.5.4 |
| CONF-27 | Indefinite-length items are invalid model values; rejected on parse | 12.5.4 |
| CONF-28 | Missing required vectors appear in `MANIFEST.missing` with `blocked_on` | 12.6 |
| CONF-29 | Unpinnable requirements appear in `MANIFEST.behavioural` | 12.6 |
| CONF-30 | `suite_sha256` computation, excluding `missing` and `behavioural` | 12.6 |
| CONF-31 | Every vector runs; skips are reported as skips, never as passes | 12.7 |
| CONF-32 | A machine-readable report is emitted | 12.7 |
| CONF-33 | Enum and reserved-bit coverage derived from the parser at run time | 12.8 |
| CONF-34 | Every reserved bit has a reject vector proving refusal, not masking | 12.8 |
| CONF-35 | Every overhead row has a seal vector; unpinned rows do not ship | 12.8 |
| CONF-36 | Every hex literal in the prose is extracted from a vector at build time | 12.8 |
| CONF-37 | Every requirement id maps to a vector or a `behavioural` entry | 12.8 |
| CONF-38 | Writer conformance requires a second sealer, ≥100 configurations | 12.8 |
| CONF-39 | Test-only key material, labelled as such | 12.9 |
| CONF-40 | Vectors are pure functions of their files | 12.9 |
| CONF-41 | One structurally named mutation per reject vector; never a byte offset | 12.9 |
| CONF-42 | Ambiguous region captures are rejected by the generator | 12.9 |
| CONF-43 | Non-reproducible expectations are never `seal` vectors | 12.9 |
| CONF-44 | The 1,000-frame operation-count assertion | 12.10 |
| CONF-45 | Every `ERRORS.json` token is raised by a vector or a `behavioural` entry | 12.8 |
| CONF-46 | `counters` is exposed and reset per vector; `behavioural` asserts over it | 12.7 |
| CONF-47 | `marshal` is exposed, or no `*-w` class may be claimed | 12.7 |
| CONF-48 | The single-bit-flip sweep is a harness gate with a structural exemption file | 12.8 |
| CONF-49 | `open` vectors use only §12.5.5's closed field vocabulary | 12.5.5 |

---

## Appendix B — consolidated vector table

One row per vector, deduplicated across the seven drafts. `kind` is §12.5.1's.
Ids are normative. **Every *absolute* row of §9.4.3's overhead table additionally
requires its own `overhead-<row-id>` vector** (CONF-35), with the id taken
verbatim from that table's first column so it matches the
`covers: overhead-table:<row-id>` token exactly; those are enumerated once at
group J rather than repeated. The **additive modifiers** table carries no row ids
and requires no vector.

Two artifacts formerly listed here as vectors are **harness gates** and appear at
group K: enum/reserved-bit coverage (CONF-33) and the single-bit-flip sweep
(CONF-48). Neither can be a vector file, because one's content is a function of
the implementation under test and the other is addressed by bit position.

### Group A — probe, framing, header

| id | kind | proves | catches |
|---|---|---|---|
| `magic-probe-table` | reject | The probe returns BINARY-TDF-V13 for `L1M`, PROTECTED-BUT-UNSUPPORTED for `L1L`/`L2L`/`PK\x03\x04`, UNPROTECTED otherwise, from a fixed prefix with no structured parsing | A two-byte comparison (`L1L` and `L1M` share `4C 31`), a version-field dispatch (they share family magic `0x130C5`), and a write path that encrypts an `L2L` blob as plaintext |
| `reject-legacy-magic-l1l` | reject/parse | `ErrLegacyFormatUnsupported`, detail contains `L1L` | An operator being told "malformed object" for a file that is merely old |
| `reject-legacy-magic-l2l` | reject/parse | As above, naming `L2L` | Same |
| `canonical-standard-s1-offsets` | seal | §9.4.1's full byte map: every field at its stated absolute offset, header 159, object 184, bound range `0..109` | Any field-order disagreement — above all a port keeping the predecessor's locator-before-config-bytes ordering, or emitting a payload IV a standard profile does not have |
| `standard-has-no-wire-iv` | seal | `S1` framing is `length ‖ ciphertext ‖ tag` with no IV field, **and `nonce_hex` is exactly `00 01 00 00 00 00 00 00 00 00 00 01`** — the reconstructed invocation counter 1 in a 10-byte field, final flag set. `must_not_equal` carries `00 01 00 00 00 00 00 00 00 00 00 00` with `why: "invocation field reconstructed at zero width"` | A port carrying the predecessor's 3-byte IV field, or filling it randomly; **and the `W`-parameterised nonce formula, which at `W = 0` yields counter 0 and makes every standard object mutually unopenable between two conforming readers** (SN-11c) |
| `profile-framing-widths` | seal ×6 | Exact framing bytes for `S1` 15 B, `S2` 24 B, `N1` 18 B, `N2` 23 B, `N3` 27 B, `N4` 32 B | A port that couples the length and IV axes, or carries a tag width independent of the profile |
| `unregistered-profile-rejection` | reject/parse | `0x00`, `0x01`, `0x12`, `0x24`, `0x31`, `0x41`, `0xFF` rejected with `ErrUnregisteredProfile` before key material; `0x10`, `0x11`, `0x20`–`0x23`, `0x30`, `0x40` accepted | A reader decoding the byte as profile-nibble + cipher-nibble; and a zeroed or truncated buffer decoding as a valid object |
| `reject-reserved-binding-config-bit-6/-7` | reject/parse ×2 | Each reserved bit refused with `ErrReservedBitSet`, not masked | The predecessor's exact defect: bits silently zeroed, a flag dropped across a round trip |
| `reject-truncated-object` | reject/parse | `ErrTruncated`, no allocation from the declared length | Length-driven allocation from hostile input |
| `reject-trailing-data` | reject/parse | One appended byte after a complete object → `ErrTrailingData` | A reader that ignores surplus bytes, making two byte strings one object |
| `locator-scheme-and-kid-class-reserved` | reject/parse | Scheme `0x3`–`0xF` → `ErrUnsupportedLocatorScheme`; class `0x4`–`0xF` → `ErrUnsupportedKeyIDClass`; widths 0/2/8/32 accepted | A reader skipping an unrecognised nibble at a default width, desynchronising every later offset |
| `locator-none-biconditional` | reject/parse ×3 | Scheme `none` without a key-access section, with body length ≠ 0, or with class ≠ 0 → `ErrInvalidLocator`; the conforming triple accepted | A reader treating the sentinel scheme as advisory |
| `kid-exact-width-no-trimming` | seal ×2 | An 8-byte key id with a trailing `0x00`, and one with a leading `0x00`, both round-trip byte-identically | The predecessor's NUL-pad-and-trim, which gives two wire spellings of one key id |
| `locator-body-spelling-rules` | reject ×4 | Bodies beginning `/`, containing `://`, empty, or with an uppercase host are refused at creation; a valid body is not re-cased or normalised across parse → marshal | A reader that URL-normalises the body, breaking OF-12 and the binding |
| `multi-authority-refused` | reject/parse | Creation with attributes spanning two authorities → `ErrMultipleKeyAuthorities` | Silent base-key wrapping (G29) |

### Group B — key agreement and schedule

| id | kind | proves | catches |
|---|---|---|---|
| `hpke-rfc9180-a31-kem` | derive | RFC 9180 §A.3.1's P-256 `enc` and `shared_secret`, transcribed from the RFC | Any DHKEM error, against **the one external oracle we did not write**. Note: §A.3's *schedule* outputs do NOT apply, because `suite_id_hpke` carries `aead_id = 0xFFFF` |
| `hpke-export-only-schedule` | derive | The base-mode schedule and `Export` reproduce an export-only RFC 9180 vector, and derive no `key`/`base_nonce` | Schedule-shape errors (mode byte position, `psk_id_hash` for base mode, `"exp"`/`"sec"` labels), and any implementation deriving HPKE AEAD material |
| `purpose-statement-bytes` | derive | `info` for suite 0 is exactly `42 54 44 46 76 31 33 00 10 00 01 ff ff`; suite 1's variant | Writing `L1M` or `nanotdf` into `info`, omitting the version, appending a NUL, or reordering the identifiers — all silent, all total |
| `ks-suite0-golden` | derive | Against a pinned recipient key and pinned 33-byte `enc`: the object secret, **all seven** exporter subkeys, **and rows 8 and 9** (`K_atom`, `K_class`) with their exact label bytes and info construction, exact | Compressing `enc` before Decap; compressing `pkRm` in `kem_context`; wrong label bytes; a length prefix on a bare label; a missing length prefix on label 6; wrong `L`; zero-length-key empty-salt Extract; **and spelling rows 8/9 as `"atom"`/`"class"` through HPKE `LabeledExpand` rather than `nanotdf:v13:atom`/`:class` through RFC 5869 `Expand` (KS-36)**. **Every one round-trips perfectly inside one implementation** |
| `subkeys-distinct` | derive | Over 1,000 random object secrets, all seven exporter subkeys plus `K_atomroot`'s two second-stage children pairwise distinct in every trial, and stable across repeated derivation | Copy-paste label errors and any residual single-key derivation |
| `ks-sender-recipient-agree` | derive | For a pinned ephemeral scalar and pinned recipient key, a hand-built sender-side `Encap` + schedule (KS-37) and `crypto/hpke`'s recipient reach the **same** `exporter_secret` | A hand-built Go sender diverging from the stdlib recipient it must interoperate with — required because `crypto/hpke` exposes no sender-side randomness seam [M] and every `seal` vector now rests on the hand-built path |
| `point-compress-roundtrip` | derive | 33 ↔ 65 SEC1 round trip exact, and the DHKEM `shared_secret` computed over the 65-byte form | Compression treated as a KEM-level encoding; leading-zero loss in `X` |
| `reject-ephemeral-parity-flip` | reject/decrypt | Flipping the `0x02`/`0x03` parity byte fails the open | A port still doing raw ECDH on the x-coordinate — a measured v12 fail-open |
| `reject-enc-invalid` | reject/parse ×8 | Named rejection for 32-byte, 34-byte, 65-byte `0x04`, prefix `0x00`, prefix `0x06`, `X = p`, `X = p+1`, and an off-curve `X` | Invalid or off-curve points reaching the private-key ECDH; and a second wire spelling of one point |
| `reject-suite-2-unimplemented` | reject/parse | Suite 2 (MLKEM768-P256 hybrid) refused **by name**, `error_detail_contains` naming it | A generic malformed-object error, which makes a future PQ rollout undiagnosable |
| `reject-suite-3-reserved` | reject/parse | Suites 3–7 refused unconditionally | A reader masking the selector bits off |
| `suite-selector-flip-fails-closed` | reject/parse | A suite-0 object with the selector rewritten to 1 fails closed at `parse` (`ErrTruncated` when the 49-byte suite-1 `enc` exceeds the remaining bytes, or `ErrFraming` on shifted payload framing) before any key agreement or curve arithmetic (KS-5) | An implementation that ignores the suite selector bits or fails to check wire `enc` width against the selected suite before curve arithmetic |
| `ks-crossimpl-go-to-webcrypto` | derive | A Go-produced vector (recipient key, `enc`, `info`, all seven subkeys) is reproduced exactly by a WebCrypto-only recipient | Divergence between the two shipping halves. **The existing spike vector is stale** — it uses `info = "BTDFv13" ‖ policy bytes` and three labels — and MUST be regenerated before it is quoted |
| `ks-webcrypto-hkdf-negative` | derive | A recipient built on WebCrypto's one-shot HKDF cannot reach the pinned subkeys | An implementer taking the obvious WebCrypto path, getting plausible 32-byte outputs, and shipping them |
| `ks-ephemeral-freshness` | seal ×2 | Two successive objects to one recipient carry different `enc` and derive different secrets | A writer caching the agreement across objects — the tempting optimisation that produces `K_payload` reuse across independent nonce spaces |
| `suite1-p384-key-schedule` | derive | Suite 1 (`DHKEM(P-384, HKDF-SHA384)`, `HKDF-SHA384`, export-only): 49-byte compressed wire `enc` and 97-byte uncompressed `enc`, `info = 4254444676313300110002ffff`, 48-byte `exporter_secret`, and all seven 32-byte subkeys per KS-4, pairwise distinct | Hardcoding suite 0's 33/65-byte P-256 point widths, 32-byte `Nh`, SHA-256 KDF, or `0x0010`/`0x0001` purpose statement, or exporting 48-byte subkeys instead of KS-4's fixed 32-byte length |
| `suite1-p384-standard-roundtrip` | seal | Suite 1 Standard `S1` round-trip using a 48-byte `hpke-ephemeral-scalar-p384`, pinning exact object bytes, 49-byte wire `enc`, sizes, binding, and derived keys | Any suite-1 framing or binding offset error in Standard mode, or consuming a 32-byte scalar instead of 48 bytes |
| `suite1-p384-nano-roundtrip` | seal | Suite 1 Nano `N1` terminated collection header + frames using a 48-byte `hpke-ephemeral-scalar-p384`, pinning exact header, frames, sizes, and binding | Any suite-1 collection header framing, binding, or frame key-schedule error in Nano mode |
| `suite1-p384-angstrom-roundtrip` | seal | Suite 1 Angstrom container header + atoms using a 48-byte `hpke-ephemeral-scalar-p384`, pinning exact container header, atoms, sizes, binding, and `K_atomroot` | Any suite-1 `K_atomroot` SHA-384 exporter or container header offset error in Angstrom mode |

### Group C — deterministic CBOR

| id | kind | proves | catches |
|---|---|---|---|
| `cbor-det-24-neg1` | encode | Model `{24:"a", -1:"b"}` authored **out of order** encodes to `a218186161206162`; `reject_hex` carries the §4.2.3 form `a220616218186161`. Minted against a synthetic map, since the v13 policy schema cannot express one (§16.19) | A port calling the library function commonly named "canonical" (§4.2.3 length-first). **Required by D8.** Such a port mints objects every conforming reader rejects while passing every other vector |
| `cbor-det-empty-text-24` | encode | `{"":"a", 24:"b"}` → `a218186162606161`; length-first alternate rejected | An implementation that "fixed" the problem by special-casing negative keys |
| `cbor-det-cose-shaped` | encode | Keys `1, −1, 24, −2`: §4.2.1 order `01, 1818, 20, 21` | A COSE-shaped label design landing in the divergent region |
| `reject-policy-length-first` | reject/parse | A complete object whose policy is §4.2.3-encoded → `ErrNonDeterministicCBOR`, private key withheld | A reader that accepts any well-formed CBOR and MACs whatever arrived |
| `reject-policy-map-order` | reject/parse | `{2:"b",1:"a"}` → `ErrNonDeterministicCBOR` | Reliance on decoder strictness. **Measured: the strictest fxamacker options ACCEPT this** |
| `reject-policy-nonshortest-int` | reject/parse | Key `1` encoded `1801`, and `[1]` encoded `980101`, both rejected | Same decoder-trust failure; both measured as ACCEPTED by strict decode options |
| `reject-policy-tag-float-indef-null` | reject/parse ×4 | A tag, a float, a `null`, and an indefinite-length string each → `ErrUnsupportedCBORItem` | Decoders accepting major types 6 and 7, re-admitting stringref/Packed CBOR and a second spelling of "absent" |
| `reject-policy-duplicate-key` | reject/parse | Two equal encoded keys → `ErrDuplicateMapKey`, distinct from ordering | Collapsing duplication into an ordering error |

### Group D — binding and validation order

| id | kind | proves | catches |
|---|---|---|---|
| `binding-input-header-prefix-and-sections` | seal | `binding_input_hex` pins bytes `0 .. end of last section` including both config bytes, the locator, and each section's descriptor octet and u16 length; `binding_hex` is 16 B | An implementation binding only the three sections (D1's literal input) — under DEV-1 this vector fails and names why. **This is the vector that measures DEV-1 either way** |
| `binding-covers-locator` | reject/binding | Flipping one byte of the KAS locator body yields `ErrPolicyBindingMismatch` | The predecessor's measured locator fail-open. **Under a DEV-1 reversion this vector inverts to "binding still verifies" and becomes the G5 exemption's evidence** — it exists under either disposition so the property is measured, never assumed |
| `binding-is-16-bytes` | seal | 16 bytes, leftmost truncation; `must_not_equal` carries both the 8-byte length and the rightmost-8 (`[24:32]`) form | A port keeping v12's 8-byte tail, or its `SHA-256(body)[24:32]` slice direction |
| `binding-all-three-sections` | seal | One object binds policy + metadata + key-access, concatenated in order, each with framing bytes | Implementations binding only the policy, or in another order |
| `binding-absent-sections-zero-bytes` | seal | With metadata and key-access absent, `BindingInput` ends at the policy section — no empty-section header, no null marker | Emitting a 3-byte empty-section header into the MAC input |
| `binding-tamper-sweep` | reject/binding ×5 | One flipped byte in each of: policy body, metadata body, key-access body, a length field, a descriptor octet | A binding input that omits framing bytes; a reader MACing a re-encoding |
| `binding-verified-before-plaintext` | reject/binding | A corrupted binding with a valid payload returns `ErrPolicyBindingMismatch`, releases zero plaintext, and does not decrypt the policy | Readers that decrypt first and check afterwards |
| `reject-binding-and-tag-both-wrong` | reject/binding | Both binding and payload tag invalid → `ErrPolicyBindingMismatch`, **not** `ErrIntegrity`, confirmed by the CONF-23 zeroed-ciphertext re-run | The only mechanical proof of verify-before-decrypt: validation order is invisible in a single-run result |
| `binding-error-not-collapsed` | reject | `ErrPolicyBindingMismatch` is distinguishable from `ErrIntegrity` and from the payload decryption error | Collapsing all failures into one opaque error, destroying the diagnostics D1 paid the oracle cost for |
| `reclassify-same-payload-two-headers` | seal ×2 | Same recipient, same entropy, **different policy**: headers differ, **payload ciphertext bytes are identical** | The rejected D1 design (policy in `info`). That design works, was spike-verified, and **passes every single-object vector in this suite**. This is the one artifact that fails against it — without it, a 10,000-frame reclassification silently costs 10,000 re-encryptions |
| `policy-normalized-form-required` | reject/parse ×3 | Unsorted namespaces, unsorted attributes, and a duplicate value each → `ErrPolicyBindingMismatch` | Readers that check determinism but not normalization — different checks, neither implying the other |

### Group E — sections

| id | kind | proves | catches |
|---|---|---|---|
| `section-descriptor-registry` | reject/parse ×N | Every octet outside `{11,21,31,41,51,61,71,81,91}` rejected at its position; `0x41` accepted as metadata and **rejected as key-access**; `0x71` the reverse | Nibble-wise validation, and a shared registry across sections |
| `presence-bit-swap-rejected` | reject/parse | An object with metadata absent and key-access present, presence bits swapped, is rejected with `ErrUnsupportedDisposition` **at parse, before the MAC** | **The concatenation-ambiguity attack.** Under a shared registry the swap yields a byte-identical `BindingInput` and a *passing* binding. Highest-value vector in §4 |
| `presence-flag-clear-metadata` | reject/binding | Clearing `HAS_METADATA` on an object that **has** metadata → `ErrPolicyBindingMismatch` | A binding input reconstructed from parsed structures rather than received bytes |
| `presence-flag-set-absent-metadata` | reject/parse | Setting `HAS_METADATA` on an object that has **none** → `ErrTruncated`, private key withheld, **asserting that bounds-checking (OF-11, §5.4 step 1) precedes binding verification (step 5)** | A reader that reaches the MAC before bounds-checking, and any implementation whose §5.4 order is inverted. Split from a single row whose `error` was an alternation the schema cannot express (§12.5.3 admits exactly one token) |
| `sealed-section-minimum-length` | reject ×3 | Sealed policy body lengths 0, 16 and 17: the first two → `ErrTruncated` **without the `body_len − 16` subtraction being performed**; 17 accepted | An integer underflow on a sealed descriptor with a short body — the class OF-11 exists to prevent, previously uncovered because no minimum was stated (KS-24a) |
| `key-access-entry-schema` | encode | A 2-entry key-access array pinned byte for byte, with key 3 absent in one entry and an 8-byte kid present in the other | Two encoders disagreeing on key 1's type or on whether "no key identifier" is an omitted key or an empty bstr — two spellings of one entry with two binding tags (PB-35, OF-24) |
| `reject-key-access-malformed` | reject ×5 | Zero entries; nine entries; a duplicate `(config, body, kid)` triple; a kid whose width contradicts its class nibble; an unregistered key → `ErrKeyAccessMalformed` | A section that satisfied the letter of OF-19 while naming no authority, and a reader with no way to reject a malformed entry |
| `sealed-key-access-under-scheme-none` | reject/parse | Descriptor `0x81` with locator scheme `none` → `ErrInvalidLocator` at parse, private key withheld | An object that parses, binds, and is openable **by nobody**, because its only key-release path is sealed under a key derived from the secret that path exists to release (OF-19b) |
| `reject-metadata-length-first` | reject/parse | A §4.2.3-encoded **metadata** section → `ErrNonDeterministicCBOR`, private key withheld | A determinism check scoped to the policy alone — which leaves the bundle dictionary, and therefore PB-16's content addresses, unvalidated (PB-26a) |
| `absent-vs-empty-section` | seal ×2 | Object A (`HAS_METADATA` clear) and object B (set, length 0) are different byte strings with different binding tags, and both open | An encoder or decoder normalising one spelling to the other — the predecessor's unresolved ambiguity |
| `section-length-bounds` | reject ×3 | Declared 65535 against a truncated buffer → `ErrTruncated` with no allocation; a 65535-byte body round-trips; a 65536-byte body → `ErrSectionTooLarge` at creation | Allocation before bounds-check; and a writer that truncates or silently switches to a reference at the ceiling |
| `three-sections-distinct-keys` | seal + derive | One object **under scheme `https`** (OF-19b forbids the sealed key-access section under scheme `none`) sealing all three sections; `distinct` over `K_policy`, `K_metadata`, `K_keyaccess`; and byte-identical plaintext in all three yields **three different ciphertexts**. `must_not_equal` carries the single-key fixed-nonce ciphertext | **The blocking `ATOM-MODES-DRAFT` §9 construction** — three plaintexts under one `(key, nonce)`, yielding GHASH-subkey recovery and pairwise plaintext XOR. The object still round-trips, so nothing else catches it |
| `sealed-section-parameters` | seal | Domain byte `0x01`/`0x02`/`0x03`, 128-bit tag, AAD = the 3 framing bytes — pinned as exact ciphertext for a fixed key and plaintext, **with the body pinned as `ciphertext ‖ tag`, tag last** | Ports omitting the AAD, using an all-zero nonce, truncating the tag to the payload profile's length, or sealing under `K_payload` |
| `sealed-section-rewrite-refused` | reject | Rewriting a sealed policy in place → `ErrSealedSectionImmutable`, zero bytes emitted; rewriting a **cleartext** policy succeeds, recomputes the binding under an unchanged `K_bind`, and leaves the payload byte-identical | An implementer who reads D1's reclassification story without KS-25 and re-encrypts under the same key and fixed nonce — full GCM nonce reuse, invisible to a round-trip test |
| `sealed-policy-nondeterministic-inside` | reject/decrypt | A sealed policy whose **plaintext** CBOR has out-of-order keys is rejected after decryption, even though the binding verifies | The most-skipped check in §5.4: the binding covers the ciphertext, so nothing before step 5 examines the policy's encoding |

### Group F — policy schema

| id | kind | proves | catches |
|---|---|---|---|
| `policy-cip1-byte-pinned` | encode | CIP-1 encodes to exactly the 49 bytes of §6.6 | Any writer-side policy encoding divergence — the writer-conformance anchor for §6 |
| `policy-rule-mandatory` | reject/parse ×3 | Missing key 3, rule `0`, and rule `4` each → `ErrUnsupportedAttributeRule`; rules 1/2/3 parse | Treating the rule as `omitempty`, reproducing the network-call-required defect |
| `hierarchy-order-preserved` | seal | A rule-3 attribute with key 4 `[topsecret, secret, confidential, unclassified]` round-trips in that order while key 2 is sorted; 94 B pinned | **A "normalize = sort everything" implementation**, which would emit `[confidential, secret, topsecret, unclassified]` and silently invert every classification ranking |
| `hierarchy-missing-order-rejected` | reject/parse ×3 | Rule 3 without key 4; key 4 with rule 1; key 2 containing a value absent from key 4 | Readers falling back to ALL_OF when the rank list is missing |
| `reject-policy-uppercase-fqn` | reject/parse ×4 | An uppercase letter, a `/`, a space, and a non-ASCII byte each → `ErrPolicyStringCharset` | The U11 case divergence, under which `SECRET` and `secret` are two policies with two bindings |
| `policy-empty-rejected` | reject/parse ×3 | Zero namespaces, zero attributes, zero values each → `ErrPolicyMalformed` | A caller reading "no attributes, therefore public" |
| `policy-unknown-field-rejected` | reject/parse ×4 | An unrecognized integer key at each of the three levels, and reserved key `24`, each → `ErrUnknownPolicyField` | Lenient decoding of a security-bearing structure |
| `policy-bounds` | reject/parse ×6 | Each bound in §6.2.1 | Unbounded hostile input; the documented fuzzer target |

### Group G — standard and nano

| id | kind | proves | catches |
|---|---|---|---|
| `nano-first-frame-counter-1` | seal | First frame counter 1 in all four nano profiles, with exact nonce bytes | Starting at 0 (RFC 5116 §3.2's default advice), or zero-extending the counter into the wrong end |
| `nano-counter-zero-rejected` | reject/parse | An all-zero IV field → `ErrInvalidFrameCounter` before any AEAD call | A reader treating an uninitialised or zero-filled IV as frame 0 — the absence-produces-zero bug |
| `nano-counter-big-endian-256` | seal | Counter 256 encodes `00 01 00` (3 B) and `00 00 00 00 00 00 01 00` (8 B), ciphertext pinned | **A port keeping the predecessor's little-endian counter.** Chosen at 256 precisely because 1..255 is byte-identical under both encodings and passes every naive test |
| `nano-final-frame-flag` | seal | A terminated 3-frame collection: frames 1–2 open only under `0x00`, frame 3 only under `0x01`; all three pinned | Omitting the flag (truncation detection silently absent) or setting it on every frame |
| `nano-truncation-detected` | reject | The same collection with frame 3 removed → `ErrCollectionTruncated`; declared unterminated → success with a not-terminated indication | A reader reporting success on a truncated stream |
| `nano-reader-two-attempt-order` | behavioural | `counters.aead_open_attempts` is exactly 1 for a non-final frame and exactly 2 for a final one (§12.7, CONF-46) | Trying `0x01` first (doubling the common case) or trying only one value. Re-kinded because an `open` vector returns plaintext and parsed fields and has no channel for a count |
| `nano-frame-length-excludes-itself` | seal ×9 | For 0-, 1- and 1500-byte payloads in each profile, `length == W + n + T` exactly; zero-length round-trips | An off-by-`L` implementation, and a reader refusing zero-length payloads |
| `nano-framing-tamper-desync` | reject ×2 | **Two pinned mutations**: a length field incremented so the frame still fits the buffer → `ErrIntegrity`; one incremented past the bytes remaining → `ErrFraming`. Neither returns plaintext or a partial | Resynchronisation by scanning; buffer release before tag verification; **and an `error` member stated as an alternation, which §12.5.3's schema cannot express and which left the deciding parse order unpinned** |
| `nano-empty-aad` | seal | Frame ciphertext+tag match an independent AES-256-GCM computation with zero-length AAD; a header-as-AAD computation does **not** match | A revived per-frame header AAD — which round-trips perfectly against itself and fails against every other implementation |
| `nano-frames-bound-to-header-by-key` | reject/decrypt | Frames from collection A against collection B's header (identical policy, different `enc`) fail on every frame | Deriving `K_payload` from anything other than the header's encapsulation, or caching a key across headers |
| `nano-binding-verified-before-any-frame` | reject/binding | A collection header with one policy byte flipped → `ErrPolicyBindingMismatch`, **zero frames opened**, even though `K_payload` is unchanged and every frame would decrypt | **The defect of §7**: under D1 the policy is not in the purpose statement, so a reader that opens frames without checking the binding accepts an attacker-substituted policy and never notices |
| `nano-ceiling-exhaustion` | seal + reject | Sealing at the ceiling succeeds with the final flag; the next seal → `ErrStreamExhausted`; a frame at ceiling+1 → `ErrInvalidFrameCounter` | A wrapping counter; a ceiling computed from field width rather than `min(width, 2³²−1)`; an asymmetric reader |
| `nano-resume-highwater-zero-fails-closed` | reject | Resume with high-water 0, and with a failed durable read, both → `ErrCollectionUnresumable`, sealing nothing | Treating a missing record as "start at 1" — replaying every counter of the previous run |
| `nano-resume-reserve-before-seal-ordering` | behavioural | An instrumented durable store records the reservation write strictly before the first seal using it, across mint, resume and mid-stream re-reservation | **Checkpoint-after-use**, which round-trips perfectly and fails only on a crash |
| `nano-key-failure-state-permanent` | behavioural | After a simulated reservation failure every seal → `ErrKeyFailureState`, including after a simulated restart; no API path clears it | An in-memory-only failure state, and any force/override parameter |
| `nano-two-writers-disjoint-counters` | behavioural | Two sealers under one epoch but distinct writer-instance identities produce no repeated `(key, nonce)` across 10⁵ frames each; two sealers sharing one `K_payload` are refused | The multi-pod deployment that collides on its first cell |
| `nano-stateless-out-of-order-open` | open | 100 frames shuffled, every third dropped: each survivor opens against the header alone | Implicit chaining or per-frame carried state |
| `nano-per-frame-work-budget` | behavioural | CONF-44's instrumented assertion | A per-frame key derivation, key-service call or CBOR decode — invisible to every byte-level vector, and fatal to nano's reason to exist |
| `nano-per-frame-plaintext-cap` | reject | 2³⁹−256 bits seals; one byte more is refused at seal and rejected at open | An 8-byte length field used past SP 800-38D §5.2.1.1 |
| `zero-length-payload` | seal | Overhead byte-identical to the non-empty case | A length-handling special case at the empty payload |

### Group H — angstrom

| id | kind | proves | catches |
|---|---|---|---|
| `angstrom/counterblock-adjacent` | derive | Fixed key, **two adjacent atom values** `V` and `V+1`, both atoms **> 16 bytes**: exact keystream and ciphertext under `nonce ‖ block_index` with the identifier in the HIGH bits. `must_not_equal` carries the zero-extended bytes with `why: "atom value zero-extended into the low-order bits"` | **The naive counter block (D5).** The only vector shape that can catch it: both constructions round-trip perfectly. Under the naive one, the XOR of two adjacent plaintexts is recoverable from ciphertext alone for every atom over 16 bytes, with no tag |
| `angstrom/counterblock-adjacent-wide` | derive | The same, in the **wide** encoding, with `atom_value = KID ‖ IV` (8 B) | The OQ8 ambiguity — `atom_value` defined as KID only, IV only, or their sum. Any of the three collides nonces across atoms sharing a KID. **Unblocked by ANG-20 (§16.14)** |
| `angstrom/tagprofile-keystream-identity` | derive | For one key, nonce and plaintext, ciphertext is byte-identical across all four tag profiles; only the tag length differs | An implementation deriving the keystream differently per profile — which reintroduces the ANG-21 hazard in exactly the profile with no tag |
| `angstrom/per-atom-key` | derive | `K_atomroot` from KS-35's length-prefixed context, then `K_atom` per atom; `distinct` over three atoms | Reusing one key across atoms, which re-divides the Appendix C 2²² budget across the container instead of per atom |
| `angstrom/profile-word-in-derivation` | reject/decrypt | Flipping `TAG_PROFILE` from `1` to `0` yields a different `K_atomroot`, so every atom fails to open rather than returning unauthenticated plaintext | An implementation omitting OF-16. **The only fail-open in the header that would produce plausible plaintext with no error**, because zero-auth has no tag to fail |
| `angstrom/atom-transplant-rejected` | reject/decrypt | At `TAG_PROFILE = 1`: an atom lifted from container A into container B, both sharing one object secret and differing **only** in `container_id`, → `ErrAtomIntegrity`, zero plaintext released | Omitting `container_id` from `K_atomroot`'s exporter context, losing the only binding available where RFC 9459 forbids AAD |
| `angstrom/atom-transplant-zero-auth` | open | At `TAG_PROFILE = 0`: the same transplant returns a plaintext that MUST NOT equal the original, pinned byte for byte, with **no error**. `notes` MUST state: this is **confidentiality, not integrity** — nothing announces that the garbage is garbage | An implementation that invents an error here, and any documentation claiming zero-auth detects transplantation. Split from a single `reject` row whose tag profile was unpinned, and which at zero-auth asserted a rejection that by construction never occurs |
| `angstrom/atom-tag-tamper` | reject ×6 | At `TAG_PROFILE` 1, 2 and 3, in narrow binary and narrow string: one flipped ciphertext byte, and one flipped tag byte, each → `ErrAtomIntegrity` at stage `decrypt`, with zero plaintext and zero partial plaintext released (CONF-22) | **An angstrom reader that computes no tag at all** — i.e. treats every profile as zero-auth. Before this row it passed every other vector in this group, every round-trip test, and every overhead vector, because `ErrAtomIntegrity` was raised by nothing (CONF-45) |
| `angstrom/tag-leftmost-truncation` | derive | For one pinned key, nonce and plaintext: the full 128-bit GCM tag, and the 4-, 8- and 12-byte tags, asserted to be its **leftmost** 4, 8 and 12 bytes. `must_not_equal` carries the rightmost-truncated forms with `why: "tag truncated from the wrong end"` | Go's hand-written GHASH truncation (§8.8) taking the wrong end — invisible to a round trip, invisible to every other vector, and incompatible with a WebCrypto reader using native `tagLength` |
| `angstrom/class-key-derivation` | derive | `ALLOC_MASK = 0`, `KEY_MODE = 1`: `K_class` for identifiers 256 and 257 is **one** key derived from `I2OSP(1,4)`; for 512 a second derived from `I2OSP(2,4)`; `distinct` over the two; ciphertext for both atoms in class 1 pinned. Wide equivalent with `KID = 5` derived from `I2OSP(5,4)`. `must_not_equal` carries the masked-identifier (`I2OSP(256,4)`) and full-identifier forms | An implementation passing the masked identifier or the full identifier into the derivation (ANG-36) — both round-trip perfectly and are incompatible with every other implementation, in the one profile scoped for 500 M-atom columns, where the failure is 500 M unreadable cells |
| `angstrom/reject-keymode1-tag32` | reject/parse | A profile word with `KEY_MODE = 1` and `TAG_PROFILE = 1` → `ErrUnregisteredAtomProfile` before any key material is touched, in both narrow and wide | An implementer choosing the two options this specification pairs in its own text — columnar scale ⇒ `KEY_MODE 1`; ≤2× at 10 bytes ⇒ angstrom-32 narrow binary — and landing on a class key 128× over Appendix C's budget from legitimate reads alone (ANG-5b) |
| `angstrom/short-tag-attestation` | reject ×2 | Constructing an angstrom-32 or angstrom-64 sealer without the mediator attestation → `ErrShortTagUnmediated`; a configuration default does **not** satisfy it | An SDK reaching a 32-bit tag by setting two bits in the profile word, with the one control on the mode unenforced (ANG-27) |
| `angstrom/zero-auth-reader-refusal` | reject ×2 | A zero-auth context presented with **no** container signature, and with an **invalid** one, each → `ErrZeroAuthUnverifiedContainer`, zero atoms opened | A reader that implements all six writer preconditions and still returns attacker-chosen plaintext, because nothing obliged it to check the only integrity mechanism the mode has (ANG-28c) |
| `angstrom/atom-under-4-bytes` | reject ×4 | A 3-byte atom refused at seal and rejected at open, once per encoding; and a string atom whose decoded `P` is negative → `ErrAtomTooSmall` **before any key is derived** | An implementation reading §8.9.6's ratio table as a licence to emit a 3-byte atom, and a string decoder computing a negative ciphertext length (ANG-26a) |
| `angstrom/header-trailing-data` | reject/parse | One appended byte after a complete angstrom container header, within the buffer the container supplies → `ErrTrailingData` | An unauthenticated channel appended to a binding-covered structure, and two sidecar byte strings that are one container header (OF-41) |
| `angstrom/container-id-on-the-wire` | seal + derive | A container header with a pinned 16-byte `container_id` at offset 7; `binding_input_hex` includes it; `K_atomroot` reproduces from KS-35's context over exactly those bytes. `must_not_equal` carries `K_atomroot` derived with the id omitted | An implementation agreeing `container_id` out of band — under which no two implementations can open each other's atoms at all (ANG-29a) |
| `angstrom/binding-input-includes-profile-word` | seal | For an angstrom container header, `binding_input_hex` pins bytes `0 .. end of last section` **including the 2-byte profile word at offsets 5–6 and the container id**; `binding_hex` is the 16-byte tag over exactly those bytes. `must_not_equal` carries the tag over the same range with the profile word elided, `why: "angstrom profile word omitted from BindingInput"` | An implementation that relies on OF-16 alone and omits the word from PB-3's input. **OF-16's deliberate redundancy hides that error from every reject vector**, because a flipped word fails through the derivation either way; only pinning `binding_input_hex` distinguishes them |
| `angstrom/sniff-trap-binary` | open | A narrow-**binary** atom whose 4 identifier bytes are all base64 characters **and** contain `0x3A` — e.g. `74 3A 42 3A`, reading as `t:B:` — opens correctly as binary under a header declaring `ENCODING = 0` | **Any reader that sniffs.** Constructed to be maximally attractive to a sniffer, so it fails deterministically instead of on 0.39 %/1.55 % of a customer's data |
| `angstrom/sigil-bitflip` | reject | In a narrow context, a sigil flipped `0x74 → 0x54` is **rejected**, not re-parsed as wide; and the reverse | A reader letting the sigil select the parse — a single-bit corruption becoming a misparse |
| `angstrom/b64int-canonical-reject` | reject/parse ×5 | `AB`, `AAB`, `AAAAAAB` rejected as non-canonical; `B` accepted; `/` (63) and `BA` (64) accepted; a 7-char identifier and a 6-char identifier ≥ 2³² both rejected as out of range | Three validly-signed spellings of one atom inside one signed container; and an implementation checking length ≤ 6 but omitting the separate 2³² range check |
| `angstrom/b64-body-padded-reject` | reject/parse ×3 | `=` padding, non-zero trailing bits, and length ≡ 1 (mod 4) each rejected; the unpadded spelling accepted and decrypted | A port using its language's default base64 encoder (which pads) or decoder (which accepts both) |
| `angstrom/value-zero-reject` | reject ×4 | Narrow identifier 0, wide `KID` 0 and wide `IV` 0 refused at seal and rejected at open, in binary and string encodings | Starting counters at 0 — the all-zero nonce, with nothing else in the format to detect it |
| `angstrom/scan-bound` | reject/parse ×3 | A 7+-character identifier with no colon → `ErrAtomScanBound` after at most 7 bytes; the wide second field the same; an unterminated body → `ErrAtomTooLarge` at the derived bound | The memory-exhaustion surface angstrom's absent length field creates; and an implementation using K20's looser ~24-byte estimate, which never fires |
| `angstrom/profile-word-exhaustive` | reject | All 65,536 values enumerated: exactly **112 parse** (§8.2), and every other rejected with the token **OF-40 selects** — not a token chosen from a set. The 28 zero-auth words among the 112 additionally **refuse to open** without ANG-35's explicit per-container-type permission (`ErrZeroAuthNotPermitted`) | A parser masking off fields it does not understand — ignoring bits 15–11, accepting mask 3 with a narrow encoding, a narrow mask with a wide encoding, `KEY_MODE 1` + angstrom-32, `CIPHER = 1`, or `PERMUTED_ALLOC = 1` as a no-op. **And a suite that cannot state a single expected verdict**, because four requirements named four tokens for one multiply-invalid word |
| `angstrom/reject-cipher-ctr` | reject/parse | `CIPHER = 1` → `ErrUnsupportedCipher` at seal and open | Shipping the CTR path because its counter-block rule is specified — confusing a reserved-and-pinned registry entry for a permitted mode |
| `angstrom/sigil-defaults` | seal ×4 | Binary defaults to no sigil, string to sigil present; both flags exercised in the opposite direction | A port applying the string default to binary containers (2 B per atom on the mode whose reason to exist is bytes), or the reverse |
| `angstrom/angstrom32-length-cap` | reject ×2 | angstrom-32 refuses a 33-byte ciphertext at seal and open; accepts 32 | Treating the cap as advice — a 4 KB atom drops the forgery bound from ~2⁻³¹ to ~2⁻²⁵ with no wire-visible difference, and the object still round-trips |
| `angstrom/angstrom64-length-cap` | reject ×2 | angstrom-64 refuses a 32,769-byte ciphertext at seal and open (`ErrAtomTooLarge`); accepts 32,768 | Falling out of SP 800-38D Appendix C Table 2's 2¹⁵-byte row (where 2³² invocations apply) into the 2¹⁷-byte row (2²⁹) while enforcing a 2³² budget (ANG-26) |
| `angstrom/angstrom64-class-atom-cap` | reject ×4 | Under `KEY_MODE = 1` + angstrom-64: wide accepts `IV = 65536` and refuses at seal / rejects at open `IV = 65537` (`ErrAtomSpaceExhausted`); narrow `ALLOC_MASK = 2` accepts `counter = 65535` and refuses at seal / rejects at open `counter = 65536` (`ErrAtomSpaceExhausted`). Angstrom-96 and `KEY_MODE = 0` accept both | Exhausting ANG-5c's 2³² per-class invocation budget in 1–8 ordinary read passes over an uncapped class key (ANG-5d) |
| `angstrom/atom-over-64kib` | reject ×2 | 65,537 bytes rejected in every profile | An unbounded keystream per fixed IV |
| `angstrom/prefix-by-magnitude` | seal ×12 | Narrow-string prefix at identifiers 1, 63, 64, 4095, 4096, 262143, 262144, 16777215, 16777216, 1073741823, 1073741824, 4294967295 → 4,4,5,5,6,6,7,7,8,8,9,9 B | A suite sweeping payload size instead of identifier magnitude: prefix width is a function of the *identifier*, so a payload sweep at a low index passes permanently |
| `angstrom/dense-sequential-allocation` | seal | Under `ALLOC_MASK = 0`, `identifier = (class_index << 8) \| counter` (ANG-14): class 0 emits **1, 2**, class 1 emits **256, 257**, class 2 emits **512, 513**, class 3 emits **768, 769** — **dense**, classes and counters from 0 with the composed value 0 skipped. `must_not_equal` carries `257, 513, 769` with `why: "class and counter both allocated from 1, which makes identifiers 1–63 and the 4-byte narrow-string prefix unreachable"`, and `2³¹, 2³⁰, 3·2³⁰` with `why: "van der Corput allocation"` | A port carrying the draft's van der Corput allocation, which adds 5 B of prefix to every atom outside the first class for headroom ANG-16 forbids using; **and a port that starts both components at 1, under which CIP-A's pinned one-character identifier, §8.4.1's first row and every 4-byte-prefix figure in §8.9.3 are unreachable**. Pins the first *two* identifiers of each class so the counter's start value is asserted, not inferred |
| `angstrom/wide-identifier-nonce` | derive | For `KID = 5`, `IV = 9`: nonce `00000005 00000009 00000000`, derivation context the 8 identifier bytes, ciphertext pinned | The same OQ8 ambiguity, on the nonce side |
| `angstrom/zero-auth-refusal` | reject ×5 | Zero-auth construction refused when: the attestation is absent; the attestation is SDK-supplied rather than a per-call argument; the container binding is absent (precondition 3); `ALLOC_MASK` was re-issued (precondition 6) — each `ErrZeroAuthRefused`; and an atom presented alone → `ErrAtomContainerMissing` | An SDK reaching zero-auth via a configuration default, and a reader that opens a bare atom — neither visible in a round-trip corpus. Scoped to the four preconditions a writer can **mechanically verify or receive** (ANG-28); 1 and 4 are reader properties and are covered by `angstrom/zero-auth-reader-refusal` |
| `angstrom/binding-before-atoms` | reject/binding | A container header with one policy byte flipped → `ErrPolicyBindingMismatch`, zero atoms opened | The claim that angstrom has no header-level binding (§16.20) |

### Group I — references, bundle, signature, inspect

| id | kind | proves | catches |
|---|---|---|---|
| `reference-content-address` | open | A `0x31` policy resolves offline, its bytes hash to the 32-byte body; one changed byte in the bundle → `ErrPolicyReferenceMismatch` | Opaque-identifier implementations that leave the resolved policy outside every integrity mechanism (G14) |
| `reference-length-and-offline` | reject ×2 | A reference body of any length ≠ 32 → `ErrPolicyMalformed`; an unresolvable reference → `ErrPolicyReferenceUnresolvable` **with no network attempt** (import-graph denylist enforced) | A reader that fetches a reference, destroying the offline property the format is for |
| `reject-unresolvable-locator-reference` | reject/parse | An unresolvable locator reference → `ErrUnresolvedReference`, private key withheld | Same, on the locator path |
| `bundle-roundtrip` | seal + open | A bundle (profile `0x40`, no payload) whose metadata section carries a dictionary with all four keys; every content-address key verified on load; a trailing byte → `ErrTrailingData` | A bundle parser that skips its own binding, or accepts a payload |
| `bundle-binding-required` | reject/binding | A bundle with a tampered dictionary → `ErrPolicyBindingMismatch`, and no dictionary entry is trusted | Trusting dictionary entries before verifying the bundle that carried them |
| `writer-signature-framing` | open ×3 | Class `0x00` → 67 B field, class `0x01` → 98 B, both last in the header; classes `0x02`–`0xFF` → `ErrUnsupportedSignerClass` | A port emitting DER, or placing the signature before the binding tag (making it transplantable between objects sharing a policy) |
| `writer-signature-low-s` | reject ×5 | A DER-encoded signature, a 63-byte and a 65-byte field, `s == (n+1)/2`, and `s == n` each → `ErrSignatureMalleable`; `s == (n−1)/2` **accepted** | The predecessor's length-prefixed divergence; signature malleability as a second spelling of one signed object; **and the one value of `s` at which "low-S" implementations disagree**. Both platforms' signers emit high-S about half the time (100/200 measured [M]) and both platforms' verifiers accept it, so a delegated check is no check |
| `writer-signature-object-unique` | reject/parse | A valid signature transplanted onto a second object sharing the same policy → `ErrSignatureInvalid`, **stage `parse`** (§5.4 step 2 — verification precedes any key material) | NG-15's transplantable-assertion defect. Re-staged from `decrypt`: a signature check that needs the private key is not a signature check |
| `writer-signature-payload-substituted` | open | An object whose payload is re-sealed under the **same header and the same object secret** still verifies its writer signature; the harness asserts the API reports **header-only** attestation | An implementation, or a caller, reading a verified writer signature as attestation of the object's **content** (OF-28b) |
| `writer-signature-present-must-verify` | reject/parse | An object with `HAS_WRITER_SIGNATURE` set and a corrupted signature → `ErrSignatureInvalid`, on a path where OF-38 makes the field optional | A reader that parses the field and disregards it — conformant under the old text, and one that makes OF-29's entire ingest control vacuous (OF-39) |
| `bundle-signature-required` | reject ×3 | A bundle carrying dictionary key 1, and one carrying key 3, each **unsigned** → `ErrWriterSignatureRequired`; one signed by a key not configured at the reader → `ErrSignatureInvalid` | Signer substitution and locator redirection through an attacker-minted bundle whose own binding verifies perfectly, because the binding proves internal consistency and not authorship (OF-37, OF-37b) |
| `locator-reference-resolves-to-triple` | open ×3 | A `0x1`-scheme locator resolving to a `ResolvedLocator` triple: config octet, body and kid all replace the wire locator; a referencing header with a non-zero kid class → `ErrInvalidLocator`; a resolved locator whose own scheme is `reference` → `ErrInvalidLocator` | The three defensible readings of "locator body bytes", two of which leave the PEP profile of §9.4.2 unable to name a key (OF-20a) |
| `untrusted-ingest-requires-signature` | reject | An unsigned object on an untrusted-ingest path → `ErrWriterSignatureRequired` | The `INSERT`-passthrough attack: an attacker-minted header whose plaintext policy names low-sensitivity attributes, trusted with no key and no binding check |
| `inspect-unauthenticated` | open ×3 | `0x11` → full FQN list, `Authenticated: false`, no key configured; `0x21` → `PolicyEncrypted: true`, `Policy: nil`; `0x31` without the bundle → `ErrUnresolvedReference` | Callers and implementations treating keyless FQN extraction as authenticated |

### Group J — overhead

| id | kind | proves | catches |
|---|---|---|---|
| `overhead-<row-id>` (one per **absolute** §9.4.3 row, ids from that table's first column) | seal, or `open` + `behavioural` for the two signature rows | `expect.sizes.overhead` reproduces the row's integer exactly, with `covers: overhead-table:<row-id>`. Payload-bearing rows assert overhead identical at payload sizes `{0, 11, 32, 64, 1048576}`; payload-less rows carry no sweep (CONF-35) | An overhead figure computed rather than measured. D7's exact defect: the draft and its own table disagreed by one byte, consistently, across three rows (and U10 the same in angstrom). The id form matches the `covers` token exactly, so the bidirectional gate is implementable |
| `angstrom/overhead-CIP-A` | seal ×32 | All 32 rows of §8.9 (4 shapes × 4 tag profiles × sigil present/absent) against CIP-A | Framing drift — a 1-byte sigil, a padded body, a length field crept in, base64-of-bytes instead of base64-int. **Anchors the 8 B figure §11.8's decision tree turns on** |
| `canonical-standard-s1-pep-offsets` | seal | §9.4.2's byte map: header 93, object 118, overhead 108, bound range `0..43` | A writer emitting a zero-length inline locator instead of a reference; a 2-byte policy reference instead of a 32-byte content address; **and it is the row that supersedes G1's 73 B** |
| `nano-amortization-pinned` | seal | Header and frame overhead pinned per profile; §9.4.3's 82,093 B worked example reproduced from those pinned values | A figure quoted from a document rather than derived from the wire |

### Group K — the sweeps are **harness gates, not vectors**

Both were previously listed as `reject (generated)` vector rows and neither could
be one: `enum-coverage-derived`'s content is a function of the implementation
under test, which contradicts CONF-10 and CONF-40; `single-bit-flip-sweep` is
addressed by bit position over a canonical object, which is the byte-offset
addressing CONF-41 forbids. They are the two highest-value artifacts in the suite
and are therefore relocated rather than dropped.

| gate | specified at | asserts |
|---|---|---|
| enum and reserved-bit coverage | **CONF-33** (§12.8) | Every registered enum value and reserved bit position, enumerated from the parser's tables at run time, is named by some vector's `covers`. Fails the run otherwise |
| single-bit-flip sweep | **CONF-48** (§12.8) | Exhaustive single-bit flip over a canonical object of each mode: every bit either fails to parse, fails to open, or derives a different key. Exemptions live in `v/bitflip-exemptions.json`, named **structurally** (field + bit index within the field), each with a `why`; an exemption with no `why` fails the run. Standing regression for DEV-1 and for OF-16 |

### Group L — bare profile *(all `blocked_on: "U3"`)*

`bare/ff1-ssn-kat` (incl. a leading-zero plaintext) · `bare/ff1-phone-kat` ·
`bare/ff1-int32-kat` · `bare/ff1-int64-kat` · `bare/int32-sign-flip` ·
`bare/tweak-record-bound` · `bare/tweak-column-constant` ·
`bare/tweak-unavailable-refusal` · `bare/key-separation` (all seven subkeys
distinct) · `bare/descriptor-det-cbor` · `bare/sidecar-tamper` ·
`bare/binding-tamper` · `bare/refuse-no-sidecar` · `bare/refuse-column-mismatch` ·
`bare/refuse-ff3` · `bare/refuse-pin` · `bare/refuse-utf8` ·
`bare/refuse-float` · `bare/refuse-base64` · `bare/refuse-separators` ·
`bare/refuse-no-attestation` · `bare/refuse-private-unattested` ·
`bare/null-passthrough` · `bare/cross-language-parity` ·
**`bare/wrong-key-silent`**.

`bare/wrong-key-silent` is a **negative-security vector**: deciphering under a
wrong key returns a valid in-domain value and **no error of any kind**, asserted
as the specified behaviour. It exists so a future implementer cannot "fix" the
absence of detection, and so no documentation can claim the profile detects wrong
keys or wrong epochs.

### B.1 Required `MANIFEST.missing` entries at first publication

| id | blocks | blocked_on |
|---|---|---|
| `bare/*` (26 vectors) | `bare-r`, `bare-w` | `U3` |
| `angstrom/*` string vectors, if the alphabet is unresolved | `angstrom-r`, `angstrom-w` | `OPEN-9` |

**No other hole is permitted at publication.** OQ8 and U11 are closed (§16.14,
§16.15) and their vectors are required, not missing. **The `seal`-vector row is
deleted**: OPEN-5 is closed negatively [M] — `crypto/hpke` has no sender-side
seam — and KS-37 makes the seam the hand-built `Encap`, so `seal` vectors are
producible and are required, not missing. Every `*-w` class is additionally
unclaimable today for the reason in §12.8 — that is a fact recorded in the
report, not a `missing` entry, because the vectors exist and only the second
sealer does not.

---

*End of specification.*
