# Binary TDF v13 — ratified decisions

**2026-08-02. Will Ackerly.** These were settled in working session and are
**binding on the spec**. Where a decision contradicts `ATOM-MODES-DRAFT.md`,
`SCOPE.md`, `PRIOR-ART.md` or `impl/SPEC.md`, this document wins and the other is
stale.

Confidence labels used throughout the packet: **[M]** measured in this tree ·
**[V]** verified from source · **[S]** from a primary standard · **[R]** reported
· **[U]** unverified · **[D]** disputed.

---

## D0. The four scope decisions

1. **Clean break.** v13 (`L1M`) is the only format read or written. No v12 wire
   compat in either direction, no `L2L` compat. Deleted: the unkeyed SHA-256
   binding, the empty-HKDF-info single key, the version-floor predicate.
   Old objects stay with old SDKs.
2. **Native wrap only.** No requirement to rewrap through the unmodified deployed
   DSP KAS. Binary TDF's CBOR key-access-object shape is not binding. Server-side
   change is acceptable.
3. **CBOR remains the target encoding.** DSP's integer-key registry is
   reusable-by-default, **not** binding. Every deviation is justified individually.
4. **Three modes**, plus a fourth profile held at arm's length (D9).

**Consequence, stated plainly:** decisions 1 and 2 together delete *both*
key-release paths v13 had. Decision 2 kills the CBOR-KAO path; **decision 1 kills
the native path**, because it changes magic, salt, binding construction and policy
encoding — every one of which the platform's nano rewrap handler parses. A v13
key-release service is therefore in scope, not assumed. `design/KAS-COMPAT.md` and
`design/MIGRATION-PG-PROXY.md` are **superseded** and must not be quoted.

---

## D1. Policy binding — keyed MAC, not key-derivation binding

**Rejected:** folding the policy into the HPKE `info` so a substituted policy
derives a different key. It works — spike-verified [M], `spikes/hpke-keywrap/` —
and it is elegant: zero wire bytes, nothing to forge, policy substitution
structurally impossible rather than detected.

**It is rejected because it makes policy immutable without re-encrypting the
payload.** Reclassification, declassification, adding an attribute, fixing a
typo'd FQN, or re-encoding a semantically identical policy would each require
decrypting and re-encrypting every byte of content. For a 10,000-frame collection
that is 10,000 re-encryptions to change one attribute. For a per-cell PEP it is
the whole column.

**Ratified instead:**

```
purpose statement (info) = format name ‖ suite ids           ← STABLE
K_bind   = exporter("nanotdf:v13:policy-binding")
binding  = HMAC-SHA256(K_bind, policy_raw ‖ metadata_raw ‖ key_access_raw)[0:16]
```

The policy is **not** in the purpose statement. So:

- Reclassification is a header rewrite. Recompute the MAC under the same `K_bind`
  from the same unchanged secret; the payload is untouched.
- Failures stay distinguishable — `ErrPolicyBindingMismatch` is not
  `ErrIntegrity`. An operator can be told *why* access failed.
- Verify-before-decrypt is available: a PEP checks the binding without touching
  payload, and the check runs **before** any decryption.
- Forgery still requires `K_bind`, which requires the key agreement. Defect D1 is
  fixed by *keying* the binding, which was always the R12 answer.

**Tag length is 16 bytes, not 8.** The v12 tail was 8 bytes and unkeyed, so
truncation cost nothing that was not already free. This tag now gates something
real; 8 more bytes on a ~150 B object is ~5% for the field the entire security
argument rests on.

**Accepted cost:** distinguishable errors are an oracle. An attacker learns
whether a forged binding passed, separately from whether decryption worked. They
still cannot *produce* a passing forgery without `K_bind`, so this is a
distinguisher, not a break, and it is traded knowingly for operator diagnostics
on every denial.

**The binding MUST be verified before any plaintext is released** — payload and
embedded policy alike.

---

## D2. Key agreement — HPKE base mode, export-only

`crypto/hpke`, Go 1.26 standard library. Verified present in this tree [M]:
`DHKEM(ecdh.Curve)`, `ExportOnly()`, `NewSender`/`NewRecipient`,
`(*Sender).Export`, `(*Recipient).Export`.

- **Mode:** base (no PSK, no sender auth).
- **AEAD id:** `0xFFFF`, export-only. HPKE never encrypts anything for us; we keep
  our own framing, nonce discipline and tag lengths, which is where the byte
  budget lives.
- **Ephemeral point:** HPKE emits `enc` as 65-byte uncompressed SEC1. We compress
  to **33 bytes at our framing layer only** and decompress before handing it back
  to HPKE. −32 B, round-trip verified exact [M]. The KEM is never forked, so
  RFC 9180 §A.3's external test vectors still apply.
- **The stdlib benefit is RECIPIENT-SIDE ONLY.** Measured 2026-08-02 [M]:
  `crypto/hpke` exposes **no randomness seam** — `NewSender(pk, kdf, aead, info)`
  is the entire sender surface, with no `io.Reader` anywhere in the package. The
  ephemeral is drawn internally and cannot be pinned.

  That makes byte-pinned seal vectors impossible with the stdlib sender, and
  deterministic vectors are the whole remedy for defect D10. So:

  > The **sender** builds Encap by hand over `crypto/ecdh` + `crypto/hkdf`,
  > seeded from an injectable reader. The **recipient** uses stdlib
  > `crypto/hpke`. A conformance vector MUST prove the two agree.

  This is a real narrowing of D2's original argument and is recorded rather than
  glossed. Two things soften it. The recipient is the half that parses
  attacker-controlled bytes, so the audited implementation sits where the risk
  is. And our sender being checked against *their* recipient is a genuine
  cross-implementation check — the exact property the predecessor formats lacked,
  now available on the Go side as well as across Go and the browser.

- **Browser:** WebCrypto has no HPKE. `ts/` implements RFC 9180 §4.1 decap, §5.1
  base-mode schedule and §5.3 export over WebCrypto ECDH and HMAC-SHA256 —
  **85 lines, zero dependencies, verified to reproduce Go stdlib byte-for-byte**
  [M], `spikes/hpke-crossimpl/`. WebCrypto's one-shot HKDF is unusable here: it
  fuses Extract and Expand and never exposes the PRK, which HPKE needs for several
  separate Expands.

### Derived subkeys

One agreement, one secret, several single-purpose keys. Never one key for two jobs
(defect D3).

| exporter label | purpose |
|---|---|
| `nanotdf:v13:aead-key` | payload / frame / atom encryption |
| `nanotdf:v13:policy-key` | sealing the **policy** section |
| `nanotdf:v13:metadata-key` | sealing the **metadata** section |
| `nanotdf:v13:key-access-key` | sealing the **key-access** section |
| `nanotdf:v13:policy-binding` | the D1 binding MAC |

**Three separate section keys is the fix for a blocking scope finding.** Sealing
all three sections under one `K_policy` with one fixed nonce is textbook GCM nonce
reuse — and the clean break deleted the reserved-IV-0 rule that had been hiding
it. That reservation was a *symptom* of the real rule; deleting it deleted the
rule. Restated normatively:

> **No two encryptions under any one derived key may share a nonce.**

One labelled subkey per sealed section satisfies it at zero wire cost. A vector
MUST seal all three sections in one object and assert three distinct keys.

---

## D3. The purpose statement never travels

`info` is an input both sides reconstruct, never a wire field. **Zero bytes.**

| component | reader obtains it from |
|---|---|
| format name | the magic bytes `L1M` |
| KEM id | the suite selector |
| KDF id | the suite selector |
| AEAD id | constant for v13 (`0xFFFF`) |

**Normative rule:**

> Every input to the key-derivation purpose statement MUST be either a constant of
> the format version, or reconstructible from header bytes that already exist for
> another reason. No field may be added to the wire solely to feed it.

### Suite selector — reuse bits already spent

Binding-config **bits 0–2** currently hold a curve enum of which only value `0`
was ever implemented. Redefined as the **HPKE suite selector**: 8 suites, zero new
bytes.

| id | suite | status |
|---|---|---|
| 0 | DHKEM(P-256) + HKDF-SHA256 + export-only | **mandatory to implement** (default) |
| 1 | DHKEM(P-384) + HKDF-SHA384 + export-only | **mandatory to implement** — the P-384 / CNSA 1.0 tenant case (promoted from reserved) |
| 2 | MLKEM768-P256 hybrid + HKDF-SHA256 + export-only | reserved — post-quantum; reject by name |
| 3–7 | — | reserved; reject |

The selector protects itself: flipping the bits makes the reader reconstruct a
different purpose statement, derive different keys and fail closed. There is no
downgrade, because a mismatched suite yields a useless key rather than a weaker
one. A reader that does not implement the named suite MUST refuse by name.

Post-quantum is therefore a **suite change, not a format change**.

---

## D4. Atom shapes — four, and how a reader tells them apart

| shape | default framing | overhead |
|---|---|---|
| narrow binary | `value(4)` | **4 B** + tag |
| wide binary | `KID(4) ‖ IV(4)` | **8 B** + tag |
| narrow string | `t:<b64int>:<b64 ct>` | **4 B** + tag |
| wide string | `T:<b64int>:<b64int>:<b64 ct>` | see D6 |

**Wide string is in scope.** A parquet file large enough to need 2³² keys still
has string columns; telling that deployment "binary only" means it base64s by hand
and pays more.

### Sigils: opposite defaults, symmetric flags

| shape | default | flag |
|---|---|---|
| binary | **no sigil** | `sigil = true`, opt **in** |
| string | **sigil present** | `suppress-sigil = true`, opt **out** |

Binary containers do not have a detection problem — a parquet cell or a protobuf
field is already located — so the two sigil bytes buy nothing there by default.
Opt in when a container has *mixed* protected and unprotected fields.

String containers do have one, so the sigil is on by default. Opt out when the
schema makes it a static fact which fields are protected (e.g. "every `lat` and
`lon` in this CoT variant is sealed").

### Encoding is declared, never sniffed

**Normative:**

> An atom encoding MUST be determined from the enclosing context's header. A
> reader MUST NOT infer the encoding from an atom's leading bytes. A sigil, where
> present, is a detection hint only and carries no authority.

Narrow-binary and narrow-string are **not** structurally separable. Measured
against a uniformly random 4-byte identifier: it contains `0x3A` (`:`) ~1.6% of
the time, and lies entirely within the base64 alphabet `(64/256)⁴` ≈ 0.4% of the
time. At a million atoms that is thousands of silent misparses, with no tag to
catch them in zero-auth mode.

This rule is also what makes the one-bit Hamming distance between `t:` (0x74) and
`T:` (0x54) survivable: a flipped bit costs a missed detection, never a misparse.

### Tag length is per-context, not per-atom

The header fixes it at 0 / 32 / 64 / 96 bits for every atom in the context.
Per-atom choice would let the weakest atom set the security level for the whole
container.

---

## D5. MUST-SPEC #1 — counter-block construction. **Retained.**

> The CTR counter block MUST be constructed as `atom_value ‖ block_index`, with
> the atom value in the **HIGH-order** bits and the block index in the
> **LOW-order** bits. An implementation MUST NOT zero-extend the atom value into
> the counter block.

Demonstrated, not asserted [M] — `spikes/angstrom-counterblock/`. Under the naive
construction the XOR of two adjacent atoms' plaintexts is recoverable from
ciphertext alone, for every atom over 16 bytes, with no tag to catch it.

It must be normative because **the naive reading is what you get by doing the
obvious thing**, and it is wrong only for the mode angstrom uses. GCM is immune for
free — it derives `J0` and counts in the low 32 bits, so adjacent nonces get
disjoint counter spaces. SP 800-38A CTR hands you the counter block and makes
non-repetition your problem.

**A round-trip test cannot catch this** — both constructions round-trip perfectly.
The conformance vector MUST pin ciphertext bytes for two **adjacent** atoms.

---

## D6. MUST-SPEC #2 — keyed-permutation allocation. **Removed.**

Identifiers are allocated **sequentially**.

The draft's §5.4 claimed the permutation closes four leaks. It closes **two**. The
key-selecting prefix must stay readable — that is what tells a reader which key to
use — so the permutation only ever operated *within* a key's range and never hid
policy class at all.

| claimed leak | actually closed |
|---|---|
| which key → which policy class | **no** — the prefix is functional and must be visible |
| count per class | only against an observer seeing a *subset* of atoms |
| creation order within a class | yes |
| gap between two atoms | yes |

What remains is intra-class ordering, against an observer **who already holds the
container** — and who can therefore count atoms and read their positions directly.
The mechanism protected something the content layout already discloses.

**And it was expensive.** Base64-int is variable-length; that is the entire reason
narrow string costs 4 B. Permuting destroys it — even bounded to a 16-bit range,
every atom's identifier becomes 3 characters instead of 1:

| | permuted (16-bit) | sequential |
|---|---|---|
| narrow-string overhead | 6 B | **4 B** |

A 50% tax on the mode that exists because bytes matter, to hide ordering from
someone holding the document. Removing it also deletes a keyed-permutation
implementation from Go *and* TypeScript, its vectors, and a conformance
obligation carried forever.

**Retained from that section, as MUST — neither depends on permutation:**

- **Allocate once, generously; never grow a range in place.** A reader holding an
  older header resolves atoms in a grown range to the wrong key, or to none.
- **Reserve counters ahead of use, or fail closed on restart.** Sealing is
  stateful; a crash mid-write and a resume that reuses values is nonce reuse,
  which is fatal in a way ordering-disclosure is not. Same discipline
  `ResumeCollection` needs.

**Accepted, recorded rather than dropped:** sequential counters leak write rate
and volume per class to an observer watching a *live stream* — traffic analysis on
a CoT feed could read operational tempo. Counting packets largely defeats this
anyway, so the marginal disclosure is small. **Reserve a header bit for opt-in
permuted allocation; do not implement it.**

---

## D7. Sequential allocation restores the string byte budget

Because small values now actually occur, variable-length base64-int pays off and
the draft's original figure holds.

The overhead table MUST be **rebuilt from the wire layout and pinned by a vector
per row**. The draft and its own §7 table disagree by one byte, consistently
across three rows, and that discrepancy must be resolved once rather than carried
forward. No overhead figure ships unless a vector proves it.

---

## D8. CBOR determinism — §4.2.1 bytewise, and never the bare word "canonical"

**Normative:** RFC 8949 **§4.2.1**, bytewise lexicographic on the *encoded* key.
Go spelling: `cbor.CoreDetEncOptions()`. The unqualified term "canonical" is
forbidden in spec text.

Measured [M]: `fxamacker/cbor` v2.9.2's `CoreDetEncOptions()` (§4.2.1 bytewise)
and `CanonicalEncOptions()` (§4.2.3 length-first) — **both commonly called
"canonical"** — produce different bytes whenever a key is *shorter but bytewise
greater*, which needs mixed sign or mixed major type:

```
{24:"a", -1:"b"}   §4.2.1  ->  a2 1818 6161 20 6162
                   §4.2.3  ->  a2 20 6162 1818 6161
```

All-positive-integer maps never diverge, which is why nobody caught it: the CBOR
head byte already encodes length class within one major type. We are safe today
only by accident — the registry uses keys 1–8 with no negatives. **COSE labels are
negative-heavy by convention** (`-1` = crv, `-2` = x), so any COSE-shaped design
lands directly in the divergent region.

The binding is computed over these bytes, so a port choosing the wrong "canonical"
mints objects every conforming reader rejects — while passing all 25 current
vectors. That is defect D10's exact shape.

**Required:** a vector whose policy map carries both `24` and `-1`, so a
length-first implementation fails on it.

---

## D9. Bare profile (FPE) — scoped, named honestly, fenced

**In scope, but not a fourth mode and not a destination.** It is a ciphertext with
a sidecar, not a self-contained object. Called the **bare profile** so the name
makes an implementer check twice.

Rationale for scoping it at all: a `CHAR(9)` column that cannot be widened has two
options today — plaintext or FPE — and declining to specify it does not make the
column wider. Decide deliberately, or it arrives by accident.

Rationale for fencing it: **FPE has zero integrity.** No tag, no MAC, no room for
either. Bit-flips yield different, valid-looking, unauthenticated plaintext.

### Requirements

1. **A resolvable sidecar header is mandatory** — policy, key identity and binding
   live in the companion container header. Without one, refuse to emit. The key
   *is* identified, just not in-band.
2. **The same six zero-auth preconditions as angstrom**, including explicit caller
   attestation that a signed container exists. Bare has strictly less integrity
   than zero-auth angstrom, so it cannot have a laxer gate.
3. **FF1 only. Never FF3-1.** FF3 had published attacks and was revised.
4. **Name the document and revision** wherever FPE is described. Never write
   "NIST-approved FPE" unqualified — SP 800-38G (2016 final) and the Rev 1 draft
   disagree on which modes exist *and* on the minimum domain. **Register entry U3
   (Rev 1 finalisation unconfirmed) is blocking for this section only** and must
   close before the text ships. It does not block the three modes.
5. **A hard minimum domain size**, refusing anything below it. A 4-digit PIN is not
   protectable this way and the SDK must say so rather than oblige.
6. **A closed domain registry.** Free-form domains are refused.

### The registry

| domain | verdict |
|---|---|
| SSN, 9 digits (10⁹) | **register** — the canonical driving case |
| Phone, 10 digits (10¹⁰) | **register** |
| INT32 / INT64 | **register** — and document that it does **not** preserve ordering; any index or range query over the column breaks |
| UTF-8 free text | **refuse** — unbounded length over a huge alphabet; use angstrom |
| base64 blobs | **refuse** — already expandable, so use angstrom string mode |
| FLOAT | **refuse** — no clean domain; NaN/Inf/denormals have no sane cipher |
| PAN / credit card | **not in v1** — PCI DSS territory with its own rules on rendering a PAN unreadable. Shipping a blessed domain invites people to assume we did that analysis. A deployment registers one deliberately, with its assessor |

### The framing that keeps it in its place

> Can this column grow by 8 bytes?
> **Yes** → angstrom, positional + suppress-sigil. Real integrity, real key identity.
> **No, genuinely** → bare profile, sidecar required, signed container required.

angstrom over a column widened by 8 bytes is **strictly better than FPE on every
axis**. Bare profile is what you use *while the schema change is scheduled* — an
on-ramp, not a destination. Framing it otherwise is the actual risk, because it is
always the easiest short-term option.

---

## D10. Open, and deliberately not closed here

| # | item | blocks |
|---|---|---|
| U2 | Whether RFC 9180's labeled key schedule has an approved-mode / CAVP path, and whether Go's FIPS 140-3 module covers `crypto/hpke` | **D2** |
| U3 | SP 800-38G Rev 1 finalisation | **D9 only** |
| G27 | The v13 key-release service — named deliverable, its own wire encoding and vectors | every rewrap-dependent use case |
| — | Java v13. Two PEPs share one database and one column; a clean break cannot be executed by the Go side alone | cutover on any shared store |
