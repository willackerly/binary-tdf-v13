# Binary TDF v13 (`L1M`)

**Compact, policy-bound encryption for files, streams, and individual fields inside existing formats — from one wire specification.**

Binary TDF v13 binds an attribute-based access policy directly to encrypted data using one shared header, one key schedule, and one parser. Protect a standalone file with **15 bytes** of framing, a million-frame stream at **18 bytes** per frame, or a 10-byte database cell inside Parquet or JSON with **8 bytes** of authenticated overhead — and reclassify an entire archive by rewriting a single header without re-encrypting a byte of payload.

> **This repository is the contract.** Anyone should be able to build a conforming implementation in any language from these documents and test vectors alone — without reading anyone else's source code.

---

## Why Binary TDF v13?

Traditional object encryption forces a painful choice: wrap every small field in a full 150+ byte envelope (blowing up storage 10×), or fall back to format-preserving encryption (FPE) with **zero integrity**.

v13 gives you **three payload modes over one header structure**, plus a shared **bundle** for reusing policies and key locators across millions of objects:

| Need | Mode | Header sent | Overhead per unit | Stands alone? |
|---|---|---|---:|---|
| One file or blob column entry | **Standard** (`S1`, `S2`) | Every object | **15 B** (`S1`) / 24 B (`S2`) | Yes |
| Telemetry stream or many messages under one policy | **Nano** (`N1`–`N4`) | Once per stream | **18 B** (`N1`) – 32 B (`N4`) | Frame needs stream header |
| Individual cells or fields inside Parquet, JSON, XML, CoT, or PDF | **Angstrom** (`0x30`) | Once per container | **8 B** (`angstrom-32`) – 16 B (`angstrom-96`) | Atom needs container header |
| Shared policies, KAS locators, signer keys, or collection headers | **Bundle** (`0x40`) | Standalone | No payload (`210 B` example) | Yes |

<p align="center">
  <img src="design/figures/fig7-three-modes.svg" alt="The three Binary TDF v13 modes side by side: Standard S1 (+15 B), Nano N1 (+18 B), and Angstrom (+8 B)" width="760">
</p>

**When each mode wins on bytes** *(reference header: 93 B for Standard/Nano, 112 B for Angstrom with 16 B container ID)*:
- **1 value:** Standard `S1` is smallest (`108 B` total overhead).
- **2+ values under one policy:** Nano `N1` beats separate Standard objects immediately (`64.5 B` amortized at 2 frames → `18.1 B` at 1,000 frames), with **one** key-service round trip for the entire stream.
- **2+ values inside a host format:** Narrow-binary Angstrom beats `N1` starting at **2 atoms** (`angstrom-32`, 8 B/atom), **4 atoms** (`angstrom-64`, 12 B/atom), or **10 atoms** (`angstrom-96`, 16 B/atom).

---

## Meet Angstrom: Authenticated Encryption in 8 Bytes of Overhead

When your data already lives inside Parquet, Protobuf, JSON, or XML, the host format already knows where every field starts and how long it is. An **angstrom atom** carries only what the host cannot supply: a 4-byte identifier and a short authentication tag.

<p align="center">
  <img src="design/figures/fig1-one-atom.svg" alt="One narrow-binary angstrom-32 atom on a 10-byte value: 4 B identifier, 10 B ciphertext, 4 B tag (18 B total)" width="760">
</p>

**The trick is that one 4-byte identifier does three jobs at once:**
1. **Key group selector** — its high bits identify which key class the atom belongs to.
2. **Item counter** — its low bits count sequentially within that class (never wrapping; value `0` reserved).
3. **Encryption nonce** — those exact wire bytes, right-padded with zeros, form the 12-byte AES-GCM nonce. **Zero nonce bytes are ever sent on the wire.**

Because policy, key agreement, and profile settings live **once** in the container's header (for example, in a Parquet file's footer metadata or a JSON sidecar), protected columns stay compact alongside untouched plain columns:

<p align="center">
  <img src="design/figures/fig6-parquet-container.svg" alt="Conceptual Parquet file with one v13 container header in footer metadata and angstrom-32 atom cells in a protected column" width="760">
</p>

### Choosing a Tag Length (and How v13 Compares)

Every angstrom container fixes one tag length across all its atoms — never per atom — matching tag strength to payload size and operating rules:

<p align="center">
  <img src="design/figures/fig2-tag-profiles.svg" alt="Comparison of zero-auth (14 B), angstrom-32 (18 B), angstrom-64 (22 B), angstrom-96 (26 B), and nano N1 (28 B) on a 10-byte value" width="760">
</p>

*Note: `zero-auth (14 B)` is shown above for byte-budget comparison only — `TAG_PROFILE = 0` is registered on the wire but withheld from v1 (`ANG-35`).*

| Mechanism (on a **10-byte** value, excluding container header) | Total size | Forgery bound | Notes |
|---|---:|---|---|
| Format-preserving encryption (FPE) | 10 B | **None** | Zero integrity |
| **Angstrom `angstrom-32`** (narrow binary) | **18 B** (`1.8×`) | `~2⁻³¹` / attempt | Max `32 B` atom; per-atom keys only; fits inside `2×` for values `≥ 8 B` |
| **Angstrom `angstrom-64`** (narrow binary) | **22 B** (`2.2×`) | `~2⁻⁵³` / attempt | Max `32,768 B` atom (`ANG-26`); class keys capped at `65,536` atoms/key (`ANG-5d`) |
| **Angstrom `angstrom-96`** (narrow binary) | **26 B** (`2.6×`) | `~2⁻⁸⁴` / attempt | Max `65,536 B` atom; no failure-counting requirement |
| AWS DBESDK per-field / v13 Nano `N1` frame | 28 B (`2.8×`) | `2⁻¹²⁸` / `2⁻⁹⁶` | Full standalone field or self-delimiting frame |
| Parquet Modular Encryption (single GCM module) | 42 B (`4.2×`) | `2⁻¹²⁸` | Designed for ~1 MB pages, not 10-byte cells |

*Need text formats (JSON, XML, CoT)?* String shapes encode the identifier as minimal-length base64-int plus unpadded base64 ciphertext+tag (e.g., `t:B:<19 chars>` = `23 B` for a 10-byte `angstrom-32` value; `14 B+` stays inside `2×`). *Need > 4 billion atoms?* Wide shapes use an 8-byte `KID ‖ IV` identifier (`+4 B`). See [narrow/wide splits](design/figures/fig3-narrow-wide-ids.svg), [identifier-to-nonce](design/figures/fig4-id-to-nonce.svg), and [text-form layout](design/figures/fig5-text-form.svg).

### Choosing the Least Restrictive Profile (`A56`)

**Default rule: choose the least restrictive mode and profile whose byte overhead fits your budget** — so growing payloads, longer streams, or larger tables never force a painful format migration later:

- **Standalone objects & stateless clients (e.g., browser tabs):** Start at **Standard `S2`** (`0x11`, 24 B framing, 16 B tag, 8 B length) if payloads could ever exceed 16 MiB, or **`S1`** (`0x10`, 15 B framing, 12 B tag, ≤ 16 MiB). Both are stateless (fresh ephemeral HPKE key per object); stateful Nano and Angstrom writers belong server-side with durable reserve-ahead counters (`§7.5`, `ANG-17`).
- **Streams under one policy:** Start at **Nano `N3`** (`0x22`, 27 B/frame, 16 B tag, `4.29B` frames) — or **`N4`** (`0x23`, 32 B/frame) for >16 MiB frames. Step down to **`N1`** (`0x20`, 18 B/frame, `16,777,215` frame cap `SN-13`) only when saving 9 B/frame genuinely matters.
- **Sub-object cells (Parquet, JSON, XML, CoT):** Start at **`angstrom-96`** (`TAG_PROFILE = 3`, 12 B tag: 16 B narrow / 20 B wide binary) — zero `ANG-27` failure-counting mediator, full `65,536 B` atom cap, no `ANG-5d` 65,536-atom per-class cap, and universal 96-bit GCM support. Step down to **`angstrom-64`** (8 B tag, `32,768 B` cap `ANG-26`, `65,536` atoms/class `ANG-5d`, `ANG-27` mediator) or **`angstrom-32`** (4 B tag, `32 B` cap, per-atom keys only `ANG-5b`) only when 4–8 fewer bytes per cell is strictly required.
- **Complete caps & operational gotchas** (`ANG-24` no-AAD field swaps, `ANG-26a` 4-byte floor, `ANG-5d`/`ANG-15` class caps, `SN-23` termination, `PB-20` lowercase policy charset, `OF-30` unauthenticated inspection): [**`design/USAGE-GUIDE.md`**](design/USAGE-GUIDE.md).

---

## One Header, Every Mode

Every v13 object begins with the exact same 5-byte fixed preamble (`"L1M"` + binding config + profile ID) so a parser knows the format, HPKE suite, and profile — and rejects unknown codepoints before touching key material — before reading a single variable-length field.

<p align="center">
  <img src="design/figures/fig8-header-layout.svg" alt="The 159-byte CIP-1 Binary TDF v13 header layout showing optional dashed sections, 0-109 byte policy binding bracket, and 0-158 byte writer signature bracket" width="760">
</p>

- **Pinned header sizes** (27 B HTTPS KAS URL, 8 B key ID, 49 B CIP-1 CBOR policy, Suite 0): **159 B** inline + sealed policy, **143 B** inline + plaintext policy, **93 B** with both locator & policy referenced from a bundle (`112 B` / `178 B` for Angstrom with a 16 B container ID).
- **Honest bundle accounting:** A 93 B reference header depends on a pre-distributed bundle (`210 B+`); the true amortized cost is `93 B + (bundle bytes / objects sharing it)`.
- **Reclassification without re-encryption:** Because policy is bound via a keyed MAC over the header rather than mixed into payload key derivation, changing a cleartext policy rewrites only the header — payloads and frames stay byte-identical.
- **No silent downgrades:** `http://` is unrepresentable in the KAS locator (`https`, `reference`, or `none` only); unknown suites, profiles, and profile words fail closed by name; keyless inspection always reports `Authenticated: false` unless an optional object-unique ECDSA writer signature (`+67 B` indexed / `+98 B` inline) verifies.

---

## Cryptography at a Glance

| Job | Mechanism | Spec |
|---|---|---|
| Key agreement | HPKE base mode, export-only; **Suite 0** = `DHKEM(P-256, HKDF-SHA256)` *(mandatory)* | §3.2 |
| Ephemeral public key | 33-byte compressed SEC1 P-256 point (`0x02` / `0x03`) | §3.4 |
| Payload / frame / atom AEAD | AES-256-GCM (96- or 128-bit tags in Standard/Nano; 32/64/96-bit in Angstrom) | §7, §8.7 |
| Key separation | Seven labeled 32-byte HPKE exporter subkeys (`payload`, `policy`, `metadata`, `key-access`, `binding`, `atom root`, `bare` [blocked]) | §3.6 |
| Policy encoding & binding | Deterministic CBOR (RFC 8949 §4.2.1); 16-byte `HMAC-SHA256` over `HeaderPrefixAndSections` | §5, §6 |
| Nonces | Deterministic everywhere: constant `1` (Standard), frame counter (Nano), wire identifier (Angstrom) | §3.7, §7.3, §8.7 |
| Writer authentication (optional) | Raw 64-byte low-S `ECDSA-P256-SHA256` over bytes `0 .. offset(signer_class) − 1` (header only) | §10.1 |

**What v13 deliberately does *not* protect (§3.1, §8.6.3, §10.1):**
- **Traffic analysis & sequential metadata:** Angstrom's sequential identifiers reveal class membership, counts, and write order to observers holding the container.
- **Payload content attribution via writer signature:** The optional writer signature authenticates the *header and policy* (`OF-28b`), not ciphertext bytes; full-object attribution belongs to the transport or outer container.
- **Full key commitment:** The key schedule does not claim full key-commitment beyond the policy binding MAC.

---

## Repository Map & Authority Order

| Path | What it is |
|---|---|
| [`SPEC-v13.md`](SPEC-v13.md) | The normative wire specification (§1–§10 implementable today) |
| [`DECISIONS.md`](DECISIONS.md) | Ratified decisions that **bind** the specification |
| [`vectors/`](vectors/) | Language-independent conformance suite (`FORMAT.md`, `MANIFEST.json`, `v/`) |
| [`design/USAGE-GUIDE.md`](design/USAGE-GUIDE.md) | *(Non-normative)* Least-restrictive profile selection (`A56`), exact wire caps, and operational gotchas |
| [`design/`](design/) | Non-normative design rationale, concept inventory, SVG figures, and spikes |

**Authority order:** **`DECISIONS.md` wins** over stale prose in `SPEC-v13.md`. **The conformance vectors win over both** — any byte disagreement between prose and a vector is a specification defect (`SPEC-v13` §12.1).

---

## Status — Stated Plainly

**DRAFT-NORMATIVE. Pre-freeze, post-review.** `SPEC-v13.md` §1–§10 are implementable today.

Three things you must know before shipping anything:

1. **§11 (bare / FPE profile) is BLOCKED and MUST NOT SHIP** pending SP 800-38G Rev 1 status.
2. **Angstrom `zero-auth` (`TAG_PROFILE = 0`) is registered but withheld from v1** (`ANG-35`). Short-tag `angstrom-64` enforces a `32,768 B` ciphertext cap (`ANG-26`) and `65,536` atoms per class key under `KEY_MODE = 1` (`ANG-5d`). For bulk writers with unknown class cardinality `> 65,536` atoms, the ratified SDK default is `KEY_MODE = 1` with automatic `NewClass()` rotation at `65,536` atoms (or `TAG_PROFILE = 3` / `angstrom-96` when 12 B tags are acceptable and single-class addressing is desired).
3. **The vector suite is incomplete, and says so machine-readably.** The specification requires **188** vectors; **79** exist today and **109** are *declared holes* in [`vectors/MANIFEST.json`](vectors/MANIFEST.json) (77 remaining core rows, 28 `U3` bare-profile rows, 4 `OPEN-9` angstrom-string rows). Passing today's suite verifies the deterministic-CBOR anchors, Tier 1 interop paths (key schedule, framing and refusal order, standard S1/S2, nano N1/N3), Tier 2 Angstrom and short-tag safety, and verify-only writer signatures — closing the remaining holes is active work.

---

## Implementing v13

Read in this order:
1. **`SPEC-v13.md` §1–§10** — framing, header, key schedule, policy, binding. Stable requirement IDs are indexed in Appendix A (`OF-n`, `KS-n`, `PB-n`, `SN-n`, `ANG-n`, `CONF-n`).
2. **`DECISIONS.md`** — whenever something in the prose looks surprising; the decision explains why.
3. **`vectors/FORMAT.md`** — language-independent suite format. A Go, Rust, TypeScript, Java, C#, Swift, or Python harness must be able to run the suite without reading any implementation (`CONF-10`).

**Suites:** Suite **0 (P-256)** is mandatory. Suite **1 (P-384)** is reserved (not emitted, rejected by name) until its conformance vectors publish. Suite **2 (ML-KEM hybrid)** is reserved and **not adopted** (MUST NOT be represented as FIPS-enforced).

---

## Reporting a Defect

Open an issue. The highest-value reports, in order:
1. **A byte disagreement** between prose and a vector.
2. **Anything in `vectors/FORMAT.md` that forced you to read an implementation** (`CONF-10` violation).
3. **Ambiguity** that two good-faith implementers could resolve differently.

---

## Governance & Provenance

Binary TDF v13 is a **clean-slate merger of nanoTDF and DSP's Binary TDF (`L2L`)**, deliberately wire-incompatible with both so their header, binding, and policy-encoding defects are removed structurally rather than patched around.

**Maintenance and design authority sit with the TDFLite project**, which implements v13, maintains this specification, and owns the conformance suite. Publishing this contract independently is deliberate: a format readable only inside one distribution would be an absorption, not a merger. Ownership was accepted on the condition that v13 remains openly and independently implementable.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
