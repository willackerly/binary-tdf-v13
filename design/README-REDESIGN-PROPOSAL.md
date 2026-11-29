# Binary TDF v13 (`L1M`) — `README.md` Redesign Audit, Cull & Blueprint

**Target file audited:** `README.md` (100 lines, `willackerly/binary-tdf-v13` `main`)  
**Prepared:** 2026-11-28  
**Status:** Proposal for Will's review — **`README.md` has NOT been modified yet.**  
**Supporting material:** [`design/README-INVENTORY.md`](README-INVENTORY.md) (all derived tables verified against `SPEC-v13.md`, §15 gaps closed, `ANG-5d` applied) + all 8 SVGs in [`design/figures/`](figures/).

---

## Executive Summary

Binary TDF v13 solves a genuinely hard problem cleanly: **policy-bound, attribute-enforced encryption that scales from a single standalone file (`S1`/`S2`), to a multi-million-frame stream (`N1`–`N4`), all the way down to individual cells inside a Parquet file, JSON document, or tactical message (`angstrom`) at just 8 bytes of authenticated overhead — using one header structure, one HPKE key schedule, and one deterministic CBOR policy encoding.**

**A new reader cannot learn any of that from today's `README.md`.**

Today's 100-line `README.md` reads like a legal preamble and contributor rubric: it explains governance, precedence (`DECISIONS.md` and `vectors/` win over prose), draft status (`4/186` vectors, `§11` blocked), reading order, and how to file a defect — **without ever explaining what Binary TDF v13 actually does, what the three modes are, what Angstrom is, how big anything is, what cryptography it uses, or what it deliberately does not protect.**

**The fix:** Expand `README.md` from a 100-line governance notice into a crisp, **~220-line visual technical front door** using **progressive disclosure**:
- **Top half (lines 1–125):** Plain-English "so whats", a 4-row mode chooser, four crisp spec-pinned SVG figures (`fig7`, `fig1`, `fig6`, `fig2`), the "identifier does three jobs" insight behind Angstrom, and real amortised byte numbers — zero unexpanded RFC or internal requirement jargon.
- **Bottom half (lines 126–220):** Header anatomy (`fig8` + 93–159 B sizes + bundle caveat), cryptography in one table, explicit security non-goals, the exact honest status (`4/186` vectors, `§11` blocked, zero-auth withheld), implementer reading order, defect reporting, and governance — preserving **100%** of the current README's contract-first rigor.

---

## 1. Reader & Audience Inventory (Human + Non-Human)

| # | Audience | 30-Second Question | Why They Bounce Today | Ideal Landing Experience |
|---|---|---|---|---|
| **H1** | **Data / Systems Architect** *(Parquet, Postgres, JSON, CoT, HL7, telemetry)* | "Can I encrypt individual columns, fields, or messages with policy control without blowing up storage 3–4× or dropping integrity like FPE?" | Today's README never mentions modes, overhead, Parquet, JSON, or Angstrom — zero signal that v13 solves sub-object encryption. | Immediate plain-English value prop ("protect a file, a stream, or a 10-byte database cell with one format"), mode chooser table, `fig7-three-modes.svg`, and `fig6-parquet-container.svg`. |
| **H2** | **Security Engineer / Cryptographic Reviewer** *(auditing primitives, tag bounds, threat model)* | "What exact crypto is this? How can 8 bytes of overhead be safe? What does it *not* protect?" | No cryptography table, no mention of HPKE P-256 / AES-256-GCM / HMAC-SHA256, no short-tag rules (`ANG-26`, `ANG-5d`), no threat-model boundaries. | Visual explanation of the 3-job identifier (`fig1` + `fig2` with `2×` budget line), one-table **Cryptography at a Glance**, explicit **What v13 Deliberately Does Not Protect**, and pointers to `SPEC-v13.md` & `DECISIONS.md`. |
| **H3** | **Format / SDK Implementer** *(writing a Go, Rust, TS, Java, Python, or Swift implementation from the contract)* | "What do I read first? Which suites and modes are mandatory? How complete is the vector suite?" | Actually well served today (lines 18–84), *except* they have no mental map of the header or modes before opening a 7,260-line `SPEC-v13.md`. | Keep every contract rule (`DECISIONS.md` wins, vectors win over both, `4/186` honest status, `§11` blocked, `CONF-10`), now preceded by `fig8-header-layout.svg` and a clear mode/profile map so `SPEC-v13.md` makes immediate sense. |
| **H4** | **OpenTDF / Partner Architect** *(evaluating clean-break merger of nanoTDF + DSP `L2L`)* | "Why is this wire-incompatible with nanoTDF and `L2L`? Who maintains it, and is it locked inside one vendor's codebase?" | Lines 7–11 and 85–96 state the merger and TDFLite governance well, but give no concrete comparison of what the clean break actually bought (15 B framing, 8 B atoms, zero-re-encrypt reclassification, fixed preamble). | Plain-English summary of what the clean break buys (one parser, one header, reclassification without re-encrypting payloads, unrepresentable `http://` downgrade) + the preserved **Governance & Independence** section. |
| **H5** | **Executive / Program Sponsor** *(business & mission value)* | "In plain English, why does this format exist and how does it compare to alternatives?" | Opens immediately with "magic, the salt, the binding construction and the policy encoding" — opaque to anyone who hasn't built a TDF parser. | Accessible top-of-page "Why Binary TDF v13" + a 5-row comparison against FPE (no integrity), AWS DBESDK (28 B), and Parquet Modular Encryption (42 B) on a 10-byte value. |
| **NH1** | **Coding Agents & Automated Harnesses** *(spec-sync scripts, conformance runners, LLM implementers)* | "What is authoritative, where is `MANIFEST.json`, and what requirement IDs govern each section?" | Good today via the file table and `OF-n`/`ANG-n` index note — must not be degraded. | Keep the crisp **Repository Map** table, explicit authority hierarchy (`vectors/` > `DECISIONS.md` > `SPEC-v13.md`), `MANIFEST.json` machine-readable hole count, and stable requirement prefixes intact in the bottom half. |

---

## 2. Best-Practice Benchmark for Wire-Format Specification Repositories

Benchmarking current `README.md` against elite wire-format and protocol contract repositories (**Noise Protocol, WireGuard, Zstandard, CBOR / RFC companions, SQLite File Format**):

| Criterion | Elite Standard | Current `README.md` | Grade |
|---|---|---|---|
| **1. Above-the-Fold "What & Why"** | Plain-English problem statement + concrete mental model in the first 20 lines, zero internal jargon. | Lines 7–11 jump straight into "clean-slate merger of nanoTDF and DSP's Binary TDF (`L2L`) ... magic, salt, binding construction". | **FAIL** |
| **2. Visual Wire Mental Model** | 2–4 crisp proportional byte diagrams so a reader grasps the format in 10 seconds. | Zero diagrams, zero ASCII layouts, zero byte numbers anywhere in the file. | **FAIL** |
| **3. Mode / Trade-off Chooser** | Immediate table answering "which shape do I pick and what does it cost?" | Doesn't even mention that Standard, Nano, Angstrom, and Bundle exist. | **FAIL** |
| **4. Cryptography & Non-Goals in One Place** | Single scannable table of primitives + honest list of what is *not* protected. | Mentions only "Suite 0 (P-256)", "Suite 1 (P-384)", "Suite 2 (ML-KEM)". Never names HPKE, AES-256-GCM, HMAC-SHA256, or CBOR. | **FAIL** |
| **5. Progressive Disclosure** | Plain-English "so whats" on top; normative mechanics, status caveats, and defect protocols below. | Inverted — starts with internal predecessor history and contract disclaimers, never reaches the actual format. | **FAIL** |
| **6. Honest Contract & Status Hygiene** | Clear authority hierarchy, explicit incomplete/blocked warnings, reproducible conformance contract. | **Exemplary.** Lines 18–84 set a high bar for intellectual honesty (`4/186` holes declared, `§11` blocked, `CONF-10`, governance independence). | **PASS** |

**Takeaway:** The existing README's contract discipline (Criterion 6) is a genuine asset — keep 100% of it and build the missing product/technical explanation (Criteria 1–5) directly above it.

---

## 3. Complete Line-by-Line Cull of Current `README.md` (All 100 Lines Accounted For)

| Lines | Current Content | Verdict | Destination in Redesigned `README.md` |
|---|---|---|---|
| **1–5** | `# Binary TDF v13 (L1M)` + 3-line subtitle | **KEEP & EXPAND** | Line 1 hero; sharpen subtitle in plain English so readers immediately understand "one format for standalone files, encrypted streams, and 8-byte-overhead fields inside Parquet/JSON/messages." |
| **7–11** | "Clean-slate merger of nanoTDF and DSP's Binary TDF (`L2L`)... magic, salt, binding..." | **MOVE DOWN & CONTEXTUALIZE** | Great context for OpenTDF insiders (H4), terrible as paragraph 2 for newcomers (H1/H5). Move into **Why a Clean Break (and Governance)** near the bottom; replace top paragraph with plain-English value prop. |
| **13–16** | "**This repository is the contract.** Published so anyone can implement v13..." | **KEEP & ELEVATE** | Keep as a crisp 2-line contract statement right under the hero or at the start of **Implementing v13** (it's one of the strongest sentences in the current README). |
| **18–31** | `## What is here` (4-row table + `DECISIONS.md` wins + vectors win over both) | **KEEP & EXPAND** | Keep intact; add `design/figures/` row (or mention under `design/`) and place cleanly at the transition from "How v13 works" to "Implementing the contract." |
| **33–50** | `## Status — stated plainly` (`DRAFT-NORMATIVE`, `§11` blocked, `4/186` vectors declared holes) | **KEEP & UPDATE** | Preserve the exact honest tone! Add two crisp one-liners for settled post-publication rules: `zero-auth` withheld from v1 (`ANG-35`) and `angstrom-64` caps (`32,768 B` ciphertext per `ANG-26`, `65,536` atoms/class key per `ANG-5d`). |
| **52–71** | `## Implementing v13` (reading order 1–3 + Suite 0/1/2 rules) | **KEEP VERBATIM** | Already crisp and exact for implementers (H3) and harnesses (NH1). |
| **73–83** | `## Reporting a defect` (3-item priority list) | **KEEP VERBATIM** | Strong, actionable, low-noise; keep near bottom. |
| **85–96** | `## Governance and provenance` (TDFLite maintenance authority + contract-independence condition) | **KEEP VERBATIM** | Combine cleanly with the nanoTDF + `L2L` clean-break note from old lines 7–11. |
| **98–100** | `## License` (`Apache-2.0`) | **KEEP VERBATIM** | Final section. |

**Zero knowledge lost:** Every single normative rule, caveat, and sentence of contract rigor in today's 100-line `README.md` survives intact.

---

## 4. Visual Asset Placement Plan (All 8 Built Figures)

All eight SVGs live in `design/figures/` and are generated from one spec-pinned table in [`design/figures/generate.py`](figures/generate.py). To keep `README.md` fast and scannable without turning into a picture book:

- **Embed 4 high-impact figures directly in `README.md`** (the exact priority order from `README-INVENTORY.md` §13: **7, 1, 6, 2** — leading with the modes overview, then zooming into one atom, Parquet placement, and tag-length trade-offs; optional 5th: `fig8` in the Header section):
  1. `design/figures/fig7-three-modes.svg` → **Three Modes, One Header** (instant visual mental model)
  2. `design/figures/fig1-one-atom.svg` → **Meet Angstrom: Authenticated Encryption in 8 Bytes of Overhead** (the "aha!" picture)
  3. `design/figures/fig6-parquet-container.svg` → **Angstrom Inside Real Files** (shows header-once + column cells)
  4. `design/figures/fig2-tag-profiles.svg` → **Tag Lengths & the 2× Size Frontier** (explains 0/32/64/96-bit trade-off vs Nano `N1`)
  5. *(Optional 5th in README, or linked)* `design/figures/fig8-header-layout.svg` → **The Shared Header** (159 B layout + binding/signature coverage brackets)
- **Link the 3 supporting deep-dive figures** (`fig3-narrow-wide-ids.svg`, `fig4-id-to-nonce.svg`, `fig5-text-form.svg`) from a compact **"More Visual Diagrams"** strip or [`design/README-INVENTORY.md#13-figures-built-2026-11-28`](README-INVENTORY.md#13-figures-built-2026-11-28) so implementers can inspect narrow/wide bit splits, nonce zero-extension, and unpadded base64 text atoms on demand.

---

## 5. Proposed Redesigned `README.md` Wireframe (~220 Lines)

Below is the complete, copy-ready wireframe for Will's review. Every byte figure, break-even count, and cryptographic bound has been verified against `SPEC-v13.md` (including `ANG-26` and `ANG-5d`).

````markdown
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

| Mechanism (on a **10-byte** value, excluding container header) | Total size | Forgery bound | Notes |
|---|---:|---|---|
| Format-preserving encryption (FPE) | 10 B | **None** | Zero integrity |
| **Angstrom `angstrom-32`** (narrow binary) | **18 B** (`1.8×`) | `~2⁻³¹` / attempt | Max `32 B` atom; per-atom keys only; fits inside `2×` for values `≥ 8 B` |
| **Angstrom `angstrom-64`** (narrow binary) | **22 B** (`2.2×`) | `~2⁻⁵³` / attempt | Max `32,768 B` atom (`ANG-26`); class keys capped at `65,536` atoms/key (`ANG-5d`) |
| **Angstrom `angstrom-96`** (narrow binary) | **26 B** (`2.6×`) | `~2⁻⁸⁴` / attempt | Max `65,536 B` atom; no failure-counting requirement |
| AWS DBESDK per-field / v13 Nano `N1` frame | 28 B (`2.8×`) | `2⁻¹²⁸` / `2⁻⁹⁶` | Full standalone field or self-delimiting frame |
| Parquet Modular Encryption (single GCM module) | 42 B (`4.2×`) | `2⁻¹²⁸` | Designed for ~1 MB pages, not 10-byte cells |

*Need text formats (JSON, XML, CoT)?* String shapes encode the identifier as minimal-length base64-int plus unpadded base64 ciphertext+tag (e.g., `t:B:<19 chars>` = `23 B` for a 10-byte `angstrom-32` value; `14 B+` stays inside `2×`). *Need > 4 billion atoms?* Wide shapes use an 8-byte `KID ‖ IV` identifier (`+4 B`). See [narrow/wide splits](design/figures/fig3-narrow-wide-ids.svg), [identifier-to-nonce](design/figures/fig4-id-to-nonce.svg), and [text-form layout](design/figures/fig5-text-form.svg).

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
| [`design/`](design/) | Non-normative design rationale, concept inventory, SVG figures, and spikes |

**Authority order:** **`DECISIONS.md` wins** over stale prose in `SPEC-v13.md`. **The conformance vectors win over both** — any byte disagreement between prose and a vector is a specification defect (`SPEC-v13` §12.1).

---

## Status — Stated Plainly

**DRAFT-NORMATIVE. Pre-freeze, post-review.** `SPEC-v13.md` §1–§10 are implementable today.

Three things you must know before shipping anything:

1. **§11 (bare / FPE profile) is BLOCKED and MUST NOT SHIP** pending SP 800-38G Rev 1 status.
2. **Angstrom `zero-auth` (`TAG_PROFILE = 0`) is registered but withheld from v1** (`ANG-35`). Short-tag `angstrom-64` enforces a `32,768 B` ciphertext cap (`ANG-26`) and `65,536` atoms per class key under `KEY_MODE = 1` (`ANG-5d`). For bulk writers with unknown class cardinality `> 65,536` atoms, the ratified SDK default is `KEY_MODE = 1` with automatic `NewClass()` rotation at `65,536` atoms (or `TAG_PROFILE = 3` / `angstrom-96` when 12 B tags are acceptable and single-class addressing is desired).
3. **The vector suite is incomplete, and says so machine-readably.** The specification requires **186** vectors; **4** exist today and **182** are *declared holes* in [`vectors/MANIFEST.json`](vectors/MANIFEST.json). Passing today's suite verifies a fraction of the format — closing those holes is active work.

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
````

---

## 6. Sign-Off Checklist for Will (Before Editing `README.md`)

1. **Diagram density:** The wireframe embeds **5** SVGs (`fig7`, `fig1`, `fig6`, `fig2`, `fig8`) and links the other **3** (`fig3`, `fig4`, `fig5`). Confirm whether you want all 5 embedded or prefer keeping it to 4 (`fig7`, `fig1`, `fig6`, `fig2`) with `fig8` linked.
2. **Reference-implementation pointer:** The wireframe preserves strict contract independence (no links to `TDFLite` or `tdfv13` source code). Confirm whether you want to keep it 100% implementation-agnostic or add a single non-normative "Known implementations" line under Governance.
3. **Approval to apply:** Once you sign off on items 1–2, applying this wireframe to `README.md` is a single clean commit in `willackerly/binary-tdf-v13`.
