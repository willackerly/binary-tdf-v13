# Binary TDF v13 (`L1M`) — Usage Guide, Profile Selection & Production Checklist

Non-normative guidance for architects and implementers choosing Binary TDF v13 modes, profiles, and deployment boundaries.

> **Authority:** This guide is non-normative and implementation-agnostic. [`SPEC-v13.md`](../SPEC-v13.md), [`DECISIONS.md`](../DECISIONS.md), and [`vectors/`](../vectors/) define the format and govern wherever anything here differs.

---

## Rule #1: Choose the Least Restrictive Profile That Fits Your Budget (`A56`)

**Core principle:** Start with the **least restrictive** mode and profile whose per-unit wire overhead fits your byte budget. Choosing generous length fields, wide frame counters, and full 96-/128-bit tags up front leaves headroom as files exceed 16 MiB, streams pass 16.7 million frames, or tables grow past 65,536 rows — avoiding avoidable format migrations later.

Step down to a tighter profile only when you have **measured** that saving 4–9 bytes per unit genuinely matters for your storage or wire budget and your system enforces the tighter profile's preconditions.

**HPKE Suite selection:** Both **Suite 0 (`DHKEM(P-256, HKDF-SHA256)`, 33 B `enc`, default)** and **Suite 1 (`DHKEM(P-384, HKDF-SHA384)`, 49 B `enc`)** are mandatory to implement and covered by published conformance vectors. **Suite 2 (`MLKEM768-P256` hybrid)** remains reserved and MUST be rejected by name (`KS-2`).

### Profile Selection Matrix

| Workload | Start Here (Least Restrictive) | Step Down Only If Byte Budget Demands It | Rationale |
|---|---|---|---|
| **Standalone object or untrusted/ephemeral client** (e.g., browser tab) | **Standard `S2`** (`0x11`, **24 B** framing, 16 B tag, 8 B length) if payloads could ever exceed 16 MiB; **`S1`** (`0x10`, **15 B** framing, 12 B tag, ≤ 16 MiB) for bounded small objects | — | Only 9 B separates `S1` from `S2`. `S2` removes the 16 MiB ceiling and carries a 128-bit GCM tag. Both modes are stateless (one fresh ephemeral HPKE key pair per object). |
| **Telemetry stream, log, or many messages under one policy** | **Nano `N3`** (`0x22`, **27 B/frame**, 16 B tag, `4.29B` frames, ≤ 16 MiB/frame) — or **`N4`** (`0x23`, **32 B/frame**) if frames can exceed 16 MiB | **Nano `N1`** (`0x20`, **18 B/frame**, 12 B tag, `16,777,215` frames `SN-13`) or **`N2`** (`0x21`, **23 B/frame**, >16 MiB frames) | Stepping from `N3` to `N1` saves **9 B/frame** at the cost of a 256× smaller counter ceiling (`16.7M` vs. `4.29B`). Use `N1` only when 9 B/frame genuinely matters and frame count is bounded or automatic collection rotation is wired. |
| **Sub-object cells / fields inside Parquet, JSON, XML, or CoT** | **Angstrom `angstrom-96`** (`TAG_PROFILE = 3`, 12 B tag: **16 B** narrow binary / **20 B** wide binary / ~22–26 B narrow text) | **`angstrom-64`** (`TAG_PROFILE = 2`, 8 B tag: **12 B** narrow / **16 B** wide; requires `ANG-27` mediator + automatic class rotation at `65,536` atoms under `KEY_MODE = 1` per `ANG-5d`) → **`angstrom-32`** (`TAG_PROFILE = 1`, 4 B tag: **8 B** narrow; `≤ 32 B` cells and `KEY_MODE = 0` per-atom keys only per `ANG-5b`) | `angstrom-96` requires **no `ANG-27` failure-counting mediator**, supports the full **`65,536 B`** atom ceiling, carries **no `ANG-5d` 65,536-atom per-class cap**, and works everywhere standard 96-bit AES-GCM tags are supported (including WebCrypto). |
| **Shared policies, KAS locators, or collection headers** | **Bundle `B`** (`0x40`, no payload) | — | Replaces inline policies and locators with content-addressed references (§9), cutting reference headers to ~93 B when many objects share one policy. |
| **Unauthenticated mode (`zero-auth`) or bare/FPE (`§11`)** | **Do not ship in v1** | **Prohibited** | `TAG_PROFILE = 0` (`zero-auth`) is registered on the wire but **withheld from v1** (`ANG-35`). `§11` bare/FPE is **BLOCKED** pending SP 800-38G Rev 1. |

---

## Exact Wire Caps & Limitations

### Standard & Nano Profiles (§2.4.1, §7)

| Profile | Wire ID | Framing Overhead | Length Width (`L`) | Max Payload / Frame | Tag Width (`T`) | Counter Ceiling (`SN-13`) | Writer Model |
|---|---:|---:|---:|---|---:|---:|---|
| **`S1`** | `0x10` | **15 B** | 3 B | `16,777,203 B` (~16 MiB)* | 12 B (96-bit) | 1 (constant `1`) | **Stateless** |
| **`S2`** | `0x11` | **24 B** | 8 B | 8 B wire range (`SN-5` cap)† | 16 B (128-bit) | 1 (constant `1`) | **Stateless** |
| **`N1`** *(tight)* | `0x20` | **18 B** | 3 B | `16,777,200 B` (~16 MiB)* | 12 B (96-bit) | `2^24 − 1` (`16,777,215`) | **Stateful** (durable reserve-ahead) |
| **`N2`** *(large-object)* | `0x21` | **23 B** | 8 B | 8 B wire range (`SN-5` cap)† | 12 B (96-bit) | `2^24 − 1` (`16,777,215`) | **Stateful** (durable reserve-ahead) |
| **`N3`** *(long-stream)* | `0x22` | **27 B** | 3 B | `16,777,191 B` (~16 MiB)* | 16 B (128-bit) | `2^32 − 1` (`4,294,967,295`) | **Stateful** (durable reserve-ahead) |
| **`N4`** *(wide)* | `0x23` | **32 B** | 8 B | 8 B wire range (`SN-5` cap)† | 16 B (128-bit) | `2^32 − 1` (`4,294,967,295`) | **Stateful** (durable reserve-ahead) |

\* The 3-byte `length` field counts `IV ‖ ciphertext ‖ tag` (`≤ 2^24 − 1 = 16,777,215 B`, `SN-3`).
† Readers MUST enforce a configurable `SN-5` maximum length bound before allocating memory (SHOULD default to `≤ 2^24` bytes); raise it explicitly for multi-GB `S2`/`N2`/`N4` workloads. Single AES-GCM invocations remain bounded by SP 800-38D (~64 GiB).

### Angstrom Profiles (`0x30`, §8)

| Tag Profile | `TAG_PROFILE` | Tag | Narrow / Wide Binary Overhead | Plaintext Range (`ANG-26` / `ANG-26a`) | Legal `KEY_MODE` | Per-Class Atom Cap (`KEY_MODE = 1`) | `ANG-27` Mediator Required? | Per-Attempt Forgery |
|---|---:|---:|---:|---|---|---|---|---|
| **`angstrom-96`** *(recommended default)* | `3` | **12 B** | **16 B** / **20 B** | **`4 B .. 65,536 B`** | `0` (per-atom) or `1` (class-keyed) | **None beyond `ALLOC_MASK`** (`2^24` narrow `ALLOC_MASK = 2`; `2^32 − 1` wide) | **No** | `~2^-84` |
| **`angstrom-64`** *(bulk tight)* | `2` | **8 B** | **12 B** / **16 B** | **`4 B .. 32,768 B`** (`ANG-26`) | `0` (per-atom) or `1` (class-keyed) | **`65,536` atoms/class** (`ANG-5d`; narrow class `0` holds `65,535` per `ANG-15`) | **Yes** (`threshold ≤ 2^32`, `ANG-27b`) | `~2^-53` |
| **`angstrom-32`** *(ultra-tight)* | `1` | **4 B** | **8 B** / **12 B** | **`4 B .. 32 B`** (`ANG-26`) | **`0` (per-atom) ONLY** (`ANG-5b` forbids `1`) | N/A (`KEY_MODE = 1` rejected with `ErrUnregisteredAtomProfile`) | **Yes** (`threshold ≤ 2^22`, `ANG-27b`) | `~2^-31` (`~2^-10` cumulative / key) |
| **`zero-auth`** | `0` | 0 B | — | Withheld from v1 | — | — | **Refused in v1** (`ANG-35`) | None |

See also the wire-shape illustrations in [`figures/fig3-narrow-wide-ids.svg`](figures/fig3-narrow-wide-ids.svg), [`figures/fig4-id-to-nonce.svg`](figures/fig4-id-to-nonce.svg), and [`figures/fig5-text-form.svg`](figures/fig5-text-form.svg).

---

## In-Web Key Reuse & Session Lifecycle

Because AES-GCM requires strictly unique `(key, nonce)` pairs, browser key-reuse rules depend on **who minted the key** and **whether the key is used for encrypting or decrypting** (`KS-15`, `SN-27`–`SN-36`):

| Mode / Case | Allowed in Browser? | Rule & Rationale |
|---|---|---|
| **Standard (`S1` / `S2`)** | **Fresh ephemeral key per object (no reuse)** | `S1` and `S2` use fixed counter `1` with zero wire IV (`SN-11d`). Each object draws a fresh ephemeral HPKE keypair (`KS-13`) — zero client state, safe across tabs and reloads (`KS-15`). |
| **Nano (`N1`–`N4`) / Angstrom — *within* one live tab/session you minted** | **Yes (in-memory only)** | When a tab mints its own ephemeral HPKE keypair and pairs the derived key with a private, strictly monotonic in-memory counter, it can safely seal frames or atoms for the lifetime of that live session with zero KAS round-trips. |
| **Nano / Angstrom — *across* page reloads, tab restores, or multiple tabs** | **No — rotate on reload (`SN-36`)** | Browser storage (`localStorage`, `IndexedDB`) has no fsync guarantee and cannot prevent two tabs from loading the same persisted counter (`SN-29`–`SN-32`). Per `SN-36`, mint a fresh header on reload (~0.3 ms local ECDH against the cached KAS public key, zero KAS call). |
| **Encrypting with a *re-hydrated* or KAS-unwrapped key** | **Not allowed** | The client does not own the counter history of a key it did not mint during the current live session (`SN-31`, `SN-33`). Treat re-hydrated / KAS-released keys as **decrypt-only**. |
| **Reusing a KAS-released key for *decryption* (reading)** | **Yes** | Caching a verified `(header, K_payload)` or `(header, K_atomroot)` in memory to open frames or atoms statelessly and out of order (`SN-28`) has no nonce-reuse hazard within session/policy TTL. Keep decryption bound to the verified header (`SN-27`). |

**Platform guardrail:** Browser implementations SHOULD import reader keys as non-extractable keys with decrypt-only usage, and keep any in-session writer key non-extractable with encrypt-only usage inside a closure alongside its private monotonic counter (never serialized to storage or shared across tabs). Cross-restart resume with durable reserve-ahead counters (`§7.5` `SN-30`–`SN-35`, `ANG-17`) belongs on server/native runtimes with verified fsync semantics.

---

## Production Checklist & Wire Invariants

### 1. `ANG-24` — Binding Field Names to Angstrom Atoms
Angstrom passes **zero Additional Authenticated Data** in every profile (`ANG-24`). If two fields inside the same container share a key class (for example, two attributes on one XML element or two keys in one JSON object), swapping their wire atoms would pass tag verification unless field identity is bound:
- **Recommended patterns (choose one):**
  1. **Bind field identity inside the encrypted plaintext** — e.g., serialize `{"k":"<field>","v":<value>}` (or a compact binary tuple `[field_id, value]`) before sealing, and assert `k == expected_field` after opening.
  2. **Assign a dedicated class per field** so swapping atoms across fields fails authentication under a different `K_class`.

### 2. `ANG-26a` — 4-Byte Plaintext Floor (`ErrAtomTooSmall`)
Every Angstrom atom MUST have plaintext length **`P ≥ 4` bytes** (`C = P`). Shorter values (single-byte flags, 2-letter country codes, short integers) return `ErrAtomTooSmall` at both seal and open (`ANG-26a`).
- Using the self-describing `{"k":"<field>","v":...}` envelope from item #1 satisfies both `ANG-24` and `ANG-26a` in one step.

### 3. `ANG-5d` — 65,536-Atom Per-Class Cap & Narrow Class-0 Index (`ANG-15`)
Under `KEY_MODE = 1` (class-keyed) with `angstrom-64` (`TAG_PROFILE = 2`), **`ANG-5d` caps each class key at `65,536` atoms** (`ErrAtomSpaceExhausted` at both seal and open before key derivation):
- **Wide encodings (`ENCODING ∈ {1, 3}`):** `KID ≥ 1` and `1 ≤ IV ≤ 65,536` → **`65,536` atoms per class**.
- **Narrow encodings (`ENCODING ∈ {0, 2}`):** composed identifier `0` (`class = 0, counter = 0`) is reserved by `ANG-15` (`ErrAtomValueReserved`). Consequently, **narrow class `0` holds `65,535` atoms** (`1 .. 65,535`), while every class `c > 0` holds **`65,536` atoms** (`0 .. 65,535`).
- **Design guidance:** Choose **`angstrom-96`** when 12 B tags fit your budget — it carries no SP 800-38D Appendix C invocation cap and is **exempt from `ANG-5d`**. When using `angstrom-64` for bulk workloads whose cardinality may exceed 65,536 atoms, rotate automatically to a fresh class at the boundary (`A49`).

### 4. Durable Resume (`§7.5`, `ANG-17`, `SN-29`) & Short-Tag Runtime Support (`§8.8`)
- **Cross-restart Nano and Angstrom resume** requires durable reserve-ahead counter storage (`§7.5` `SN-30`–`SN-35`, `ANG-17`). Two concurrent writers MUST NEVER share one Nano `K_payload` (`SN-29`). Where durable fsync semantics cannot be guaranteed (such as browser tabs), rotate on restart (`SN-36`) or use stateless Standard mode (`S1`/`S2`) as described in **In-Web Key Reuse & Session Lifecycle** above.
- **Short-tag capability in browser/platform crypto engines (`§8.8`):** `tagLength = 96` and `128` are universally supported, whereas `tagLength = 32` and `64` depend on the runtime and MUST be probed rather than assumed. Readers MUST fail closed if the runtime lacks short-tag support — never fall back to returning unverified plaintext. Defaulting to `angstrom-96` avoids this class of runtime incompatibility entirely.

### 5. `SN-23` — Unterminated vs. Terminated Collections & `SN-28` Lossy Delivery
Nano headers carry no "terminated" wire bit; whether a stream expects a final frame is a **reader-construction contract** (`SN-23`):
- **Continuous / live streams** (telemetry, message feeds): construct the reader as **unterminated**. Frames open statelessly and out of order under packet loss or reordering (`SN-28`); stateful readers SHOULD still track and reject duplicate counters to catch replays or writer bugs.
- **Terminated archives / finite streams:** seal the final frame with `frame_flags = 0x01`, construct the reader as **terminated**, and verify completion at end-of-input so truncation raises `ErrCollectionTruncated`.

### 6. `PB-20` Lowercase ASCII Policy Strings, `PB-19` Rank Order, `PB-23` Deterministic CBOR, & `OF-4` Legacy Probe
- **Lowercase ASCII policy charset (`PB-20`):** Namespace authorities MUST match `[a-z0-9.-]{1,253}`; attribute names and values MUST match `[a-z0-9._-]{1,255}`. Uppercase letters, spaces, `/`, `+`, or non-ASCII characters are rejected with `ErrPolicyStringCharset`.
- **Deterministic CBOR & ASCII bytewise sorting (`PB-23`, `§6.2.3`, `§6.4`):** All CBOR structures MUST obey RFC 8949 §4.2.1 deterministic encoding (bytewise lexicographic map keys). Derived FQNs and policy identifiers MUST be sorted by plain ASCII byte/code-unit order — never locale-sensitive collation.
- **Preserve `HIERARCHY` rank order (`PB-19`):** Attribute key `4` (`ranked`) is ordered highest-rank-first (`index 0` = highest rank) and MUST NOT be sorted during normalization.
- **Refuse legacy protected blobs on write (`OF-4`):** Write paths MUST probe inputs for `L1L` (nanoTDF v12), `L2L` (Binary TDF v1), and `PK\x03\x04` (ZTDF) and fail closed with `ErrLegacyFormatUnsupported` rather than silently double-encrypting them as plaintext.

### 7. `OF-30` Keyless Inspection Is Unauthenticated & `OF-28b` Writer Signatures Cover Headers Only
- **Keyless header inspection (`§10.2`, `OF-30` / `PB-32`):** Because `K_bind` is derivable only after HPKE decap, keyless inspection cannot verify the policy binding MAC and MUST report an unauthenticated result unless an optional writer signature verified. Callers MUST NOT base authorization or policy-persistence decisions solely on unauthenticated inspection output.
- **Header-only ECDSA writer signatures (`§10.1`, `OF-28`, `OF-28b`, `OF-39`):** Whenever a writer signature is present, readers MUST verify it (`OF-39`) and enforce the fixed 64-byte raw low-S `r ‖ s` form (`OF-28`; ASN.1 DER and high-S are rejected with `ErrSignatureMalleable`). The signature authenticates **the header and policy only — never the payload, nano frames, or angstrom atoms** (`OF-28b`). Full-object content attribution belongs to the enclosing transport or container.

---

## See Also

- [`SPEC-v13.md`](../SPEC-v13.md) — Normative wire specification (§1–§10 implementable today)
- [`DECISIONS.md`](../DECISIONS.md) — Binding design decisions
- [`DESIGN-RATIONALE.md`](DESIGN-RATIONALE.md) — Detailed cryptographic and size-tradeoff rationale
- [`vectors/FORMAT.md`](../vectors/FORMAT.md) — Language-independent conformance suite format
