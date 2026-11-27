# Binary TDF v13 — design rationale

This document records the reasoning behind the design choices in Binary TDF v13:
what each choice is, what property it secures or what class of failure it rules
out, and which public standard or published analysis it rests on.

It is **non-normative**. [`SPEC-v13.md`](../SPEC-v13.md) is the authority for
the wire format, [`DECISIONS.md`](../DECISIONS.md) binds the specification, and
the conformance vectors in [`vectors/`](../vectors/) win over both where bytes
are concerned. If anything here disagrees with those documents, those documents
are right and this one is wrong.

The analysis and review behind this document were carried out with AI-agent
assistance, directed by the author.

## How to read it

Each entry has the same shape:

- **Choice** — what v13 does.
- **Secures** — the property obtained, or the class of failure made impossible,
  stated as a general engineering principle.
- **Basis** — the public standard or literature the choice rests on, where there
  is one.
- **Normative in** — where the rule lives. `§N` is a section of `SPEC-v13.md`;
  identifiers such as `KS-23`, `PB-4`, `OF-11`, `SN-30`, `ANG-21` and `CONF-38`
  are that document's requirement ids, indexed in its Appendix A; `DECISIONS D1`
  through `D9` are the entries of `DECISIONS.md`.

Terms used throughout, all defined in the specification: the **object secret**
is the secret from which every key of an object is derived (§3.8); a **section**
is one of the three header sections — policy, metadata, key-access (§4); the
**binding** is the 16-byte keyed tag over the header (§5); **standard**, **nano**
and **angstrom** are the three modes (§1.3); a **frame** is one sealed unit of a
nano collection and an **atom** is one sealed value inside an angstrom container.

## Contents

1. [Cryptographic security design choices](#1-cryptographic-security-design-choices)
   - [1.1 Key agreement and the key schedule](#11-key-agreement-and-the-key-schedule)
   - [1.2 Nonces, authenticated encryption and their limits](#12-nonces-authenticated-encryption-and-their-limits)
   - [1.3 The policy binding](#13-the-policy-binding)
   - [1.4 Policy encoding](#14-policy-encoding)
   - [1.5 Parsing and decoder attack surface](#15-parsing-and-decoder-attack-surface)
   - [1.6 Writer authentication, inspection and references](#16-writer-authentication-inspection-and-references)
   - [1.7 Angstrom: per-value encryption](#17-angstrom-per-value-encryption)
   - [1.8 Conformance as a security mechanism](#18-conformance-as-a-security-mechanism)
   - [1.9 Stated limits](#19-stated-limits)
2. [Format, size and efficiency choices](#2-format-size-and-efficiency-choices)
3. [Extensibility](#3-extensibility)
4. [Interoperability across platforms](#4-interoperability-across-platforms)
5. [Deliberately left out](#5-deliberately-left-out)
6. [Relationship to earlier TDF binary formats](#6-relationship-to-earlier-tdf-binary-formats)
7. [Choices considered and not taken](#7-choices-considered-and-not-taken)
8. [References](#8-references)

---

## 1. Cryptographic security design choices

Each entry states what v13 does and why, on its own terms. How these choices
relate to earlier TDF binary formats is covered separately in section 6.

### 1.1 Key agreement and the key schedule

#### 1.1.1 One public-key operation per object, using a standard construction

**Choice.** An object performs exactly one public-key operation: an HPKE
base-mode key agreement with the export-only AEAD identifier. Every symmetric
key the format uses is derived from that one agreement through HPKE's secret
export interface. Nothing else in the format performs key agreement, key
wrapping or key derivation from public keys.

**Secures.** The key schedule is a published, analysed construction rather than
a format-specific one, so its security argument is the standard's and not the
format's own. Equally important in practice, a standard construction comes with
externally published test vectors: an implementation of the key encapsulation
step can be checked against values that no implementation of this format
produced. A construction that only one codebase implements has nothing to
disagree with it, and errors in such a construction are invisible to round-trip
testing.

**Basis.** RFC 9180 (HPKE): §4.1 DHKEM, §5.1 key schedule, §5.3 secret export,
§7.3 export-only AEAD identifier `0xFFFF`, Appendix A.3 test vectors for
DHKEM(P-256, HKDF-SHA256).

**Normative in.** §3, §3.5; `DECISIONS D2`.

#### 1.1.2 HPKE supplies the key schedule only; framing, nonces and tags are the format's own

**Choice.** v13 never calls HPKE's `Seal` or `Open`. HPKE's `key` and
`base_nonce` are not derived, and no substitute for them is invented.

**Secures.** Each layer has exactly one owner. Nonce construction, tag length and
framing are specified in one place (§7, §8) and cannot be derived a second way
from the key schedule. It also keeps the per-frame and per-atom byte budget under
the format's control: every registered HPKE AEAD carries a 16-byte tag, which is
more than the whole per-atom budget of the angstrom mode.

**Basis.** RFC 9180 §5.1 (with the export-only identifier, `Nk = Nn = 0` and
neither `key` nor `base_nonce` exists), §5.3.

**Normative in.** §3 (introduction), `KS-18`; `DECISIONS D2`.

#### 1.1.3 Base mode only, with no wire field that could select another mode

**Choice.** The HPKE mode is always `mode_base`. The pre-shared-key and
sender-authenticated modes are not used, and no header field exists that could
select them. There is no symmetric key-encryption-key path.

**Secures.** The mode cannot become a negotiable parameter, because it is not a
parameter. A format with one way to establish keys has one path to analyse and no
weaker path to be steered onto. The sender-authenticated mode would additionally
require the reader to know the sender's public key out of band, which is
incompatible with offline operation, and it carries a key-compromise
impersonation consideration that RFC 9180 leaves to the application.

**Basis.** RFC 9180 §5.1 (modes), §9.1.1 (key-compromise impersonation in the
authenticated modes).

**Normative in.** `KS-19`, §2.3.

#### 1.1.4 A closed suite registry whose selector is bound into the derivation

**Choice.** Three header bits select the HPKE suite. Suite 0 — DHKEM(P-256,
HKDF-SHA256) with HKDF-SHA256, export-only — is the only suite a v13 writer
emits, and it is required of every conformance class. Suite 1 — the same
construction over P-384 with HKDF-SHA384 — is reserved in this version: its
parameters are tabulated, it is not emitted, and a reader that does not implement
it rejects it by name. Suite 1 is intended to become mandatory to implement once
its conformance vectors are published. Suite 2 is a reserved code point for a
hybrid post-quantum KEM; its parameters are not pinned and it is rejected by
name. The remaining values are rejected unconditionally. The selector's KEM, KDF
and AEAD identifiers are inputs to the key derivation (see 1.1.5). A reader that does not
implement the suite it reads refuses the object *naming that suite*, before any
key agreement, and never falls back to another suite. A reader also checks the
length of the encapsulated key against the selected suite before any curve
arithmetic.

**Secures.** Algorithm agility without a downgrade path. Because the selector
feeds the derivation, modifying it does not select a weaker algorithm for the
same key; it makes the reader derive different, useless keys, and the object
fails closed. A selector that is bound into the keys it selects protects itself
and needs no separate integrity mechanism. Refusal by name, rather than a generic
parse failure, makes a future suite rollout diagnosable in the field.
A stronger or post-quantum suite is therefore a suite change and not a format
change: nothing outside the key-agreement section moves.

**Basis.** RFC 9180 §7.1–§7.3 (KEM, KDF and AEAD identifier registries).

**Normative in.** §3.2, §3.2.3, `KS-1` … `KS-5`, `CONF-3`, `CONF-4`;
`DECISIONS D3`.

#### 1.1.5 A non-empty, self-describing purpose statement that costs zero wire bytes

**Choice.** HPKE's application-supplied `info` input is the ASCII format name and
version, `BTDFv13`, followed by the two-byte KEM, KDF and AEAD identifiers of the
selected suite. For the mandatory suite it is a 13-byte constant. It is never
transmitted: both sides reconstruct it. A standing rule governs what may ever
enter it — every input must be either a constant of the format version or
reconstructible from header bytes that exist for another reason, and no field may
be added to the wire solely to feed it.

**Secures.** Keys are bound to their context of use. A key derived for this
format and version cannot be reproduced by a derivation performed for any other
format, version or suite, even from the same recipient key and the same
encapsulation. The format version is named explicitly because the magic bytes
tell a reader *that* the constant applies but are not themselves a derivation
input, and HPKE's internal suite identifier binds the algorithms but knows
nothing about the application. An empty context string would leave version
binding silently absent. The reconstruct-don't-transmit rule keeps the wire cost
at zero and makes the set of derivation inputs auditable as a table (§3.3.2).

**Basis.** RFC 9180 §5.1 (`info`, `key_schedule_context`); RFC 5869 (HKDF).

**Normative in.** §3.3, §3.3.2, `KS-6`, `KS-7`, `KS-8`; `DECISIONS D3`.

#### 1.1.6 Nothing object-specific enters the purpose statement

**Choice.** `info` never contains the policy, the metadata, the key-access
section, a header digest, a container identifier or any other value that varies
per object. Integrity of those bytes is provided by the binding (1.3), not by the
key schedule.

**Secures.** Keys and policy are decoupled: the policy of an object can be
rewritten without re-deriving keys and therefore without re-encrypting the
payload (see 1.3.7). It also means that every party who must run the schedule —
including a key-release service — can construct `info` from the suite selector
alone.

**Normative in.** `KS-7`, §3.3.1; `DECISIONS D1`, `D3`.

#### 1.1.7 The encapsulated key is compressed on the wire and the KEM is left unmodified

**Choice.** DHKEM(P-256) produces a 65-byte uncompressed encapsulated point. v13
transmits the 33-byte compressed form. Compression is applied after HPKE returns
the encapsulation and reversed before it is handed back to HPKE; the KEM itself
always operates on the 65-byte form, and the compressed form never enters the
KEM's context hash in either position.

**Secures.** Thirty-two bytes per object are saved without altering the
standardised KEM. Because the KEM is unmodified, RFC 9180's published KEM test
values continue to apply verbatim. The specification singles out the failure
this rule prevents: an implementation that substituted the compressed encoding
inside the KEM on both sides would round-trip perfectly with itself and agree
with nobody else, which only a vector pinning exact derived bytes against a fixed
recipient key can detect.

**Basis.** RFC 9180 §4.1 (`kem_context = enc ‖ pkRm`), §7.1.1
(`SerializePublicKey`), Appendix A.3; SEC 1 point compression.

**Normative in.** §3.4, §3.4.1, `KS-9`, `KS-10`, `OF-26`; `DECISIONS D2`.
Demonstrated by [`spikes/hpke-keywrap/`](spikes/hpke-keywrap/).

#### 1.1.8 One wire encoding per point, fully validated before the private key is used

**Choice.** A received encapsulated key is rejected — before any operation that
involves the recipient's private key — unless it is exactly the length the suite
requires, begins with a compressed-point prefix (`0x02` or `0x03`), has an
x-coordinate below the field prime, and decompresses to a point on the curve. The
uncompressed encoding is not accepted on the wire. A sender validates the
recipient's public key before encapsulating to it. The encapsulated key field is
unconditionally present, with a width fixed by the suite.

**Secures.** Public-key validation: the private key is only ever combined with a
valid point on the intended curve, which rules out invalid-curve and degenerate-
point inputs. P-256 has cofactor 1, so the on-curve check is sufficient and no
subgroup check is needed. Accepting exactly one encoding per point removes a
second spelling of the same object. Making the field unconditional removes a
parse path in which a field's presence depends on a distant flag.

**Basis.** RFC 9180 §7.1.1 (point serialisation); SEC 1 (compressed point
encoding).

**Normative in.** §3.4.2, `KS-11`, `KS-12`, `KS-16`, `OF-26`, `OF-27`.

#### 1.1.9 Every bit of the encapsulated key is authenticated by the KEM

**Choice.** No separate integrity mechanism covers the encapsulated key. It is
protected by the KEM itself: DHKEM hashes the serialised encapsulation into the
shared secret.

**Secures.** Any modification of the encapsulated key — including flipping the
sign bit of a compressed point, which leaves the x-coordinate and therefore a raw
Diffie-Hellman output unchanged — produces a different shared secret, different
keys, and a closed failure. The specification requires a conformance vector that
asserts this specific bit.

**Basis.** RFC 9180 §4.1.

**Normative in.** §3.4.3, §5.2.2.

#### 1.1.10 Ephemeral key hygiene

**Choice.** Every object uses a freshly generated ephemeral key pair via HPKE's
randomised encapsulation; deterministic encapsulation is confined to test-vector
generation. The ephemeral private key is not retained after encapsulation and is
never used for any other purpose, such as signing. An ephemeral key pair, and
therefore an object secret, is never shared between two objects.

**Secures.** One key, one use. A key-agreement scalar that is also a signing key
couples the security of two unrelated mechanisms. Sharing one agreement across
several objects would give them the same payload key while each object's framing
starts its counter space afresh — nonce reuse across objects. The format gives
the correct tool for "one agreement, many payloads": one nano collection with
many frames, or one angstrom container with many atoms, each of which has a
single nonce space (1.2.3).

**Basis.** RFC 9180 §4.1 (`Encap`).

**Normative in.** §3.4.4, `KS-13`, `KS-14`, `KS-15`.

#### 1.1.11 One key per purpose, from a closed label registry

**Choice.** The object secret is expanded into single-purpose keys, each under
its own registered label: one for payload encryption, one for each of the three
sealable sections, one for the binding MAC, and one root for angstrom atom keys
(plus one reserved for the blocked bare profile). The registry is closed for the
format version; every export has length 32; and each key's permitted and
forbidden uses are enumerated. A derivation that needed a further root key would
be a new format version.

**Secures.** Key separation. No key is used with two algorithms or for two jobs:
the encryption key is never a MAC key, the MAC key never encrypts, and no section
shares a key with the payload or with another section. Under AES-GCM this matters
concretely, because the authenticator's internal key is itself a function of the
encryption key; a second MAC under the same key is not an independent mechanism.
A closed registry and a fixed length also make the set of derivations statically
checkable: the only export call sites in a conforming implementation are the
registered labels.

**Basis.** RFC 9180 §5.3 (`Export`); RFC 5869.

**Normative in.** §3.6.1, §3.6.2, `KS-4`, `KS-20`, `KS-21`, `PB-2`;
`DECISIONS D2`.

#### 1.1.12 Variable-length derivation context is length-prefixed

**Choice.** Labels without context are used as bare byte strings; they are
mutually prefix-free and the registry is closed. The one label that carries a
variable-length context — the angstrom root key, whose context includes the
container identifier and the profile word — length-prefixes the variable part.
The two second-stage derivations beneath it (per-atom and per-class keys) are
plain RFC 5869 `HKDF-Expand` over the root key with pinned label bytes, not HPKE
`LabeledExpand`.

**Secures.** Injective derivation inputs: two different (label, context) pairs
can never serialise to the same byte string, so they can never yield the same
key. Using plain HKDF-Expand for the second stage keeps the format out of HPKE's
own label namespace and uses only operations that every target platform exposes
to an application; suite separation is already carried by the root key, which is
an export under the suite-bound schedule.

**Basis.** RFC 5869 (`HKDF-Expand`); RFC 9180 §4 (labelled functions, whose label
space belongs to that specification).

**Normative in.** `KS-35`, `KS-36`, §3.7.3, `ANG-36`.

#### 1.1.13 Domain separation is described as misuse resistance, not as access control

**Choice.** The specification states that every derived key can be computed by
anyone who holds the object secret, and forbids designing a privilege model in
which a party is expected to hold one derived key but not another. It states
separately that the binding key must never be released to a party not entitled to
open the object, including a verify-only intermediary.

**Secures.** Two claims are kept apart that are easy to conflate. Labelled
derivation prevents accidental key reuse and separates nonce spaces; it does not
compartmentalise. And under a symmetric MAC, the ability to verify and the
ability to forge are the same capability, so a "verify-only" holder of the
binding key does not exist. Keyless authenticated verification is provided by a
different mechanism, the writer signature (1.6.1).

**Normative in.** §3.6.3, `KS-22`.

#### 1.1.14 The release boundary: the object secret, and nothing below it

**Choice.** A reader holding the recipient private key computes the object secret
locally. A reader that does not obtains it from a key-release service. Such a
service releases the object secret — HPKE's exporter secret — and nothing lower
in the schedule: never the raw Diffie-Hellman output, never the KEM shared
secret, never the recipient private key. The service constructs `info` from the
object's own suite selector, never from a value the requester supplies.

**Secures.** The format identity is bound by a derivation the service itself
performs. The KEM shared secret is separated only by KEM identifier; the format
name and version enter later, inside the key schedule. A value released from
below that point could be fed by its recipient into a different derivation, and
domain-separated labels do not help when the party doing the deriving is the
adversary. Releasing the exporter secret means a released value is useful for
this format and version only. Deriving `info` from the object rather than from
the request denies a requester any influence over which derivation the service
runs.

**Basis.** RFC 9180 §4.1, §5.1 (where `suite_id` and `info` enter the schedule).

**Normative in.** §3.8, `KS-30`, `KS-31`, `KS-32`. (The service's own wire
encoding is outside the specification.)

#### 1.1.15 Multiple key-access entries are alternative paths, not recipients

**Choice.** An object has exactly one key authority. A key-access section, when
present, lists alternative release paths to the *same* object secret; it is never
presented as multi-recipient support. A writer whose policy would require more
than one authority fails creation rather than silently choosing one.

**Secures.** The object states what it actually provides. Each key agreement
yields a different object secret and therefore a different payload key, so
distinct recipients would need distinct payload encryptions; a structure that
looked like a recipient list without being one would invite callers to rely on a
property that does not exist. Failing creation, rather than wrapping to a default
key, keeps a policy from being silently protected under a weaker arrangement than
it asked for.

**Normative in.** §3.8, §4.6, `OF-35`, `PB-33`, `PB-35`.

---

### 1.2 Nonces, authenticated encryption and their limits

#### 1.2.1 The nonce rule is stated once, unconditionally

**Choice.** *No two encryptions under any one derived key may share a nonce.*
This is a first-class, numbered rule that applies to every key, in every mode.

**Secures.** Under AES-GCM, two encryptions under one key with the same nonce
forfeit both confidentiality and authenticity: the XOR of the two plaintexts is
exposed from the ciphertexts alone, and the authentication subkey can be
recovered, after which tags can be forged for everything under that key. Nonce
uniqueness is therefore a hard precondition of the mode, not a hygiene
preference. Stating it as an explicit, numbered rule means every construction
below can be checked against it, and it continues to hold if any one of those
constructions is later changed. Every nonce-related choice below is an
application of this one rule.

**Basis.** NIST SP 800-38D §8 (uniqueness requirement for IVs), §8.2; A. Joux,
"Authentication Failures in NIST version of GCM" (the "forbidden attack").

**Normative in.** §3.7, `KS-23` / `OF-21`; `DECISIONS D2`.

#### 1.2.2 Nonces are counters, never random values

**Choice.** Every GCM nonce in every mode is 96 bits and is built by the
deterministic construction: fixed fields followed by an invocation counter.

```
nonce (12 B) = domain (1 B) ‖ frame_flags (1 B) ‖ counter (10 B, big-endian)
```

The random-bit-generator construction appears nowhere in the format. The counter
field of the nonce is ten bytes wide in every profile, independent of how many
counter bytes a profile transmits.

**Secures.** With a counter, nonce uniqueness is a property of arithmetic and
state, which can be specified, bounded and tested; with random nonces it is a
probability rather than a guarantee. A deterministic 96-bit construction is also
the one case SP 800-38D exempts from its 2³² invocation limit per key, so the
frame ceilings below follow from the counter width and the data bounds rather
than from that limit. Using exactly one construction per key is itself a
requirement of the standard. Finally, it makes sealing reproducible: a seal
consumes no randomness for nonces, so complete objects can be pinned by
conformance vectors (1.8.2).

**Basis.** NIST SP 800-38D §8.2 ("exactly one of the constructions, but not
both"), §8.2.1 (deterministic construction), §8.3 (the invocation limit and the
96-bit deterministic exemption).

**Normative in.** §7.3.1, `SN-11`, `SN-11c`, `SN-17`.

#### 1.2.3 Disjoint nonce domains, and a single nonce space per key

**Choice.** Separation is applied twice. First, each sealable section has its own
key (1.1.11), so the payload, the policy, the metadata and the key-access section
never share a key at all. Second, the leading byte of the nonce is a domain
value — `0x00` for payload frames, `0x01`, `0x02`, `0x03` for the three sections
— so that their nonces would differ even under one key. Within one object, every
encryption under the payload key draws from a single counter space; an object may
not combine two framings that each start counting from the beginning.

**Secures.** No two sealed regions can share a (key, nonce) pair, and that
remains true if either mechanism were to be removed or misimplemented: separate
keys protect against a shared nonce value, and the domain byte protects against a
collapsed key derivation. Both cost zero wire bytes — one additional expansion
per section and one otherwise-constant nonce octet. The redundancy is deliberate;
the specification keeps both.

**Basis.** NIST SP 800-38D §8.2.1 (the fixed field may identify the context).

**Normative in.** §3.7.1, §3.7.2, §4.4, §7.3.1, `KS-24`, `KS-27`;
`DECISIONS D2`.

#### 1.2.4 A sealed section is encrypted exactly once

**Choice.** Each section key encrypts exactly one plaintext in the life of an
object. A sealed section is never re-encrypted under the same object secret;
there is no revision counter and no second nonce. An API that offers in-place
header rewriting refuses, with a named error, to rewrite a sealed section, and
never silently re-encrypts. A sealed section uses a 128-bit tag regardless of the
payload profile, and its three framing bytes (descriptor and length) are its
associated data.

**Secures.** A key used for one encryption cannot repeat a nonce, so the fixed
section nonce is safe by construction, and the fixed value makes the result
reproducible. Refusing in-place re-sealing closes the one operation that would
break that invariant — and it would break it on precisely the two policy versions
an observer would most want to compare. Authenticating the framing bytes makes a
sealed body non-transplantable to a different disposition or length. The tag
length is fixed per key as the standard requires, and a sealed policy's tag
cannot be shortened by any header bit.

The resulting trade is explicit and decidable when an object is sealed: **policy
confidentiality and inexpensive policy rewriting are mutually exclusive.** A
policy that must stay rewritable is carried in the clear or by reference; a
sealed policy is changed by minting a new object.

**Basis.** NIST SP 800-38D §5.2.1.2 (a single fixed tag length per key), §8.

**Normative in.** §4.4, §4.4.1, `KS-24`, `KS-24a`, `KS-25`, `KS-26`.

#### 1.2.5 Standard mode carries no IV, and one object carries one payload

**Choice.** A standard-mode object transmits no IV. Its counter is reconstructed
as the constant 1 with the final-frame flag set, so its nonce is a fixed 12-byte
value. In exchange, a standard object carries exactly one payload, a standard
header may never seal a second payload, and trailing bytes after the payload are
rejected. A writer with more than one payload uses a nano profile.

**Secures.** Under the deterministic construction, a single-payload object with a
freshly derived key has a constant invocation field, so transmitting it would
carry no information. Removing the field saves its bytes and leaves no field
whose contents a writer could choose: the nonce is fixed by the format, not by
the implementation. The one-payload rule is what makes the constant
nonce safe, and it is enforced structurally by the object's own length field and
the trailing-data check.

**Basis.** NIST SP 800-38D §8.2.1.

**Normative in.** §1.3, §7.3.1, `OF-5`, `OF-6`, `SN-11d`, `SN-22`.

#### 1.2.6 Counters start at 1, never wrap, and have an enforced ceiling

**Choice.** The first frame of a collection has counter 1. Counter 0 is
permanently invalid: a writer never seals with it and a reader rejects it before
any AEAD operation. The ceiling is `min(2^(8·W) − 1, 2³² − 1)` for a profile with
a `W`-byte transmitted counter; the counter never wraps; reader and writer
enforce the same ceiling; and an implementation exposes the remaining frame
count. Raising a ceiling is a new registered profile, never a relaxation.

**Secures.** Zero is the value that absence produces — a zero-filled buffer, an
uninitialised field, a short read that pads, a key-value store returning its zero
value for a missing key, a persisted high-water mark that was never written.
Making zero structurally invalid converts the most likely failure of a stateful
sealer from silent nonce reuse into a typed rejection at the first frame, and it
makes "no record" unambiguous in the reserve-ahead protocol (1.2.8). A hard,
symmetric ceiling means a counter can never wrap into reuse, and a reader never
accepts counters no conforming writer would emit.

**Basis.** NIST SP 800-38D §8.2.1, §8.3.

**Normative in.** §7.3.3, `SN-12`, `SN-13`, `SN-16`.

#### 1.2.7 On exhaustion: stop, or rotate with a fresh key agreement

**Choice.** When a collection reaches its ceiling or its data bound, a writer
either stops or mints a new collection — a fresh encapsulation, a fresh object
secret, a fresh payload key and a fresh header. It never continues by reusing the
header and re-deriving. There is no in-place rekey and no key-update ratchet.

**Secures.** The payload key is a function of the encapsulation, so re-deriving
from the same header yields the same key and the same counter space; "rotating"
that way would be nonce reuse with extra steps. Requiring a fresh agreement makes
every rotation cryptographically independent of what preceded it, with no
ratchet state to specify, synchronise or get wrong. After a rotation the reader
re-verifies the new header's binding before opening any frame under it.

**Normative in.** `SN-14`, `SN-15`, `SN-26b`.

#### 1.2.8 Stateful sealing reserves counters ahead of use, and fails closed

**Choice.** A writer that resumes sealing under a persisted key must durably
record an increased high-water mark *before* sealing any frame at or below it. It
must not seal if the durable read failed, returned no record, or returned zero,
or if the reservation write could not be confirmed. A newly created collection
performs the same reservation before its first frame. Where durable, confirmed
writes cannot be guaranteed, the writer rotates on every restart instead of
resuming. If an implementation ever detects that a counter *may* have been reused
— a regressed high-water mark, a failed reservation, a duplicate on its own
output — it enters a permanent failure state for that key, which survives restart
and has no override. The same discipline applies to angstrom identifiers.

**Secures.** Crash safety for nonce uniqueness. Checkpointing after use loses a
window: a crash between sealing and recording replays counters on restart.
Reserving ahead inverts the failure — a crash wastes an unused block of counters
and can never replay one. Because the consequence of reuse is unrecoverable,
uncertainty is treated as reuse, and the only exit is a fresh key. The API states
plainly what it cannot check — that a caller-supplied resume point exceeds every
counter already used — as a caller warranty, and offers rotation as the
always-safe alternative.

**Basis.** NIST SP 800-38D §9.1 item 3 (a loss of power shall not cause
repetition of IVs; on uncertainty the function enters a failure state until a
fresh key is established); RFC 8613 (OSCORE) Appendix B.1.1 (storing the sender
sequence number ahead of use).

**Normative in.** §7.5, `SN-30` … `SN-36`, `ANG-17`, `CONF-8`;
`DECISIONS D6`.

#### 1.2.9 A payload key has one sealer

**Choice.** A payload key is never used by two concurrent sealers. The unit that
owns a counter space includes the writer instance and its generation, so two
writers never share one.

**Secures.** Counter spaces are disjoint by construction, without coordination
and without a central allocator. Two sealers sharing a key would each begin at
counter 1 and collide on their first frame.

**Normative in.** §7.4.2, `SN-29`.

#### 1.2.10 Tag length belongs to the profile, and standard and nano use full-length tags

**Choice.** Tag length is never an independent field. The profile identifier
fixes the mode, the length width, the counter width and the tag length as one
validated value, and tag length cannot be chosen per payload, per frame or per
atom. Standard and nano profiles use only 96-bit and 128-bit tags. The profiles
with the widest counter — those intended for the highest invocation counts under
one key — carry the 128-bit tag.

**Secures.** A tag length fixed per key is a requirement of the mode, and an AEAD
whose ciphertext depends on an external tag-length parameter is not a single
algorithm. Folding the length into the profile means there is no bit an adversary
can flip to shorten a tag while leaving everything else valid. Pairing the wide
counter with the long tag matches the forgery budget to the invocation budget:
counting one forgery attempt per frame and setting aside the message-length term
of GCM's bound, the cumulative figure across 2³² − 1 frames is about 2⁻⁶⁴ with a
96-bit tag and 2⁻⁹⁶ with a 128-bit tag, and the registry simply does not contain
the weaker combination.

**Basis.** NIST SP 800-38D §5.2.1.2; RFC 5116 §4.

**Normative in.** §2.4.1, `OF-14`, `OF-15`, `SN-7`, `SN-8`.

#### 1.2.11 Data limits are written down as numbers

**Choice.** A single GCM invocation never exceeds the standard's plaintext limit
of 2³⁹ − 256 bits. A payload key never encrypts more than 2⁴⁸ sixteen-byte
blocks; an implementation tracks the running total and rotates at the bound. A
configured maximum accepted frame size exists, defaults to no more than 2²⁴
bytes, and is enforced before any allocation.

**Secures.** GCM's guarantees degrade with the volume of data under one key, and
several profiles can express more data than is safe. A bound that is stated as a
number can be implemented, tested and enforced; a bound described as unreachable
cannot. For the smallest profile the counter ceiling binds first and the rule
costs one addition per frame; for the others it is the binding constraint.

**Basis.** NIST SP 800-38D §5.2.1.1 (maximum plaintext length); the block bound
is derived in §7.6 from GCM's confidentiality bound at a 2⁻³² target.

**Normative in.** §7.6, `SN-5`, `SN-37`, `SN-38`.

#### 1.2.12 Truncation of a terminated stream is detectable at zero wire cost

**Choice.** The second octet of the nonce is a final-frame flag. A writer sets it
on, and only on, the last frame it will ever seal under a key. A reader opens a
frame by trying the non-final nonce first and the final nonce second. A reader of
a collection declared terminated that reaches end of input without having
verified a final frame reports truncation. A collection that cannot know its last
frame in advance is unterminated, and the API must say that truncation is then
undetectable rather than implying completeness.

**Secures.** A stream cut at a frame boundary is otherwise indistinguishable from
one that ended. Putting the end-of-stream marker *inside the nonce* means it is
authenticated by the frame's own tag and cannot be added, removed or moved by
anyone without the key — and it costs no bytes. The cost is one extra AEAD
attempt on the final frame and on each frame that fails to verify, which the
specification states and accepts.

**Normative in.** §7.3.4, `SN-18` … `SN-23`.

#### 1.2.13 Frames carry no associated data and are bound to their header through the key

**Choice.** Every frame and every standard payload is sealed with zero-length
associated data. Frames are bound to their header by the derived key: a different
header means a different encapsulation, a different object secret, a different
payload key, and a failing tag on every frame.

**Secures.** There is no per-frame field left unauthenticated. The counter is in
the nonce, so a modified counter fails the tag; the length delimits the byte
range the tag was computed over, so a modified length fails the tag. Binding
through the key costs zero bytes and zero per-frame work, and it preserves the
property that a collection's header is processed once. The specification is
explicit about what this does not provide: the length field is outside the tag,
so tampering with it cannot yield forged plaintext but can desynchronise a
stream; such failures are reported as framing errors, distinct from integrity
errors, and a reader never attempts to resynchronise by scanning.

**Normative in.** §7.4, `SN-9`, `SN-25`.

#### 1.2.14 No plaintext is released before its tag verifies

**Choice.** A reader never returns, emits or buffers out any byte of a frame's or
payload's plaintext before that frame's tag has verified. No rejection path
returns partial plaintext, a stream prefix or an unwrapped key.

**Secures.** Release of unverified plaintext turns a decryption routine into an
oracle and hands unauthenticated data to callers who will act on it. Making the
unit of verification the frame is also what gives the format bounded memory for
large content: the working set is one frame, and no design pressure exists to
stream out unverified bytes.

**Normative in.** `SN-10`, §13 (introduction).

#### 1.2.15 A frame is never opened without a verified header in scope

**Choice.** A reader verifies the collection header's binding before opening any
frame, and an implementation must not offer an API that opens a frame given only
a key and the frame.

**Secures.** A detached frame carries no policy. The policy is authenticated once,
at the header, for the whole collection, so a "fast path" that takes a key and a
frame would be exactly the entry point that skips the policy check. Forbidding
the API removes the opportunity rather than relying on callers to avoid it.

**Normative in.** §5.3, `SN-26`, `SN-27`.

---

### 1.3 The policy binding

#### 1.3.1 The policy is bound by a keyed MAC under its own key

**Choice.** The header carries a binding tag computed as HMAC-SHA256, under a
dedicated 32-byte key exported for that purpose alone, truncated to its leftmost
16 bytes. The full key is used; only the output is truncated. The binding key
never encrypts and no other key computes the binding.

**Secures.** Integrity of the policy against any party outside the key agreement.
A digest that is not keyed can be recomputed by anyone who can modify the bytes
it covers, so it authenticates nothing; a MAC under a key that only the parties
to the agreement can derive can be produced only by them. Using a dedicated key
keeps the MAC independent of the encryption mechanism (1.1.11).

**Basis.** HMAC (RFC 2104); RFC 9180 §5.3.

**Normative in.** §5, §5.1, `PB-1`, `PB-2`; `DECISIONS D1`.

#### 1.3.2 The tag is 16 bytes, in every mode, with one construction and no selector

**Choice.** The binding is 16 bytes in every mode and every profile. There is one
binding construction: no alternative algorithm, no algorithm identifier in the
header, no negotiation, no profile-dependent length.

**Secures.** The binding gates the format's whole access-control argument, so it
is given a forgery probability of 2⁻¹²⁸ per attempt rather than a shorter tag's.
The specification also relies on it as its partial answer to key commitment: a
different wrapped key yields a different binding key and therefore a failing tag.
A single construction with a single length leaves nothing to downgrade. A
selectable algorithm inside the object it protects is a structural hazard in its
own right — it lets the party presenting the object influence how it is verified.

**Normative in.** §5.1, `PB-1`; `DECISIONS D1`.

#### 1.3.3 The binding covers the entire header prefix, not only the sections

**Choice.** The MAC input is one contiguous byte range from the first byte of the
object to the end of the last present section: the magic, both configuration
bytes, the angstrom profile word and container identifier when present, the whole
key-service locator, and each section including its descriptor and length field.
The header layout is arranged so that this range is contiguous.

**Secures.** Every field that steers a reader is covered directly rather than by
inference. In particular the key-service locator is bound: without that, an
object's keys would be unaffected by a modified locator, the object would still
open once a key was released, and the only effect would be that a reader's key
request — and whatever credential accompanies it — is sent to an endpoint of
someone else's choosing. Covering the presence bits, the profile byte and the
length fields means a header cannot be reinterpreted by flipping how the bound
bytes parse. The extension costs zero wire bytes.

**Normative in.** §2.1 (ordering properties 3 and 4), §5.2, §5.2.1, `PB-3`.
The specification records this as deviation `DEV-1` from the literal formula of
`DECISIONS D1` and lists its ratification as an open item (§15).

#### 1.3.4 The MAC is over the bytes on the wire, and readers never rewrite what they read

**Choice.** The binding is computed over the bytes as received on the open path
and as emitted on the seal path — never over a re-encoding, even one believed to
be identical. More generally, a reader does not mutate, normalise, re-case or
re-encode any header byte; parsing and re-marshalling a valid object reproduces
it byte for byte.

**Secures.** The bytes authenticated are the bytes received. Any reader-side
normalisation creates a second spelling of one object and a tag that verifies
against bytes other than those on the wire; differences between two
implementations' re-encoders then become differences in what each accepts. MACing
the delimited byte range as received removes canonicalisation from the trust
path entirely.

**Basis.** RFC 9052 §3 (authenticating the byte-string-wrapped encoding rather
than a re-serialisation); here the range is already length-delimited, so no
wrapper is needed.

**Normative in.** §2.2, §5.2, `OF-12`, `PB-4`, `PB-5`.

#### 1.3.5 Verify before any release, across the full width, without early exit

**Choice.** The binding is verified before any plaintext is released — payload,
frames, atoms and a sealed policy alike. The comparison covers all 16 bytes with
no data-dependent early exit, using a constant-time primitive where the platform
provides one. Where a platform offers no timing guarantee, the accumulate-then-
test form is required and the residual exposure is recorded in the conformance
manifest rather than claimed away.

**Secures.** No access decision or plaintext depends on an unauthenticated
policy, and the comparison does not leak how many leading bytes of a forged tag
were correct. The requirement is phrased in terms that every target platform can
actually meet and demonstrate, so that it is a checkable rule everywhere.

**Normative in.** §5.3, `PB-8` / `OF-25`.

#### 1.3.6 A binding failure is its own error

**Choice.** A binding mismatch returns a specific error. It is never collapsed
into a generic integrity or decryption failure, and it is never retried under a
different key.

**Secures.** An operator can be told *why* access was denied — which matters on
every denial. The cost is recorded rather than hidden: distinguishable errors are
an oracle, in that an adversary learns whether a forged binding passed separately
from whether decryption succeeded. Producing a passing forgery still requires the
binding key, which requires the key agreement, so this is a distinguisher and not
a break. It is accepted knowingly.

**Normative in.** `PB-9`, §5.1; `DECISIONS D1`.

#### 1.3.7 Policy integrity is separate from key derivation, so policy can change without re-encryption

**Choice.** Because the policy is authenticated by a MAC and is not an input to
key derivation (1.1.6), changing a policy carried in the clear or by reference is
a header rewrite: recover the object secret, re-derive the unchanged binding key,
recompute one MAC, emit the new header. The payload is byte-identical and
untouched. The payload itself is deliberately outside the binding; its integrity
is the AEAD tag's job.

**Secures.** Header and payload are independent. Reclassifying, declassifying,
adding an attribute or correcting a name costs one MAC, not a re-encryption of
every frame of a collection or every cell of a column. Keeping the payload out of
the binding is what allows a payload to be re-minted against an unchanged header
and a header against an unchanged payload.

**Normative in.** §5.2.2, §5.5, `PB-31`; `DECISIONS D1`.

#### 1.3.8 What the binding proves is stated narrowly

**Choice.** The specification states that the binding proves only that *some*
holder of the object secret wrote this header. Rewriting a policy requires the
object secret — the same material required to read the content — so every
entitled reader, and any service that releases the object secret, is able to
produce a header that other readers accept as bound. Where authorship must be
attributable to a named party, the writer signature is the only mechanism that
provides it, and it may not be replaced by the binding or vice versa.

**Secures.** A MAC is not mistaken for a signature. The binding is an integrity
mechanism against parties outside the key agreement and nothing more; saying so
prevents deployments from resting an attribution or non-repudiation requirement
on a symmetric construction.

**Normative in.** §5.5, `PB-30`, `KS-22`.

#### 1.3.9 Section descriptors are disjoint across sections and validated as whole octets

**Choice.** Each section begins with a descriptor octet combining a disposition
(plaintext, sealed, reference) with an encoding. The disposition values
registered for the policy, metadata and key-access sections do not overlap, and a
reader validates the whole octet against the set registered for that section's
position — not each half independently.

**Secures.** Concatenating variable-length fields without a delimiter is not
injective: the same bytes can be parsed as different sequences of fields if the
flags that say which fields are present are changed. With disjoint registries, a
byte string that is a valid metadata section is never a valid key-access section,
so a section cannot be reinterpreted as another by altering presence bits. The
binding already covers those bits; this closes the same door a second time at the
parse layer, at zero wire cost, so that the property does not rest on one
mechanism. Whole-octet validation prevents unregistered combinations of
individually valid halves from being accepted.

**Normative in.** §4.1, §4.3, `PB-6`, `PB-12`.

#### 1.3.10 Absent and empty are different objects

**Choice.** A section that is absent and a section that is present with length
zero are distinct: they differ in a presence bit, in the wire bytes and therefore
in the binding. An implementation picks one spelling for "none" and one for
"explicitly empty" and never treats them as equivalent. The same rule applies
inside structures: absence is expressed by omitting a key, and a zero-length
value is not an alternative spelling of absence.

**Secures.** One meaning, one encoding. Where two encodings mean the same thing,
two implementations can disagree about whether they are equal, and in a format
whose wire bytes are the cryptographic input that disagreement surfaces as one
side accepting what the other rejects.

**Normative in.** §4.5, `OF-24`, §4.6, `PB-24`.

#### 1.3.11 A section reference is a full-length content address

**Choice.** A policy, metadata or key-access section carried by reference has a
body of exactly 32 bytes: the SHA-256 digest of the referenced value's
deterministic encoding. After resolving the reference offline, the reader
recomputes the digest over the resolved bytes and compares it in constant time.

**Secures.** The binding covers the section's wire bytes, which for a reference
is the identifier and not the value it names. If the identifier were opaque, the
resolved value would sit outside every integrity mechanism in the format. Making
the identifier the digest brings the resolved value under the binding
transitively, with one mechanism instead of two. The digest is not truncated:
at 16 bytes, second-preimage resistance would remain at 2¹²⁸ but collision
resistance would fall to 2⁶⁴, which would let a writer prepare one reference that
resolves to two different policies.

**Normative in.** §9.2, `PB-16`.

#### 1.3.12 The order of validation is normative

**Choice.** The open path runs in a fixed order: parse and reject on structure;
verify a writer signature if one is present; validate a plaintext policy's
encoding; only then recover the object secret and derive keys; verify the
binding; decrypt and validate a sealed policy, or resolve and verify a referenced
one; and only then decrypt the payload. The seal path is the mirror image, and
the bytes emitted must be the bytes bound. Where one input violates several
rules, the error reported is that of the earliest check in a fixed precedence
order.

**Secures.** Cheap, keyless checks run before any key material is touched, so
malformed input is rejected with the least possible work and the same checks are
available to keyless inspection. Nothing is decrypted before the binding
verifies. A sealed policy is validated again *after* decryption, because the
binding covers its ciphertext and says nothing about whether the plaintext inside
is well-formed. A fixed order and a fixed error precedence also make rejection
behaviour deterministic, which is what allows a reject vector to name a single
expected error.

**Normative in.** §5.4, `PB-10`, `PB-11`, §13.0, `OF-40`.

---

### 1.4 Policy encoding

#### 1.4.1 One deterministic encoding, named by section number

**Choice.** All CBOR in an object is encoded under RFC 8949 §4.2.1, the core
deterministic encoding requirements, with map keys ordered bytewise by their
encoded form. The specification forbids describing the encoding by the bare word
"canonical" anywhere — in its own text, in API documentation, in error strings.

**Secures.** The binding is computed over encoded bytes, so "the same policy"
must mean "the same bytes" on every implementation. More than one ordering is
commonly described as canonical — RFC 8949 itself documents both the bytewise
ordering of §4.2.1 and the length-first ordering of §4.2.3 — and they produce
different bytes whenever a map holds a key that is shorter but bytewise greater
than another, which requires keys of mixed sign or mixed type. Maps whose keys
are all small positive integers encode identically under both, so a test corpus
can pass under the wrong ordering indefinitely. Naming the section, and requiring
a vector whose map contains both `24` and `-1`, removes the ambiguity and makes
the wrong choice fail a test.

**Basis.** RFC 8949 §4.2.1, §4.2.3.

**Normative in.** §6.3, `PB-23`; `DECISIONS D8`.

#### 1.4.2 Determinism is checked explicitly on receipt

**Choice.** A reader runs an explicit determinism check over received CBOR — one
top-level item fully consumed, shortest-form heads, strictly ascending encoded
map keys, valid UTF-8, bounded size — and does not rely on a decoder's strictness
options to provide it. Map-key comparison is over encoded key bytes, never
decoded values. Decoding and re-encoding with a deterministic encoder and
comparing bytes is permitted as an alternative only when the intermediate value
model preserves the distinctions the comparison is meant to detect.

**Secures.** A strict decoder and a deterministic encoding are different
properties: a decoder can reject duplicates, indefinite lengths and unknown
fields and still accept out-of-order keys or non-shortest integer encodings. If
non-deterministic encodings are accepted, one policy has many byte
representations, and anything keyed on those bytes — the binding, a content
address, a cache — can be made to disagree with the decoded meaning. The check
runs over every CBOR body in an object, at the point it first becomes available
in plaintext, so that no structure is trusted in a form other than the one that
was authenticated.

**Basis.** RFC 8949 §4.2.1; RFC 3629 (UTF-8).

**Normative in.** §6.5, `PB-25` … `PB-28`, `PB-26a`.

#### 1.4.3 A restricted CBOR subset

**Choice.** Tags, floating-point values, simple values (including `true`,
`false` and `null`), indefinite-length items, reserved additional-information
values, non-shortest encodings and duplicate map keys are all rejected. Nesting
depth, element counts and string lengths are bounded.

**Secures.** A smaller decoder with fewer states. Each excluded construct is
either a second way to say something that already has one spelling (`null` as an
alternative to omitting a key) or a feature with no use in a policy that would
need its own determinism rules (floats). Bounds on depth and counts cap the work
and memory an attacker-supplied structure can demand.

**Basis.** RFC 8949 §4.2 (deterministic encoding considerations).

**Normative in.** §6.2.1, §6.3.1, `PB-24`.

#### 1.4.4 Unknown fields are rejected in security-bearing structures

**Choice.** An unrecognised key at any level of the policy structure is a
rejection. The same applies to the other structures the format defines (the
bundle dictionary, key-access entries). It does not apply to the
application-defined metadata map, whose keys the format neither interprets nor
rejects.

**Secures.** A reader acts only on fields whose syntax and meaning it
understands. In an access-control structure, a field that one reader ignores and
another enforces is a policy that means two different things; rejecting the
unknown keeps every conforming reader's interpretation identical. A small range
of integer keys is reserved for future time-bound fields and rejected today,
placed deliberately so that their encoding would exercise the key-ordering rule
of 1.4.1.

**Basis.** RFC 8392 §7.2 step 4 (accept only parameters and values whose syntax
and semantics are both understood — the posture applied here to the policy
structure); RFC 8392 §3.1.4–§3.1.6 and §4 (the `exp`, `nbf` and `iat` claims
whose semantics the reserved keys are held for).

**Normative in.** §6.2.2, `PB-22`, `PB-26b`.

#### 1.4.5 Attribute strings are lowercase ASCII from a closed set, and readers verify rather than normalise

**Choice.** Namespace authorities, attribute names and values are restricted to
lowercase ASCII letters, digits and a small set of punctuation, with length
bounds. A writer folds to lowercase, deduplicates and sorts *before* encoding. A
reader does none of that: it verifies that what it received is already in
normalised form — by structural checks that need no encoder — and rejects
anything that is not. The path separator is excluded from the set, and the
fully-qualified attribute name is derived from the structure on demand and never
stored.

**Secures.** One attribute has exactly one byte representation. With the binding
over raw bytes, two spellings that differ only in case would be two different
policies with two different tags and potentially two different access outcomes;
the closed lowercase set makes such a pair unrepresentable rather than merely
discouraged. Restricting to ASCII means case folding is a byte operation and no
Unicode normalisation is needed in any decoder in any language, removing a large
and subtle dependency from the trust path. Excluding the separator means no
attribute value can imitate a name boundary. Requiring readers to verify rather
than repair preserves the rule that bytes are never rewritten on the read path
(1.3.4). The cost is recorded: values outside the set — non-ASCII text, spaces —
cannot be represented.

**Normative in.** §6.2, §6.2.3, §6.4, `PB-20`, `PB-29`, `PB-29a`.

#### 1.4.6 An empty policy is malformed, never "public"

**Choice.** A policy with no namespaces, no attributes or no values is rejected.

**Secures.** No reader can derive "unrestricted" from the absence of
restrictions. An access-control structure in which emptiness means "allow" turns
every truncation or omission into a grant.

**Normative in.** §6.2.1, `PB-21`.

#### 1.4.7 The attribute rule travels with the policy, and the codec does not evaluate it

**Choice.** Every attribute carries a mandatory rule value (all-of, any-of or
hierarchy); the unspecified value and unknown values are rejected. A hierarchy
attribute additionally carries its ranked list of values, whose order is rank
order and is the one array that normalisation never sorts. The rule is carried so
that an evaluator need not fetch it; the format's codec does not itself decide
entitlement.

**Secures.** An optional field whose absence changes how an access decision is
made is a silent downgrade; making it mandatory removes the absent case. Fixing
that the ranked list is never reordered prevents a "sort everything" normaliser
from inverting a classification ordering. Keeping evaluation out of the codec
keeps the boundary clear: the reader enforces integrity of the policy, and the
caller's decision point gates release.

**Normative in.** §6.1.1, §6.1.2, `PB-17`, `PB-18`, `PB-19`, `PB-34`.

---

### 1.5 Parsing and decoder attack surface

#### 1.5.1 A fixed preamble first; every presence bit before the field it announces

**Choice.** The magic, the binding configuration byte and the profile byte sit at
constant offsets ahead of anything variable-length. A bit that declares whether
an optional field is present always appears earlier in the byte stream than that
field. The writer signature, when present, is the last header field.

**Secures.** A reader learns what it is parsing — format, suite, profile — from a
constant-size, trivially bounds-checked read, and can refuse an unsupported
suite or profile before walking any attacker-supplied variable-length field.
Single-pass parsing with no look-ahead means there is no state in which the
parser has consumed bytes whose interpretation depends on bytes it has not yet
seen.

**Normative in.** §2.1, `OF-9`, `OF-10`.

#### 1.5.2 Lengths are checked before use; nothing is allocated from an unvalidated length

**Choice.** Before consuming any length-prefixed field a reader verifies that the
declared length fits in the bytes remaining. No buffer is sized from a length
that has not been validated. Minimum lengths are checked before any subtraction
that depends on them — a sealed section body must be at least 17 bytes, and that
check precedes computing the ciphertext extent.

**Secures.** Out-of-bounds reads, integer underflow and memory exhaustion driven
by attacker-chosen length fields are addressed as a class: each length has an
explicit bound, an explicit check order and an explicit error.

**Normative in.** §2.2, `OF-11`, `KS-24a`, `SN-4`, `SN-5`, `ANG-13`.

#### 1.5.3 Closed registries: reject reserved bits and unregistered values, and carry nothing forward

**Choice.** Writers clear every reserved bit and emit no unregistered value.
Readers *reject* an object in which a reserved bit is set or an enumeration holds
an unregistered value; they do not ignore, mask, preserve or round-trip it. There
is no field, bit or key in which data unknown to this version can be deposited
and preserved. Options that vary together are registered as whole validated
patterns rather than independent axes: the profile byte is a single identifier,
and the 16-bit angstrom profile word has 112 registered patterns out of 65,536.

**Secures.** A reader that ignores bits it does not understand accepts objects
whose meaning it does not know, and gives an adversary a channel that survives
verification. Rejecting them means every accepted object is fully understood.
Registering combinations rather than axes bounds the parse matrix to what has
been enumerated and tested, and removes the possibility of independently flipping
one parameter of a coupled choice. The cost is stated: objects that fail at parse
never reach the marshaller, so round-trip and rejection test corpora are disjoint
and both must exist.

**Normative in.** §2.4, §2.7, §8.2, `OF-14`, `OF-31`, `OF-32`, `OF-33`,
`ANG-3`, `ANG-4`, `CONF-34`.

#### 1.5.4 The all-zero value is never valid

**Choice.** Profile identifier `0x00`, section encoding `0x0`, disposition
`0x0`, frame counter 0 and atom identifier 0 are all invalid.

**Secures.** All-zero is what a truncated read, a cleared buffer or an
uninitialised structure produces. Making the most likely accident an immediate,
typed rejection — at a cost of one code point per field — keeps accidental input
from being interpreted as a live configuration.

**Normative in.** §2.4.1, §4.1, §4.2, `SN-12`, `ANG-15`.

#### 1.5.5 Encodings are declared, never inferred from content

**Choice.** A section's encoding is declared in its descriptor; an atom's
encoding is declared in its container header. A reader never guesses, sniffs or
falls back. In angstrom, a sigil — a two-byte marker that may precede an atom —
is a detection hint with no authority, and a sigil inconsistent with the declared
encoding is a rejection, not a re-interpretation.

**Secures.** Content sniffing lets the content choose its own parser. The
specification quantifies why this matters for atoms: a uniformly random 4-byte
binary identifier lies entirely within the base64 alphabet about 0.39% of the
time and contains the delimiter byte about 1.55% of the time, so a reader that
inferred encoding from leading bytes would misparse thousands of atoms per
million. With the encoding declared, a corrupted marker costs a missed detection
and never a misparse.

**Normative in.** §1.3, §4.2, §8.3.5, `OF-8`, `OF-22`, `PB-13`, `ANG-6`,
`ANG-7`; `DECISIONS D4`.

#### 1.5.6 The format is identified by an exact match on all of its magic bytes

**Choice.** A reader classifies an object by comparing all three magic bytes for
equality. It does not compare a shorter prefix and does not extract a version
field and dispatch on it. The format probe performs no structured parsing and
allocates nothing. A write path that receives input the probe recognises as
already protected in a container it does not support fails closed; it does not
treat that input as plaintext.

**Secures.** An object of one format version is never admitted into another
version's parser, where the two would disagree about how keys and bindings are
computed. Failing closed on recognisably protected input prevents a write path
from re-encrypting an already-protected object as though it were plaintext,
which would silently replace the policy the caller intended.

**Normative in.** §1.1, §1.2, `OF-3`, `OF-4`.

#### 1.5.7 One integer byte order

**Choice.** Every multi-byte integer in the header and in payload framing is
big-endian. There is no little-endian field.

**Secures.** A single integer encoding cannot be confused with another. With two
byte orders in one layout, implementations can agree on small values and diverge
at the first value that spans two bytes — beyond the reach of small tests and
within every real stream.

**Normative in.** §0.5, `OF-1`, `SN-11`.

#### 1.5.8 Locators and key identifiers have exactly one spelling

**Choice.** The key-service locator has exactly one registered transport scheme,
`https`. Its body is stored without the scheme prefix, may not contain an
embedded scheme separator or begin with a path separator, has its host emitted in
lowercase by the writer, and is used verbatim by the reader. The key identifier
is a fixed-width, exact field whose width is named by a class value: never padded
on write and never trimmed on read.

**Secures.** With one transport scheme registered, a transport downgrade is
unrepresentable rather than undetectable. The body rules remove the ways one
endpoint could acquire a second spelling, and placing the lowercase requirement
on the writer keeps the reader from rewriting bytes. A fixed-width key identifier
has one encoding per value; padding and trimming would make some identifiers
unrepresentable and give others two spellings, in a field that selects a key.

**Normative in.** §2.6, `OF-17`, `OF-18`, `OF-19`, `OF-19b`.

#### 1.5.9 References resolve offline, without chaining

**Choice.** A reference — to a locator or to a section — is resolved from a
self-contained scope: the enclosing collection header or a pre-distributed
bundle. A conforming reader never performs a network fetch to resolve one, and an
unresolvable reference fails closed. A locator reference resolves to a complete
locator in one step; a resolved locator that is itself a reference is rejected.

**Secures.** Opening an object does not cause the reader to contact a location
named by the object, which removes a class of request-steering and tracking
behaviour and keeps the read path usable offline. Forbidding chains bounds
resolution to a single lookup and removes cycles and unbounded indirection.

**Normative in.** §2.6.3, §9.1, §9.3, `OF-20`, `OF-20a`.

#### 1.5.10 Nothing follows the end of an object

**Choice.** Bytes after the declared end of a standard object, a bundle or an
angstrom container header are rejected. Where the enclosing storage cannot supply
an exact extent, only the parsed length is treated as the header; a reader does
not scan for a terminator or accept a second header in the same field.

**Secures.** Surplus bytes attached to an authenticated structure are an
unauthenticated channel, and they make two different byte strings one object.
Rejecting them keeps "the object" and "the bytes that were authenticated" the
same thing.

**Normative in.** `OF-5`, `OF-36`, `OF-41`.

#### 1.5.11 Every failure is a distinct, typed error

**Choice.** Each rejection path has its own registered error token, mirrored in a
machine-readable registry in the vector suite. Framing errors are distinct from
integrity errors; binding errors are distinct from both; an unsupported
capability is never reported as tampering.

**Secures.** Failures are diagnosable without guesswork, and rejection behaviour
is testable: a reject vector can assert not just that an input is refused but
that it is refused for the right reason at the right stage. An implementation
that reaches the right verdict by the wrong path is detectable.

**Normative in.** §13, `OF-40`, `SN-9`, `ANG-34`, `CONF-3`, `CONF-45`.

---

### 1.6 Writer authentication, inspection and references

#### 1.6.1 A writer signature that is separate from the binding and unique to the object

**Choice.** A header may carry an ECDSA P-256 / SHA-256 writer signature. It is a
different mechanism in a different field from the binding, and neither may stand
in for the other. It is the last field of the header and covers every byte that
precedes it — including the binding tag and the encapsulated key.

**Secures.** Attribution of a header to a named signer, verifiable without any
key material from the object. Because the signed bytes include values that are
unique to one object's key agreement, a signature cannot be lifted from one
object and attached to another that shares the same policy. A signature computed
only over a policy, or a policy digest, would be interchangeable among every
object carrying that policy.

**Normative in.** §2.1 (ordering property 5), §10.1, `PB-30`.

#### 1.6.2 One signature encoding, with a single valid `s`

**Choice.** A signature is exactly 64 bytes: `r ‖ s`, each a 32-byte big-endian
integer. DER is neither emitted nor accepted. A verifier rejects `r` or `s` equal
to zero or not below the group order, and rejects any signature with `s` in the
upper half of the range; a producer normalises `s` to the lower half. The
specification writes out the exact boundary and states that the check must be
performed explicitly, because general-purpose signing primitives do not normalise
`s` and general-purpose verifiers accept either value.

**Secures.** A signed object has one byte representation. ECDSA signatures are
malleable — if `(r, s)` verifies then so does `(r, n − s)` — and variable-length
encodings add further spellings of the same signature. Wherever signed bytes are
compared, hashed, deduplicated or content-addressed, a second valid spelling is a
second identity for the same object. Fixed width plus low-`s` removes both
sources.

**Normative in.** §10.1, `OF-28`.

#### 1.6.3 A present signature is always verified, and untrusted ingest requires one

**Choice.** Whenever the signature field is present, a reader verifies it, before
touching key material; an unverifiable signature is an error and is never treated
as an absent one. An ingest path that accepts objects from a producer it does not
control requires the field. In other contexts the field is optional.

**Secures.** Keyless inspection of a header is unauthenticated by construction,
because the binding can only be checked after the object secret is recovered
(1.6.5). A system that stores an object and derives handling rules from its
plaintext policy *without opening it* would otherwise be acting on a policy that
anyone can write. The signature is what authenticates a policy to a named writer
at ingest. Requiring verification whenever the field is present means a reader
cannot conform while parsing the field and ignoring it.

**Normative in.** §5.4 (step 2), §10.1, `OF-29`, `OF-38`, `OF-39`.

#### 1.6.4 The signature attests the header, and is reported that way

**Choice.** The signature covers the header and nothing else; payloads, frames
and atoms are outside it. A verifier reports the result as "this signer wrote
this header, including this policy" and an API does not expose it under an
unqualified name suggesting the content is attested.

**Secures.** The claim made matches the claim proved. A holder of the object
secret can produce new ciphertext under an unchanged, validly signed header, so a
header signature says nothing about who produced the content. Covering the
payload would require the field to follow the payload, which would take it out of
the header and out of reach of header-only inspection and streamed collections.
The residual is accepted and documented; a deployment that needs content
attribution applies a signature over the whole object at the transport or
container layer.

**Normative in.** `OF-28b`.

#### 1.6.5 Keyless inspection always carries an authenticity flag

**Choice.** A header can be parsed, validated and its policy returned with no key
material and no network access. The result always carries an explicit
authenticity indication, which is negative unless a writer signature verified,
and it must not be the sole basis for an authorisation or policy-persistence
decision otherwise. A sealed policy is reported as encrypted, with nothing
inferred from its ciphertext. A referenced policy is returned only after its
content address has been verified.

**Secures.** Callers cannot mistake "parsed" for "authenticated". The binding key
exists only after the key agreement, so keyless inspection *cannot* check the
binding; saying so in the return type keeps that fact in front of every caller.
Verifying a reference's content address inside inspection separates two different
statements — "the binding was not checked" and "these may not be the bytes this
object names" — and ensures only the first can ever be true of a returned policy.

**Normative in.** §10.2, `OF-30`, `PB-32`.

#### 1.6.6 A bundle's binding shows consistency, not authorship; trust anchors come from outside

**Choice.** A bundle is a payload-less object whose metadata section holds a
dictionary used to resolve references. Its own binding must verify before any
entry is trusted, and the specification states that this proves only internal
consistency. A bundle that supplies locator mappings or signer public keys must
carry a writer signature that verifies against a key configured at the reader out
of band, and a signer key may never be accepted from a bundle that was itself
validated using a signer key from a bundle. Entries that are content addresses,
or complete collection headers, need no signature: each is self-verifying.

**Secures.** Anyone who knows a recipient's public key can produce a bundle whose
binding verifies, so the binding cannot be what makes a bundle's contents
trustworthy. Mappings that decide *where a key request is sent* or *which key
verifies a signature* are exactly the values an adversary would want to supply,
so they are anchored to a key the reader obtained independently, and the anchor
cannot be bootstrapped from the data it is supposed to authenticate. Content
addresses need no such anchor because the referring object's own binding already
covers the address.

**Normative in.** §9.2, §9.3, `OF-36`, `OF-37`, `OF-37b`, `OF-37c`.

---

### 1.7 Angstrom: per-value encryption

Angstrom seals individual values of 4 to 65,536 bytes inside a container that
someone else framed. An atom carries only an identifier, ciphertext and
(optionally) a short tag; everything else is carried once in a container header.
That budget shapes every choice in this section.

#### 1.7.1 Every parameter is per-container, declared in an authenticated header

**Choice.** A 16-bit profile word in the container header declares the atom
encoding, tag length, key mode, identifier layout and sigil use for *every* atom
in the container. The word is validated as a single registered pattern, is
covered by the header binding, and is additionally an input to the derivation of
the container's root key. A container header is an ordinary v13 header with a
policy and a binding, verified before any atom is opened; an atom without its
container header is not a conforming object.

**Secures.** No per-atom parameter exists, so the weakest atom cannot set the
security level of a container, and nothing about how to parse or verify an atom
is taken from the atom. Folding the profile word into the root key means that
changing it — for instance to shorten or remove the tag — changes every atom key,
so every atom fails to open. This matters most in the mode with no tag, where a
changed tag-length field would otherwise make a reader skip verification and
return unauthenticated output with no error. The word is protected twice, by the
binding and by the derivation, and both are mandatory.

**Basis.** NIST SP 800-38D §5.2.1.2; RFC 5116 §4 (tag length is fixed per key and
is not a per-message parameter).

**Normative in.** §1.3, §3.7.3, §8.1, §8.2, §8.8, `OF-8`, `OF-15`, `OF-16`,
`ANG-1` … `ANG-5`, `ANG-25`; `DECISIONS D4`.

#### 1.7.2 Atoms are bound to their container through key derivation

**Choice.** A container identifier, carried in the container header and covered
by its binding, is an input to the container root key. It is fixed before the
first atom is sealed and is derived from content that exists before any outer
signature is applied, or supplied by the caller. Atoms pass no associated data in
any profile; the container identity and the atom identifier enter through key
derivation instead. A data-encryption key is never reused across containers.

**Secures.** An atom moved into a different container is decrypted under a
different key and yields nothing meaningful. Binding context through derivation
rather than through associated data gives one rule for all profiles — including
any counter-mode profile, where associated data is unavailable — and leaves the
whole of a short tag's length budget to the payload. The specification is exact
about the strength of this: it is a confidentiality property. It stops an atom
from decrypting correctly elsewhere; it does not, by itself, signal that a
transplanted atom is wrong. Detection is the job of the tag, or in the tagless
profile of the outer signature (1.7.8).

**Basis.** RFC 3711 §9.5.2 (implicit header authentication); RFC 9459 (no
associated data with AES-CTR).

**Normative in.** §3.7.3, §8.7.4, `KS-29`, `KS-35`, `ANG-18`, `ANG-24`,
`ANG-29`, `ANG-29a`, `ANG-29b`.

#### 1.7.3 A distinct key per atom by default

**Choice.** In the default key mode each atom's key is derived from the container
root and the atom's identifier. An alternative mode derives one key per class of
atoms, for very large columnar data; that mode may not be combined with the
32-bit tag, and with the 64-bit tag an implementation bounds decryption
invocations per class key and rotates the container at the bound.

**Secures.** Limits on short tags are stated per key. With a key per atom, "per
key" means "per value", so the invocation budget for a short tag is consumed only
by repeated attempts against one value rather than by ordinary reading of a
dataset. Where one key covers many atoms that argument no longer holds — simply
reading a large column once would exceed the budget for a 32-bit tag — so the
registry does not contain that combination.

**Basis.** NIST SP 800-38D Appendix C (limits on invocations for 32- and 64-bit
tags, "across all instances … with the given key").

**Normative in.** §8.7.3, §8.2, `ANG-5b`, `ANG-5c`, `KS-36`.

#### 1.7.4 The nonce is derived from the identifier in every profile

**Choice.** An atom's 96-bit nonce is its identifier bytes, zero-extended on the
right — in every profile, including the per-atom-key mode where a distinct key
would already make any fixed nonce safe.

**Secures.** Nonce uniqueness reduces exactly to identifier uniqueness within the
container, which the allocation rules guarantee (1.7.9). Keeping the nonce
distinct even under distinct keys is defence in depth: if an implementation
mistakenly collapsed per-atom derivation into a single key, the result would be
wrong output rather than keystream reuse. It costs no wire bytes, and it is what
makes the per-class key mode safe without any other change. A 96-bit nonce keeps
AES-GCM on its standard nonce path.

**Normative in.** §8.7, `ANG-20`, `KS-28`.

#### 1.7.5 The identifier occupies the high-order bits of the counter block

**Choice.** The 128-bit counter block is the 96-bit nonce followed by a 32-bit
block index: identifier in the high-order bits, block index in the low-order
bits. An identifier is never zero-extended into the low-order bits.

**Secures.** Disjoint keystream for consecutively numbered atoms. Counter mode
generates keystream from successive counter values, so if identifiers occupied
the low-order bits, atom *V*'s second block and atom *V+1*'s first block would
use the same counter value: every atom longer than one block would share
keystream with its neighbour, exposing the XOR of the two plaintexts from
ciphertext alone. Short, structured values are precisely where that is most
damaging. AES-GCM constructs its counter block this way internally; the rule is
stated so that any code assembling a counter block directly has one conforming
layout. Because both layouts round-trip within one implementation, conformance is
shown only by a vector pinning the ciphertext of two adjacent atoms.

**Basis.** NIST SP 800-38A (counter mode; uniqueness of counter blocks is the
caller's responsibility), Appendix B; NIST SP 800-38D (construction of the
initial counter block).

**Normative in.** §8.7.1, `ANG-21`, `ANG-22`; `DECISIONS D5`. Demonstrated by
[`spikes/angstrom-counterblock/`](spikes/angstrom-counterblock/).

#### 1.7.6 One keystream construction across all tag profiles

**Choice.** All four tag profiles use the AES-256-GCM keystream; a *t*-bit tag is
the leftmost *t* bits of the full GCM tag. The tagless profile is the same
keystream with no tag computed, realised with a counter-mode primitive started at
the counter value GCM uses for its first data block, with a 32-bit counter field.
A separate AES-CTR cipher code point is reserved and rejected.

**Secures.** One construction to implement, test and pin. Ciphertext bytes are
identical across the four profiles for the same key, nonce and plaintext, so a
vector at one tag length pins the others, and the counter-block rule of 1.7.5 is
satisfied structurally. Fixing the counter field at 32 bits keeps every
implementation's keystream identical to GCM's by definition, not merely for
inputs below some size.

**Basis.** NIST SP 800-38D §5.2.1.2 (truncated tags) and its definition of the
initial counter block and 32-bit incrementing function.

**Normative in.** §8.7.2, `ANG-23`, `ANG-25`, `ANG-32`, `ANG-33`, `CONF-5`.

#### 1.7.7 Short tags come with size caps, a mediator and a failure budget

**Choice.** Tag length is 0, 32, 64 or 96 bits, fixed per container. With the
32-bit tag an atom's ciphertext may not exceed 32 bytes. In every profile an atom
is at most 65,536 bytes and at least 4 bytes. A writer refuses to create a
container with a 32- or 64-bit tag unless the caller supplies, per call, an
explicit statement naming the component that counts failed verifications and the
threshold at which it rotates; where no such component exists, the 96-bit tag is
the only admissible profile. A reader counts failed tag verifications per
container and stops at 2²² (32-bit) or 2³² (64-bit). Tag comparison has no early
exit.

**Secures.** The forgery probability against a truncated GCM tag grows with
message length, and the published limits for short tags assume a controlling
protocol that counts failures and forces rekeying. The length cap puts the 32-bit
profile in the most favourable row of the standard's table by construction; the
attestation and the reader-side budget supply the failure counting that an
offline format otherwise lacks; and per-atom keys (1.7.3) make the per-key budget
a per-value budget. The size floor reflects that a value shorter than its own
identifier gains nothing from this mode. The specification records the residual
risk in numbers and records where the standard's guidance for short tags is not
met — for example, that guidance asks that no single message carry the meaning
and that plaintext not be guessable, and a single short, structured value is
both.

**Open point.** The 2³² figure for 64-bit tags is the row of SP 800-38D
Appendix C Table 2 for packets of at most 2¹⁵ bytes. An atom may be up to
65,536 bytes (2¹⁶), for which the applicable row is 2²⁹. The specification's
figure and the atom ceiling for the 64-bit profile need reconciling — either a
32,768-byte ceiling for that profile or a 2²⁹ budget; until they are, the
conservative reading is 2²⁹. The 32-bit figure is unaffected: its 32-byte cap
sits in Table 1's first row.

**Basis.** NIST SP 800-38D §5.2.1.2 and Appendix C (Tables 1 and 2); N. Ferguson,
"Authentication weaknesses in GCM"; RFC 3711 §4.1.1 (bound on keystream blocks
per IV, adapted as the general size ceiling).

**Normative in.** §8.8, §8.8.1, §8.8.2, `ANG-25`, `ANG-26`, `ANG-26a`,
`ANG-27`, `ANG-27b`.

#### 1.7.8 The tagless profile is refused by default, on both sides

**Choice.** A profile with no authentication tag exists for containers that are
themselves signed. A writer refuses to produce it unless it has mechanically
verified the preconditions it can check and has received a per-call statement
from the caller naming the container mechanism that supplies the rest; a
configuration default never satisfies this, and the conditions the writer cannot
observe are never reported as verified. A reader refuses to release any atom from
such a container unless it has first verified a signature over the container
header against an out-of-band trust anchor — before the container key is even
derived — and unless it has been explicitly configured to permit the profile for
that container type. No option bypasses either check. An implementation may claim
angstrom conformance without this profile, and a claim that includes it says so.

**Secures.** With no tag, nothing inside an atom detects modification, and the
order "verify, then decrypt" — which an AEAD enforces inside its own decrypt call
— becomes an application responsibility. The gate makes the external signature a
requirement with an error behind it rather than an assumption, puts the check
ahead of key derivation, and keeps the profile from being enabled by a default or
a single flag. In this profile the 16-byte header binding and the outer signature
are the only integrity mechanisms there are, and the specification says so.

**Normative in.** §8.8.3, `ANG-28`, `ANG-28b`, `ANG-28c`, `ANG-28d`, `ANG-35`.

#### 1.7.9 Identifiers are allocated sequentially, once, and never reused

**Choice.** Identifiers are allocated sequentially within a class; class indices
are dense. The identifier value zero is reserved. The split of an identifier into
class and counter is fixed for the life of a container and a class's range is
never extended. Counters are reserved durably ahead of use or the sealer fails
closed on restart (as in 1.2.8). Exhausting a class's range is an error; counters
never wrap. An identifier space belongs to exactly one key and one container.

**Secures.** The identifier is the nonce (1.7.4), so each of these is a
nonce-uniqueness rule. Because the layout never changes, no reader can resolve
an atom to the wrong key by holding an older copy of the header. Reserving zero
keeps the all-zero nonce out of use and, as a side effect, makes the
minimal-length check for string identifiers a single comparison. Sequential allocation also makes sealing
reproducible, so atoms can be pinned by vectors. The disclosure this entails is
recorded as an accepted limitation: sequential identifiers reveal ordering and
counts within a class, which on a live stream reveals write rate.

**Normative in.** §8.6, §8.6.1, §8.6.3, `ANG-14` … `ANG-19`, `KS-28`;
`DECISIONS D6`.

#### 1.7.10 Text encodings of atoms have exactly one spelling, and scans are bounded

**Choice.** In the string shapes, an identifier is written as a minimal-length
base-64 integer — a leading zero digit is rejected, as is any value out of range
— and the sealed body is unpadded base64 whose final character may carry no
stray bits and whose length must be one a real encoding can have. A reader scans
at most a fixed number of bytes for each delimiter and a bounded number for the
body, allocates nothing from an unterminated scan, and does not resume after a
rejection.

**Secures.** An atom embedded in a signed text container must have one
representation, because container signatures typically cover structure, not the
interior of string values: with optional padding or leading zeros there would be
several byte strings that decode to the same atom, each differently signed or
differently located. Canonical text encodings remove that. Bounded scans make
parsing cost independent of how much unterminated input an adversary supplies.

**Basis.** RFC 4648 §4 (base64 alphabet).

**Normative in.** §8.4, §8.5, `ANG-10` … `ANG-13`, `ANG-31`.

#### 1.7.11 Short-tag verification does not depend on optional platform features

**Choice.** A browser implementation does not rely on a platform's support for
tag lengths below 96 bits. It recovers plaintext with the counter-mode primitive,
recomputes the full tag, compares the leading bytes without early exit, and
releases nothing before that comparison succeeds. A platform's refusal of a
parameter is reported as an unsupported capability, never as an integrity
failure.

**Secures.** The same bytes verify the same way everywhere, and a capability gap
in one environment is not presented to an operator as evidence of tampering.

**Normative in.** §8.8, `ANG-34`.

#### 1.7.12 Format-preserving encryption is specified separately, fenced, and blocked

**Choice.** For fields that cannot grow at all, the specification describes a
"bare profile" using format-preserving encryption. It is not a mode. It requires
a resolvable companion header carrying policy, key identity and binding; it uses
FF1 only; it has a closed registry of domains and a hard minimum domain size; it
is subject to at least the same preconditions as the tagless angstrom profile;
and every description of it must name the exact standard document and revision.
The section is blocked from shipping pending a standards question, and no
validated-module claim is made for it.

**Secures.** Format-preserving encryption has no integrity at all: there is no
room for a tag, and modified ciphertext decrypts to different, valid-looking
plaintext. A sufficiently small domain cannot be protected this way at all, hence
the minimum size and the closed registry. Specifying the profile
deliberately, with its limits attached to its name, is preferred to leaving
deployments to adopt it informally; fencing it keeps it from being mistaken for
an equivalent of the authenticated modes.

**Basis.** NIST SP 800-38G (FF1).

**Normative in.** §11 (blocked), `BARE-1` … `BARE-43`; `DECISIONS D9`.

---

### 1.8 Conformance as a security mechanism

Several of the failures the choices above rule out are invisible to a
round-trip test: an implementation that is wrong consistently on both sides
agrees with itself. The conformance design exists to make such errors fail a
test.

The entries in this section describe what the specification requires of the
vector suite and of a conformance harness. They are not a description of what
the currently published suite demonstrates. That suite is incomplete and says so
in its own manifest: at the time of writing it contains four vectors, and the
remaining required vectors — including every overhead and header-size vector —
are enumerated as missing in `vectors/MANIFEST.json`. Of the sizes quoted in
this document, only the 49-byte policy encoding is pinned by a published vector.

#### 1.8.1 The vector suite is normative, self-contained and language-neutral

**Choice.** Where the suite and the prose disagree about bytes, the vector is
right. Vectors are strict JSON documents with a specified schema; each is a pure
function of its file — no clock, no ambient randomness, no filesystem, network or
environment — and the suite can be consumed without code from any
implementation. Every key and scalar in the suite is test-only and labelled so.

**Secures.** The definition of the format's observable behaviour is an artifact
that can be executed, not only read, and a new implementation in any language can
be checked against it without trusting — or reading — an existing one.

**Normative in.** §12.1, §12.4, `CONF-10` … `CONF-14`, `CONF-39`, `CONF-40`.

#### 1.8.2 Randomness is an explicit, counted input

**Choice.** A seal vector lists the random values the operation consumes, by name
and in order; there is no seed. A standard-mode seal in suite 0 consumes exactly
one: the 32-byte ephemeral scalar. An implementation that asks for more draws
than are listed, or fewer, fails the vector, and it must not fall back to a
system entropy source. The seam through which a test supplies these values is
explicit and separate from the ordinary sealing path, and an implementation must
not obtain it by altering a process-wide randomness source.

**Secures.** Sealing is byte-reproducible, so complete sealed objects can be
pinned. The draw count is itself an assertion: because every nonce is a counter
(1.2.2), an implementation that needs a second random value is generating
something randomly that the format defines deterministically. Keeping the test
seam explicit, and forbidding the use of a process-global source to reach it,
means production sealing always draws its one secret from the platform's
generator, the seam is safe under concurrency, and it does not depend on a global
that a platform's approved-mode random generator may bypass.

**Normative in.** §12.5.2, `CONF-16` … `CONF-19`, §3.9, `KS-13`, `KS-37`.

#### 1.8.3 Two differently built implementations of the key schedule must agree

**Choice.** A browser reader implements the RFC 9180 schedule directly over
platform ECDH and HMAC, with HKDF's extract and expand steps built on HMAC. On a
platform whose HPKE library does not accept a caller-supplied ephemeral key, the
sender implements encapsulation and the schedule directly so that the ephemeral
scalar is an explicit argument, while the recipient uses the library — and a
vector must show that the two reach the same object secret for a pinned scalar
and recipient key.

**Secures.** Every implementation of the schedule is checked against one built by
different means, and against the RFC's own published KEM values. The library
implementation sits on the recipient side, which is the side that parses
adversary-controlled input.

**Basis.** RFC 9180 §4, §4.1, §5.1, §5.3, Appendix A.3; RFC 5869.

**Normative in.** §3.5, §3.9, `KS-33`, `KS-34`, `KS-37`, `KS-38`;
`DECISIONS D2`. Demonstrated by [`spikes/hpke-crossimpl/`](spikes/hpke-crossimpl/).

#### 1.8.4 Vectors are chosen to discriminate

**Choice.** Where two constructions both round-trip, the suite pins the bytes
that distinguish them, and a vector may carry the bytes a known-wrong
construction would produce so that a match is reported as a named failure.
Required examples include: ciphertext for two adjacent atoms (1.7.5); exact
derived keys against a fixed recipient key (1.1.7); a map containing keys that
order differently under different deterministic orderings (1.4.1); three sealed
sections in one object with three distinct keys (1.2.3); a flipped sign bit in
the encapsulated key (1.1.9); and the constant standard-mode nonce (1.2.5).

**Secures.** A suite that contains no discriminating input is not evidence. Each
of these vectors exists because the corresponding error is silent without it.

**Normative in.** `ANG-22`, `CONF-21`, `CONF-24`, §3.4.1, §3.4.3, §6.3,
`SN-11d`; `DECISIONS D2`, `D5`, `D8`.

#### 1.8.5 Rejection is tested as carefully as acceptance

**Choice.** A reject vector applies exactly one mutation, named by field rather
than by byte offset, to a named base vector, and asserts the specific error, the
stage at which it is raised, and that no output is produced. Every reserved bit
has a vector showing it is refused rather than masked. Coverage of registered
values and reserved bits is derived from the implementation's own parser tables
at run time. A single-bit-flip sweep over one object per mode asserts that every
flip fails to parse, fails to open, or changes the derived keys, with any
exemption listed by field and bit together with its reason. Every registered
error token must be raised by some vector or behavioural assertion.

**Secures.** Fail-closed behaviour is verified bit by bit rather than assumed. A
mutation named by offset silently tests a different field after any layout
change; a structural name keeps testing what it says. Deriving coverage from the
parser catches a value added to the parser without a test, which a hand-kept list
cannot. An error token that nothing raises marks a rejection path that nothing
tests.

**Normative in.** §12.5.3, §12.8, §12.9, `CONF-22`, `CONF-23`, `CONF-33`,
`CONF-34`, `CONF-41`, `CONF-42`, `CONF-45`, `CONF-48`.

#### 1.8.6 Claims name their role, their evidence and their gaps

**Choice.** An implementation claims reader conformance, writer conformance or
both, by class, in a fixed string that includes a hash of the suite it was run
against. A reader-only implementation never describes itself simply as
conformant. Writer conformance requires a second implementation sealing from the
same pinned inputs and producing identical bytes across at least 100
configurations; vectors exported from an implementation are not evidence of that
implementation's writer conformance. Required vectors that do not yet exist are
enumerated in the manifest with the reason, skipped vectors are reported as
skipped, and no vector is marked provisional.

**Secures.** Reader vectors cannot detect a divergent encoder, so "passes the
reader suite" and "produces correct objects" are kept as separate claims. Tying a
claim to a suite hash makes it checkable. Declaring gaps in machine-readable form
keeps "the suite passes" from being read as "the implementation conforms" while
the suite is incomplete.

**Normative in.** §12.2, §12.6, §12.7, `CONF-1`, `CONF-2`, `CONF-6`, `CONF-15`,
`CONF-28`, `CONF-30`, `CONF-31`, `CONF-38`.

#### 1.8.7 Requirements no byte vector can pin are still enumerated and asserted

**Choice.** State machines, API contracts and operational rules — reserve-ahead
ordering, key reuse across containers, range growth, the short-tag attestation
gate, comparison timing, the absence of an accessor for the ephemeral scalar, the
closed set of export call sites — are listed in a closed register, each with the
harness assertion or review gate that checks it. Every numbered requirement maps
either to a vector or to an entry in that register. One such assertion counts
operations: sealing and opening a 1,000-frame collection must show exactly one
asymmetric operation, one key-service call and one policy decode.

**Secures.** A requirement with no test is discoverable as such. The nonce-safety
rules of 1.2.8 and 1.7.9 are behavioural and would otherwise sit outside
conformance entirely.

**Normative in.** §12.3, §12.10, `CONF-7`, `CONF-8`, `CONF-9`, `CONF-29`,
`CONF-37`, `CONF-44`.

#### 1.8.8 What cannot be reproduced is never presented as reproducible

**Choice.** A vector whose expected bytes cannot be reproduced deterministically
is never a seal vector. The one known case is the writer signature, whose signing
primitive mixes in randomness the caller cannot fix; signed objects are covered
by open and reject vectors and by round-trip and tamper tests. This is also why
the signature is a presence-flagged, optional field rather than a universal one:
were it mandatory, no object could be pinned by a seal vector.

**Secures.** The byte-exact part of the suite stays byte-exact, and the part that
cannot be is named and bounded rather than loosened.

**Normative in.** §10.1, `OF-38`, `CONF-43`.

#### 1.8.9 Every size in the specification is tied to a vector

**Choice.** The specification requires that no overhead figure be quoted unless
a vector produces exactly those bytes; that each absolute row of the overhead
table have a covering vector, checked in both directions; and that every byte
literal in the prose that is a claim about wire bytes be extracted from a vector
rather than typed by hand.

**Secures.** Once the suite is complete, examples and tables cannot drift from
the format, because they are generated from the same artifact that tests it.
Until then the specification's figures are derived from the layout and labelled
as such (see 2.7).

**Normative in.** §0.2, `OF-34`, `SN-42`, `ANG-30`, `CONF-20`, `CONF-35`,
`CONF-36`; `DECISIONS D7`.

---

### 1.9 Stated limits

The specification is explicit about what the design does *not* provide. These are
collected here because knowing the boundary of a guarantee is part of relying on
it.

- **Key commitment.** Export-only HPKE gives no key-commitment guarantee. The
  16-byte binding is the format's partial answer, and no claim is made beyond it
  (§3.1, §5.1).
- **The binding is not attribution.** It shows that a holder of the object secret
  wrote the header. Any entitled reader can rewrite a cleartext policy and
  produce a valid binding (§5.5; see 1.3.8).
- **The writer signature is not content attestation.** It covers the header only
  (`OF-28b`; see 1.6.4).
- **Distinguishable errors.** Reporting a binding failure separately from a
  decryption failure is a distinguisher, accepted for diagnosability (`PB-9`;
  `DECISIONS D1`).
- **Framing is not authenticated; content is.** A modified length field cannot
  produce accepted plaintext but can desynchronise a stream; recovery is the
  transport's concern (`SN-9`).
- **No replay, reorder or drop detection** beyond the counter carried in each
  frame, because frames open statelessly and out of order by design. A stateful
  reader should reject a repeated counter; a stateless one cannot (`SN-28`).
- **Frame-to-header association is the transport's.** A frame carries no
  collection identifier and no epoch; any epoch value an implementation exposes
  is local bookkeeping, not an authenticated property (§7.4.1, `SN-40`,
  `SN-41`).
- **Unterminated collections cannot detect truncation**, and must say so
  (`SN-19`, `SN-23`).
- **Angstrom's container binding is a confidentiality property.** A transplanted
  atom decrypts to noise; only a tag or an outer signature reports it (§8.7.4).
- **Short tags carry a quantified residual risk**, and one figure in that
  analysis is recorded as not yet settled (§8.8.2, §15).
- **Traffic analysis.** The encapsulated key is a fresh value per object and is
  not a correlator across objects, but object sizes and, in angstrom, class
  membership, counts and ordering are visible to an observer (§3.1, §8.6.3).
- **Timing in script engines.** Where a platform offers no constant-time
  comparison, the full-width, no-early-exit form is required and the residual is
  recorded rather than claimed away (`PB-8`).
- **FIPS 140 module validation.** The format is built from AES-256-GCM,
  HMAC-SHA256, HKDF, SHA-256, ECDH and ECDSA over P-256. Whether the HPKE
  labelled key schedule, as a composition, has an approved-mode path in a given
  FIPS 140-3 validated module is recorded as an open question, and the
  specification makes no claim about it (§3, §15). No FIPS validation claim is
  made for the reserved hybrid post-quantum suite or for the bare profile
  (`BARE-43`). Conformance vectors are unaffected: they pin bytes, and bytes do
  not depend on a module's validation status.
- **Policy evaluation is out of scope.** The format carries and authenticates a
  policy; it does not decide entitlement (`PB-34`, §12.10).

---

## 2. Format, size and efficiency choices

### 2.1 One header, one parser, one key schedule

Every mode uses the same header structure, the same key schedule, the same policy
encoding and the same binding. A single byte — the profile identifier — selects
the mode and every width that varies with it. Standard and nano share a payload
parser; angstrom shares everything except payload framing (§1, §2.4, §2.5, §7,
§8). A collection header is byte for byte the header a standard object carries
(`SN-2`). The practical effect is one body of parsing and cryptographic code to
review and test, regardless of how many shapes are in use.

### 2.2 Three payload shapes and a bundle

| shape | what travels | intended for |
|---|---|---|
| **standard** | header ‖ length ‖ ciphertext ‖ tag | a self-contained, self-delimiting object that survives being stored as an opaque blob |
| **nano** | one header, then *N* detached frames | streams and collections, where one key agreement should cover many payloads |
| **angstrom** | one container header, then atoms embedded in someone else's format | individual fields inside documents, messages and columnar files |
| **bundle** | a header with no payload | a shared scope from which references are resolved |

A standard object is self-delimiting because its length field says where it ends
(`OF-5`). A nano frame is never a standalone object, and an atom is never valid
without its container (`OF-7`, `OF-8`). A shape in which every frame carries its
own full header is not provided; that need is met by a standard object whose
locator and policy are references (§7.1, §9).

### 2.3 Amortisation: asymmetric work once, symmetric work per frame

A collection costs exactly one key encapsulation and one key-service exchange for
the whole stream, and none per frame. Per frame, an implementation performs one
AEAD operation — plus one more on the final frame — and no asymmetric operation,
key derivation, key-service call, I/O or policy decode (`SN-39`, `CONF-44`).
This is why frames carry no associated data and no per-frame policy (1.2.13), and
why the header is verified once (1.2.15).

In bytes, with header size `H`, standard framing overhead `F_s` and nano frame
overhead `F_n`, a collection of `N` frames saves `(N − 1)·H − N·(F_n − F_s)`
relative to `N` standard objects, independent of payload size (§7.7).

### 2.4 Independent widths, offered as a small closed set

Maximum frame length and maximum frame count are independent needs: a long
telemetry stream of small frames wants a wide counter and a narrow length; a
large single object wants the reverse. Coupling them would make one pay for the
other on every frame; offering them as free parameters would multiply the parse
matrix. The registry therefore contains exactly four nano profiles and two
standard profiles (§2.4.1):

| profile | mode | length field | transmitted counter | tag | framing overhead |
|---|---|---:|---:|---:|---:|
| `S1` | standard | 3 B | — | 12 B | 15 B |
| `S2` | standard | 8 B | — | 16 B | 24 B |
| `N1` | nano | 3 B | 3 B | 12 B | 18 B |
| `N2` | nano | 8 B | 3 B | 12 B | 23 B |
| `N3` | nano | 3 B | 8 B | 16 B | 27 B |
| `N4` | nano | 8 B | 8 B | 16 B | 32 B |

Framing overhead is independent of payload size, and a zero-length payload is
legal and round-trips with unchanged overhead (`SN-6`). The overhead column is
arithmetic from the widths in each row; the vectors that would pin these figures
are listed as missing in the published suite.

### 2.5 References and the bundle

An inline key-service locator costs roughly a byte per character on every
object, and an inline policy costs its full encoding on every object sharing that
policy. References move both into a shared artifact, the bundle, which is itself
an ordinary header with a payload-less profile — so it reuses the binding, the
optional sealing and the size limits already defined, with no second parser
(§9). A locator reference is a short opaque identifier whose integrity comes from
the bundle's signature; a section reference is a 32-byte content address whose
integrity comes from the address itself (1.3.11, 1.6.6). The specification
requires that a by-reference object's size always be quoted together with its
share of the bundle (§9.4.2).

### 2.6 A compact policy structure

The policy is a tree — namespace, then attribute, then values — with small
integer map keys and no string keys, so an authority or attribute name is written
once however many values sit beneath it (§6.1). The fully-qualified name form is
derived when needed and never stored (§6.2.3). The specification gives the
marginal costs structurally, which is the only form that is independent of the
particular strings chosen (§6.6):

| adding | bytes |
|---|---|
| a value under an existing attribute | `1 + len(value)` |
| an attribute (name, one value, rule) | `8 + len(name) + len(value)` |
| a namespace (with one attribute, one value) | `5 + len(namespace) + attribute bytes` |
| a ranked list of `n` values for a hierarchy attribute | `2 + Σ(1 + len(vᵢ))` |

For the specification's pinned example — one namespace, one attribute, one
value, rule all-of — the encoded policy is 49 bytes. The mandatory rule value
accounts for 2 of those bytes per attribute.

### 2.7 Sizes, as the specification derives them

The specification derives the following from its wire layout for a pinned
example input (suite 0; a 27-byte locator; an 8-byte key identifier; the 49-byte
policy above; a 10-byte plaintext) and requires each absolute figure to be pinned
by a vector (§9.4; 1.8.9). They are reproduced here for orientation, not as an
independent source. **These figures are derived, not pinned:** the vectors that
would pin them are listed as missing in the published suite, and of the inputs
only the 49-byte policy encoding is pinned by a published vector.

| configuration | header | total overhead |
|---|---:|---:|
| standard `S1`, inline locator, sealed policy | 159 B | 174 B |
| standard `S1`, inline locator, plaintext policy | 143 B | 158 B |
| standard `S1`, locator and policy by reference | 93 B | 108 B, plus a share of the bundle |
| nano `N1`, per frame after the header | — | 18 B |

Fixed costs inside every suite-0 header are the 33-byte encapsulated key and the
16-byte binding. A writer signature adds 67 bytes (signer by index) or 98 bytes (inline
signer key). Worked example from §9.4.3: 1,000 frames of 64 bytes under one `N1`
collection with a 93-byte header occupy 82,093 bytes, an amortised 18.093 bytes
of overhead per frame.

### 2.8 Angstrom's byte budget

Angstrom is built for values so small that a conventional envelope would exceed
the value several times over. Its choices follow from that (§8):

- **Four atom shapes** — narrow and wide, binary and string. Narrow uses one
  32-bit identifier that is both key/policy class selector and nonce; wide uses
  separate 32-bit class and counter fields for datasets that outgrow a single
  32-bit space. String shapes exist because large datasets have text fields too
  (`DECISIONS D4`).
- **No length field.** A binary container already knows the field's length; a
  string atom's length follows from its base64 body (`ANG-9`).
- **Sigils by context.** A two-byte marker helps locate atoms in text, where
  detection is a real problem, and is on by default there; binary containers
  already locate their fields by schema, so it is off by default (`ANG-8`,
  `ANG-8b`).
- **Variable-length text identifiers.** An identifier in a string atom is written
  as a base-64 *integer*, so small identifiers take one character; sequential
  allocation is what makes small identifiers common (§8.4.1; `DECISIONS D6`,
  `D7`).
- **Unpadded base64**, which saves bytes as well as giving one spelling (1.7.10).

Per-atom overhead for a 10-byte value, from §8.9, with identifiers in the
one-character range:

| shape | no tag | 32-bit tag | 64-bit tag | 96-bit tag |
|---|---:|---:|---:|---:|
| narrow binary, no sigil | 4 B | 8 B | 12 B | 16 B |
| wide binary, no sigil | 8 B | 12 B | 16 B | 20 B |
| narrow string, with sigil | 8 B | 13 B | 18 B | 24 B |
| wide string, with sigil | 10 B | 15 B | 20 B | 26 B |

Overhead is constant in the binary shapes. In the string shapes it grows with the
payload, because base64 expands by a third, so those figures hold at 10 bytes
only (§8.9.6). The specification states plainly that these are exact arithmetic
from the layout and not measurements of emitted bytes (§15), and none is yet
pinned by a vector (`ANG-30`). It also records the
conclusion the table forces: at a 10-byte value, staying within twice the
payload size with an authentication tag is possible only in the narrow binary
shape, which is the reason the tagless profile is defined at all (§8.9.6).

---

## 3. Extensibility

v13 is deliberately not extensible in place.

- **A new feature is a new version, with new magic bytes.** There is no
  forward-compatibility carrier; a v13 reader preserves nothing it does not
  understand (`OF-33`; 1.5.3). The three magic bytes encode a family value and a
  6-bit version, so a later version does not need a longer magic — but readers
  compare the whole value and never dispatch on the version sub-field (§1.1).
- **New algorithms arrive as suites.** The suite selector has eight values; a
  new KEM or hash is a new suite identifier and changes nothing outside the
  key-agreement section (§3.2; 1.1.4).
- **New shapes arrive as registered profiles.** Raising a counter ceiling, adding
  a tag length or a framing variant is a new profile identifier, never a
  relaxation of an existing one (§2.4.1, `SN-13`).
- **Reserved code points are refused today.** Several are held so that a later
  revision need not reshuffle the registries: a separate counter-mode cipher for
  atoms, opt-in permuted identifier allocation (reserved because enabling it
  would be a writer-side change only), time-bound policy keys, a segmented
  standard profile, and key splitting. Each is rejected by a v13 reader
  (§8.2, §8.6.2, §6.2.2, `OF-35`).
- **Application data has one extension point.** The metadata section is an
  application-defined map whose keys the format neither interprets nor rejects;
  it is bound like every other section (`PB-26b`).

---

## 4. Interoperability across platforms

The format is designed to be implementable with the cryptographic primitives that
general-purpose platforms — including browsers — expose natively.

- **Primitive set.** AES-256-GCM, HMAC-SHA256, SHA-256, and ECDH and ECDSA over
  P-256. Standard and nano use only 96- and 128-bit tags, which platform AEAD
  APIs provide directly, so no truncated-tag code is needed outside angstrom
  (§7.2).
- **HPKE without an HPKE library.** Where no HPKE implementation is available,
  the schedule is short enough to implement directly over ECDH and HMAC; the
  cross-implementation spike does so in 85 lines with no dependencies and
  reproduces a library implementation's outputs byte for byte (§3.9; 1.8.3).
- **HKDF from HMAC.** A one-call HKDF that does not return the intermediate
  pseudorandom key cannot implement the HPKE schedule, so extract and expand are
  built on HMAC (`KS-33`, `KS-34`).
- **Point compression is free on platforms that need decompression anyway.**
  Where a platform accepts only uncompressed points, the decompression code is
  required regardless of the wire format (§3.9).
- **A 96-bit nonce everywhere** keeps AES-GCM on its standard nonce path on every
  platform (§8.7).
- **One byte order, one integer encoding** (`OF-1`).
- **A reader need not ship an encoder.** Normalised form is checkable
  structurally over the decoded policy, so a read-only implementation does not
  need a deterministic CBOR encoder merely to validate (`PB-29`).
- **Requirements are written to be meetable everywhere.** Where a platform
  cannot offer a guarantee — constant-time comparison in a script engine,
  short-tag support in a platform AEAD — the specification gives a portable
  construction and records the residual instead of stating a rule that one
  platform cannot satisfy (`PB-8`, `ANG-34`).
- **Language-neutral vectors** (1.8.1) are the interoperability mechanism of
  record.

---

## 5. Deliberately left out

Each omission below is a decision recorded in the specification.

| left out | why | where |
|---|---|---|
| Multiple recipients; key splitting across authorities | Each agreement yields a different payload key, so recipients would need separate payload encryptions; reserved, rejected in this version | §3.8, `OF-35` |
| Pre-shared-key and sender-authenticated key agreement; symmetric key wrap | One key-establishment path, no selectable mode | `KS-19`, §2.3 |
| In-place rekeying or a key-update ratchet | Rotation is a fresh agreement | `SN-14` |
| Replay, reorder and drop detection | Frames open statelessly and out of order | `SN-28` |
| A per-frame collection identifier, epoch or key identifier | Every byte of the smallest frame is accounted for; association belongs to the transport | §7.4.1 |
| Per-frame policy | One policy binds one header; a change of policy is a new collection | §15 |
| A wire bit for terminated versus unterminated collections | The producer knows and the transport carries it; a bit would double the registry | §7.3.4, §15 |
| The payload inside the binding or the signature | Keeps header and payload independent; payload integrity is the AEAD tag's | `PB-31`, `OF-28b` |
| A second policy encoding | One live encoding, declared and never sniffed | §4.2 |
| Attribute strings beyond lowercase ASCII | One spelling per attribute without Unicode machinery; the cost is recorded | §6.2, §15 |
| Policy evaluation in the codec | The format authenticates policy; a decision point evaluates it | `PB-34` |
| Network resolution of references | Reads must work offline and must not be steerable | `OF-20` |
| The key-release service's wire protocol | Only the value that crosses the boundary is a format question | §3.8, §12.10 |
| A segmented standard profile for very large single payloads | No partial plaintext release; nano is the bounded-memory shape | `SN-10` |
| A separate counter-mode cipher for atoms | Reserved and rejected; one keystream construction | `ANG-23` |
| Permuted identifier allocation | Reserved and rejected; see section 7 | `DECISIONS D6` |
| The tagless angstrom profile as a default capability | Gated on both sides, claimed separately | `ANG-35` |
| Format-preserving encryption as a shipping mode | Specified but fenced and blocked | §11 |
| Any forward-compatibility carrier | A reader accepts only what it fully understands | `OF-33` |
| Performance targets in conformance | Conformance is about bytes and operation counts, not latency | §12.10 |

---

## 6. Relationship to earlier TDF binary formats

v13 is a merger of two earlier compact TDF formats: **nanoTDF** (version 12,
magic `L1L`) and **Binary TDF v1** (magic `L2L`). It reads and writes neither
(§1). This section records what v13 keeps from each, where it differs and why,
and what was measured when the two were compared.

Both earlier formats made reasonable choices for the constraints they were
designed under. nanoTDF was built to be as small as possible and to stream;
Binary TDF v1 was built to carry a richer, structured data model and large
objects. v13's constraint is to serve both sets of needs with one parser, and
most of the differences below follow from that rather than from anything being
wrong with either design. The cryptographic reasoning for v13's own choices is
in section 1 and is not repeated here.

### 6.1 What v13 keeps

**From nanoTDF**

- **The magic family and packed version.** `L1M` shares nanoTDF's family value
  and carries version 13 in the same packed field (§1.1).
- **A compact binary header with two configuration bytes.** v13's suite selector
  occupies the bit positions that held nanoTDF's curve selector, so the selector
  costs no new bytes (§2.3, §3.2).
- **The compressed 33-byte ephemeral P-256 point**, and with it per-object
  ephemeral key agreement over P-256 with AES-256-GCM for content.
- **A policy binding carried in the header next to the policy** — the concept of
  tying a policy to the object's key material is nanoTDF's, and v13 keeps the
  field in the same role (§5).
- **A policy that can travel encrypted or in the clear.** v13's sealed and
  plaintext dispositions are the same choice (§4).
- **Collection mode.** One key agreement and one header for a whole stream, then
  symmetric work only per frame, is nanoTDF's design. v13's `N1` profile keeps
  its frame at the same 18 bytes of overhead: a 3-byte length, a 3-byte counter
  and a 12-byte tag (§7).
- **A key-service locator with a key identifier** in the header (§2.6).

**From Binary TDF v1**

- **The policy data model and its encoding.** A deterministic CBOR policy with
  integer keys, normalised into namespace → attribute → values, is Binary TDF
  v1's design, and it is the basis of v13's policy structure (§6.1).
- **Metadata and key access as distinct, optional, CBOR-encoded sections**
  alongside the policy (§4).
- **Large objects.** The 8-byte length field that lifts the object-size ceiling,
  and the 128-bit tag, are available in v13 as profiles (`S2`, `N2`–`N4`).
- **Self-delimiting objects** whose own length fields say where they end.

**From the TDF data model both share**

- Attribute names in the OpenTDF `https://<namespace>/attr/<name>/value/<value>`
  form, derived from the policy tree (§6.2.3).
- The attribute rule values — all-of, any-of, hierarchy — with the same numbering
  the platform uses (§6.1.1).
- The key-release model: an object names a key authority, and a reader without
  the recipient key obtains the object's secret from that authority (§3.8).

### 6.2 Where v13 differs

| aspect | earlier approach | v13 | reason |
|---|---|---|---|
| Format identity | nanoTDF `L1L`; Binary TDF v1 `L2L` | `L1M`, matched on all three bytes | One format and one parser. Objects in the earlier formats are recognised and declined rather than parsed (§1.1, §1.2). |
| Key establishment | Each format specifies its own key agreement and derivation or wrap around P-256 ECDH | HPKE (RFC 9180), base mode, export-only | A published construction can be reviewed against its own specification and checked against externally published test values, and it leaves fewer format-specific constructions to maintain (1.1.1). |
| Ephemeral public key | nanoTDF: 33 B compressed. Binary TDF v1: 65 B uncompressed | 33 B on the wire, expanded to 65 B before it enters the KEM | Size. The compressed form is kept; the standard KEM still sees the encoding it expects (1.1.7). |
| Policy encoding | nanoTDF: the OpenTDF policy JSON document, carried as is. Binary TDF v1: deterministic CBOR with integer keys | Deterministic CBOR (RFC 8949 §4.2.1), integer keys, with the attribute rule carried inline | Size per attribute (6.3), and one encoding for every mode (1.4.1). JSON was the natural choice for interchange with the rest of the platform; at per-cell and per-frame scale its size dominates. |
| Policy binding | nanoTDF: an 8-byte binding field, using a different construction from v13's | A 16-byte keyed MAC under a dedicated key, covering the header prefix as well as the sections | One construction and one length in every mode, with the fields that steer a reader inside it (1.3). |
| Payload nonce | nanoTDF: a 3-byte IV field with each payload. Binary TDF v1: a 12-byte nonce with each object | A counter-derived nonce with an explicit ceiling; nothing transmitted in standard mode, a 3- or 8-byte counter per nano frame | One construction across all modes, and no nonce bytes at all for a single-payload object (1.2.2, 1.2.5). |
| Tag length | nanoTDF: selected by a cipher field in the payload-configuration byte. Binary TDF v1: 128 bits | Fixed by the profile identifier, which is the whole byte | Mode, widths and tag length are registered together as one value (1.2.10). |
| Length fields | nanoTDF: a 3-byte payload length. Binary TDF v1: three length fields totalling 16 B, including an 8-byte ciphertext length | 3 or 8 bytes, by profile | Small objects and large objects are both served, and neither pays for the other (2.4). |
| Header field order | nanoTDF places the key-service locator ahead of the configuration bytes | Fixed-width preamble first | A reader learns suite and profile from a constant-size read (1.5.1). |
| Streaming | nanoTDF: collection mode. Binary TDF v1: not provided in the measured version; planned for a later one | Nano mode: four profiles, with wider counter and length options and an end-of-stream flag | Keeps the 18-byte frame and extends the model to longer streams, larger frames and truncation detection (1.2.12, 2.4). |
| Per-value encryption inside another format | Outside the scope of both | Angstrom | New scope: fields of a few bytes inside documents, messages and columnar files (1.7, 2.8). |
| Algorithm agility | nanoTDF: separate curve and cipher selector fields | A 3-bit HPKE suite selector and a one-byte profile registry | Agility by registering whole suites and whole profiles (1.1.4, 1.5.3). |
| Binding variants | nanoTDF's binding configuration can select an ECDSA form of the policy binding | One binding construction; a separate, optional writer signature over the header | Fewer combinations to implement and test; attribution is a distinct mechanism (1.3.2, 1.6.1). |
| Key access and assertions | Binary TDF v1: structured key-access objects, more than one per object, and signed assertions | One key authority per object; key-access entries are alternative paths to it; one header signature | This version of v13 keeps the feature scope small. In the measurement below, the key-access section was 220 of Binary TDF v1's 275 bytes of overhead (2.5, section 5). |
| Extensibility | Binary TDF v1: decoders preserve metadata keys they do not recognise, for forward compatibility | No carrier for unknown data; a new feature is a new version with new magic bytes | A single-mode decoder that accepts only what it understands (section 3). |
| Conformance | Each format is defined by its prose specification and its implementation's own tests | A language-neutral vector suite that is normative over the prose | Lets a new implementation be checked without reference to an existing one (1.8.1). |

### 6.3 Measured sizes

The figures in this subsection are **measurements from a research harness, taken
on 2026-07-30**. They are not vector-pinned figures and are not part of the
conformance suite. The harness minted real objects with one Go implementation of
each earlier format and read the byte counts; nothing was modelled or estimated.

Conditions, which apply to every number below unless stated:

- P-256 and AES-256-GCM in both formats; the object key wrapped directly to a
  recipient EC key, with no key-service round trip.
- The same 27-character key-service URL and the same 2-character key identifier
  in both.
- The same logical policy, expressed the way each format natively carries it:
  OpenTDF policy JSON for nanoTDF, deterministic CBOR for Binary TDF v1.
- The minimum viable object in each format: one key-access entry, no assertions,
  no application metadata.
- A single run. Sizes depend only on structure and string lengths, not on key
  material, so there is no variance to report.
- Binary TDF v1 was measured at a pre-1.0 draft, and the nanoTDF figures come
  from one implementation of that format. Other versions or implementations may
  differ, and a different policy document shape would move the nanoTDF figures.

**Fixed overhead, one attribute.** Overhead was constant in both formats across
nine payload sizes from 11 bytes to 1 MiB:

| | overhead per object |
|---|---:|
| nanoTDF | 209 B |
| Binary TDF v1 | 275 B |
| difference | 66 B |

Neither format has a per-block or per-chunk cost. At 1 MiB both are about 0.02%
overhead; the difference matters only for small objects. For an 11-byte value the
objects were 220 and 286 bytes.

**Policy size, and where the comparison reverses.** With a 64-byte payload and
synthetic attribute names of uniform length:

| attributes | nanoTDF policy (JSON) | Binary TDF v1 policy (CBOR) | nanoTDF object | Binary TDF v1 object | difference |
|---:|---:|---:|---:|---:|---:|
| 1 | 102 B | 38 B | 268 B | 334 B | +66 B |
| 2 | 163 B | 59 B | 329 B | 355 B | +26 B |
| 3 | 224 B | 80 B | 390 B | 376 B | −14 B |
| 4 | 285 B | 101 B | 451 B | 397 B | −54 B |
| 8 | 529 B | 185 B | 695 B | 481 B | −214 B |

The JSON policy grew by about 61 bytes per attribute and the CBOR policy by about
21. nanoTDF was the smaller object at one and two attributes; Binary TDF v1 was
smaller from three attributes upward. This is the measurement behind v13's use of
a CBOR policy tree in every mode.

**Where the 66 bytes were.** For the one-attribute, 64-byte-payload object, the
largest identifiable contributions were:

| contribution | nanoTDF | Binary TDF v1 | difference |
|---|---:|---:|---:|
| ephemeral public key encoding | 33 B | 65 B | 32 B |
| nonce and tag carried with the ciphertext | 3 B + 12 B | 12 B + 16 B | 13 B |

Length fields were the third contribution: nanoTDF carries a 3-byte payload
length, and Binary TDF v1 carries three length fields totalling 16 bytes. The
nonce, tag and length widths are deliberate choices in Binary TDF v1 — the 8-byte
ciphertext length is what allows objects larger than about 16 MB. v13 takes the
compressed key encoding in every profile and offers both sets of widths as
profiles.

**Streaming.** In nanoTDF's collection mode, with 64-byte frames, the stream
header was 191 bytes, sent once, and each frame was 82 bytes — 18 bytes of
overhead per frame.

| 64-byte frames | nanoTDF collection | nanoTDF, one object per frame | Binary TDF v1, one object per frame |
|---:|---:|---:|---:|
| 1 | 273 B | 273 B | 339 B |
| 10 | 1,011 B | 2,730 B | 3,390 B |
| 100 | 8,391 B | 27,300 B | 33,900 B |
| 1,000 | 82,191 B | 273,000 B | 339,000 B |

The measured version of Binary TDF v1 had no streaming mode. This is the
measurement behind v13 keeping the collection model and its 18-byte frame.

**Other observations from the same run.** Encrypting the policy in nanoTDF cost
12 bytes (273 against 261 for the 64-byte, one-attribute object). In both formats
the object grew by about one byte per character of the key-service URL, which is
the measurement behind v13's reference locators (2.5).

**How these relate to v13's own figures.** They are not directly comparable, and
the specification says so. v13's figures (2.7) are derived from its layout for a
different pinned input — a different locator spelling, an 8-byte key identifier,
a 16-byte binding, a policy that carries its rule — and are not yet pinned by
vectors, whereas the figures above are measurements of emitted bytes under the
conditions listed. What can be said is structural: v13 keeps the 33-byte key
encoding, the CBOR policy's growth rate, and the 18-byte frame, which are the
three properties these measurements identified as deciding size.

### 6.4 Why a new format rather than a new version of either

- **Neither format is a superset of the other.** nanoTDF has the smallest frame
  and the streaming model; Binary TDF v1 has the structured policy, the optional
  sections and large objects. Bringing either one up to the union means changing
  its header layout, its policy encoding and its key derivation — as large a
  change to the wire as a new format, without the benefit of a clean parser.
- **The parts that change are the parts every reader parses.** The magic, the
  key-derivation context, the binding construction and the policy encoding all
  differ in v13. A reader compatible with an earlier format would carry two of
  each, selected by a header field, and one conformance claim would have to cover
  both paths. A single path is simpler to review, to test and to state a claim
  about (section 3).
- **An in-place evolution was considered.** A higher version number in the same
  family, with readers changing behaviour above a version floor, was considered
  and not taken, for the reason above: v13 has no version-dependent behaviour at
  all, and readers do not dispatch on the version field (§1.1).
- **Existing objects are unaffected.** Objects in the earlier formats remain
  readable by the software that wrote them; a v13 reader recognises both earlier
  magics, reports them as protected but unsupported, and never treats them as
  plaintext (§1.2).
- **A merger should belong to neither side.** A format that was a version bump of
  one predecessor would treat the other as the thing being absorbed. A new
  identifier, a published specification and a language-neutral vector suite give
  both lines of work the same starting point and let anyone implement the result
  without access to an existing implementation.

---

## 7. Choices considered and not taken

These alternatives were weighed on their merits. Each is a reasonable design in
other circumstances; the notes say why it did not fit this format's constraints.

**Binding the policy through key derivation.** Placing the policy bytes in the
HPKE `info` input makes a substituted policy derive a different key: no tag to
carry, nothing to forge. It was not taken because it makes a policy immutable
without re-encrypting the payload, and because every kind of failure — wrong key,
changed policy, an encoding difference — becomes the same undiagnosable
decryption failure. A keyed MAC keeps reclassification a header rewrite and keeps
errors distinguishable (§3.3.1; `DECISIONS D1`; the option is exercised in
[`spikes/hpke-keywrap/`](spikes/hpke-keywrap/)).

**Folding the header into key derivation, or into per-frame associated data.**
Both would cover header steering fields. The first is excluded by the rule that
nothing object-specific enters `info` (and would make correcting a locator
require re-encryption); the second would require every frame to carry or
re-reference the header and add per-frame authentication work proportional to
the header. Extending the binding's input covers the same fields at zero bytes
(§5.2.1, §7.4).

**Moving the locator inside a mandatory key-access section.** This would have
covered the locator under a narrower binding input, at the cost of extra framing
on every object and of making a reader walk a section list before knowing which
authority to ask (§5.2.1).

**A binding length that varies by profile.** Shorter in the smallest profiles,
longer elsewhere. Not taken: one length in every mode leaves no selector and
nothing to downgrade (§5.1).

**A general-purpose CBOR security envelope (COSE).** The format takes several
disciplines from COSE and related work — authenticate the delimited bytes as
received, put a context string first in every derivation, pin the deterministic
encoding by section number, reject what is not understood — but does not use the
envelope structures themselves. A general envelope carries per-message structure
that this format's byte budget cannot afford at the per-frame and per-value
scale. Published compact profiles of that work make the same trade for the same
reason (RFC 9052 §3; RFC 8613).

**HPKE's own AEAD layer.** Using `Seal`/`Open` would fix the tag at 16 bytes
everywhere and would bring a requirement to discard the context on message loss,
which is incompatible with frames that open independently and out of order
(§3; RFC 9180 §9.7.1).

**A nonce formed by XORing a derived base value with the counter.** This is
HPKE's own nonce construction. It was not taken for three reasons: it is not
literally a counter in the invocation field, which the deterministic construction
of SP 800-38D is most plainly read to require; its benefit — hiding sequence
numbers — is unavailable when the counter is transmitted, since XORing two
transmitted values reveals their relative order regardless; and it is one more
derived value every implementation must reproduce exactly (§3.7.2, §7.3.2).

**Random nonces, with or without a per-frame reuse guard.** A random nonce field
costs more bytes per frame than a counter and gives a probabilistic uniqueness
guarantee where a counter gives an exact one (1.2.2).

**Length-prefixed derivation context for every label.** Adopted only where there
is a variable-length context to delimit. For context-free labels in a closed,
prefix-free registry it would add bytes to every derivation without removing any
ambiguity (§3.6.1).

**A generation counter to allow re-sealing a sealed section.** This would restore
in-place rewriting of sealed policies at zero wire bytes, but it reopens the
closed label registry; carrying the policy in the clear or by reference is
already available for policies that must change (§4.4.1).

**A truncated (16-byte) content address for references.** Saves 16 bytes per
referencing object and keeps second-preimage resistance at 2¹²⁸, but reduces
collision resistance to 2⁶⁴ (§9.2).

**A content address for the locator reference.** A content address fixes a value;
the risk with a locator is who chose the value, which only a signature on the
bundle addresses (§9.2).

**A distinct magic for bundles.** It would turn the format probe into a multi-way
comparison and duplicate the header parser for an artifact made entirely of
existing sections (§9.3, recorded as `DEV-2`).

**A flat list of fully-qualified attribute names.** Slightly smaller for a single
value, larger as soon as two values share an attribute; the tree is pure
compression (§6.1).

**Case-insensitive or Unicode-normalised attribute strings.** Either requires
folding or normalisation tables in every decoder in every language, on the trust
path. A closed lowercase ASCII set gets one spelling per attribute without them
(§6.2).

**Other deterministic orderings and CBOR compaction features.** Length-first key
ordering is a legitimate deterministic encoding but a different one; the format
picks one and names it. Deterministic profiles that mandate Unicode normalisation
were not adopted for the reason above. String-reference and packed
representations are tag-based and are excluded with all other tags (§6.3,
§6.3.1; `DECISIONS D8`).

**Keyed-permutation allocation of atom identifiers.** Intended to hide class,
count and ordering. The class-selecting prefix has to stay readable for a reader
to choose a key, so a permutation could only ever act within a class, where it
hides ordering from an observer who already holds the container and can read
positions directly. It also defeats variable-length text identifiers — the
narrow string prefix grows from 4 to 6 bytes — and would oblige every
implementation to carry a byte-exact keyed permutation and its vectors. A header
bit is reserved for it and rejected (§8.6; `DECISIONS D6`).

**Spreading class ranges apart to leave room for growth.** Useful only if a range
may later be extended in place, which is forbidden for nonce-safety reasons; and
it makes every identifier outside the first class long in text form (§8.6).

**Per-atom tag length.** Not taken: the weakest atom would set the level for the
whole container (`DECISIONS D4`).

**Other ciphers for short-tag or tagless atoms.** Truncated AES-GCM was chosen
because it is available from standard platform APIs on every target, and because
one keystream then serves every tag profile. A separate counter-mode cipher is
reserved rather than adopted (§8.7.2, §8.8).

**Padded base64 for atom bodies.** Optional padding is a second spelling and
costs bytes on the mode that exists to save them (§8.4.2).

**Covering the payload with the writer signature.** It would have to follow the
payload, leaving the header and becoming unavailable to header-only inspection
and to streamed collections (`OF-28b`).

**A mandatory writer signature on every object.** Signatures cannot be
byte-reproduced, so this would remove byte-exact seal vectors from the entire
format (§10.1; 1.8.8).

**Other key-encapsulation mechanisms in this version.** P-256 is the curve of
the mandatory suite. A post-quantum or hybrid KEM has an encapsulation on the order of a kilobyte — several times the
size of an entire header — and is not yet reachable from every target platform's
native cryptography. The suite selector exists so that these can be adopted later
as suites without a format change (§3.2.2; `DECISIONS D3`).

**FF3-1 for format-preserving encryption.** The bare profile is FF1 only
(`DECISIONS D9`).

---

## 8. References

Standards and publications cited above. Section numbers are given at the point of
use.

- NIST SP 800-38A — *Recommendation for Block Cipher Modes of Operation: Methods
  and Techniques* (counter mode).
- NIST SP 800-38D — *Recommendation for Block Cipher Modes of Operation:
  Galois/Counter Mode (GCM) and GMAC*.
- NIST SP 800-38G — *Recommendation for Block Cipher Modes of Operation: Methods
  for Format-Preserving Encryption*.
- RFC 2104 — *HMAC: Keyed-Hashing for Message Authentication*.
- RFC 3629 — *UTF-8, a transformation format of ISO 10646*.
- RFC 3711 — *The Secure Real-time Transport Protocol (SRTP)*.
- RFC 4648 — *The Base16, Base32, and Base64 Data Encodings*.
- RFC 5116 — *An Interface and Algorithms for Authenticated Encryption*.
- RFC 5869 — *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*.
- RFC 8392 — *CBOR Web Token (CWT)*.
- RFC 8613 — *Object Security for Constrained RESTful Environments (OSCORE)*.
- RFC 8949 — *Concise Binary Object Representation (CBOR)*.
- RFC 9052 — *CBOR Object Signing and Encryption (COSE): Structures and Process*.
- RFC 9180 — *Hybrid Public Key Encryption*.
- RFC 9459 — *CBOR Object Signing and Encryption (COSE): AES-CTR and AES-CBC*.
- SEC 1 — *Elliptic Curve Cryptography*, Standards for Efficient Cryptography
  Group (point encodings).
- N. Ferguson, "Authentication weaknesses in GCM", public comment to NIST, 2005.
- A. Joux, "Authentication Failures in NIST version of GCM", public comment to
  NIST, 2006.
