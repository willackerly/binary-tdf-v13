# Spike — HPKE export-only key agreement with a compressed encapsulation

A small runnable program that checks the properties Binary TDF v13's key
agreement relies on (SPEC-v13.md §3). It is illustrative and non-normative; the
specification and its conformance vectors govern.

```
GOTOOLCHAIN=go1.26.0 go run .
```

Requires Go 1.26 or later (the program uses the standard library's
`crypto/hpke`). `OUTPUT.txt` is a captured run. The printed subkeys differ on
every run, because a fresh ephemeral key pair is generated each time; the four
checks at the bottom of the output are what is stable.

## What it checks

| property | result |
|---|---|
| RFC 9180 base mode, export-only (`aead_id 0xFFFF`), DHKEM(P-256, HKDF-SHA256) is available from the standard library | yes |
| the 65-byte encapsulation `enc` compresses to 33 bytes and decompresses to exactly the original bytes | yes — 32 bytes saved per object |
| sender and recipient export identical subkeys | yes |
| subkeys exported under different labels are mutually distinct | yes |
| changing the HPKE `info` input changes the exported key | yes |

## How to read the results

**Compression is a framing-layer operation.** The program compresses the point
after HPKE returns `enc` and decompresses it before handing it back to HPKE, so
HPKE itself only ever sees the 65-byte uncompressed SEC1 encoding. The key
encapsulation mechanism is used exactly as RFC 9180 defines it, which is what
keeps RFC 9180's published test vectors applicable. This is the arrangement
SPEC-v13.md §3.4.1 makes normative.

**One agreement, several single-purpose keys.** Each exported subkey is
requested under its own label, and the program asserts they differ. This is the
mechanism behind the specification's rule that no key serves two purposes
(SPEC-v13.md §3.6).

**`info` is a key-derivation input.** The last check shows that two parties who
disagree about `info` derive unrelated keys. The specification relies on this for
the suite selector, which is reconstructed into `info` by the reader, so that a
modified selector yields a useless key rather than a weaker one (SPEC-v13.md
§3.2.3).

The same check also demonstrates an option the specification considered and did
not take: placing the policy bytes in `info`, so that a substituted policy
derives a different key. The program's `info` contains a stand-in for policy
bytes for exactly that purpose. It works, at zero wire bytes — and it makes the
policy impossible to change without re-encrypting the payload, and makes every
failure indistinguishable from every other. v13 instead keeps `info` constant
per suite and authenticates the policy with a keyed MAC under its own exported
key (SPEC-v13.md §3.3.1 and §5; DECISIONS.md D1). The `info` string and the
last output line of this program therefore illustrate the alternative, not the
construction v13 specifies.

## What it does not check

- Agreement between two differently-built implementations of the schedule. That
  is `../hpke-crossimpl/`.
- Point validation on decompression. The `decompress` function here is the
  minimum needed for the round trip; the mandatory checks a reader performs on a
  received encapsulation are listed in SPEC-v13.md §3.4.2.
- Any statement about cryptographic-module validation status.
