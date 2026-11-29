# design/

Non-normative material that explains and illustrates the Binary TDF v13
specification. Nothing in this directory defines the format:
[`SPEC-v13.md`](../SPEC-v13.md), [`DECISIONS.md`](../DECISIONS.md) and the
vectors in [`vectors/`](../vectors/) do, and they govern wherever anything here
differs.

| path | what it is |
|---|---|
| [`USAGE-GUIDE.md`](USAGE-GUIDE.md) | Profile-selection doctrine (`A56` — least-restrictive first), exact wire caps & limitations across Standard, Nano, and Angstrom, operational gotchas (`ANG-24`, `ANG-26a`, `ANG-5d`, `SN-13`/`SN-23`, `PB-20`, `OF-30`), and the stateless vs. stateful writer boundary. |
| [`DESIGN-RATIONALE.md`](DESIGN-RATIONALE.md) | The reasoning behind v13's design choices: what each choice is, the property it secures or the class of failure it rules out, the public standard it rests on, and where it is normative. Also covers size and efficiency trade-offs, extensibility, cross-platform interoperability, what was deliberately left out, how v13 relates to the earlier nanoTDF and Binary TDF v1 formats (what it keeps, where it differs, and measured sizes), and alternatives considered and not taken. |
| [`README-INVENTORY.md`](README-INVENTORY.md) | Working draft. An inventory of the concepts, size and capacity tables, and figures a new reader needs, gathered ahead of a restructure of the top-level README. Includes one open design question on angstrom-64. |
| [`spikes/hpke-keywrap/`](spikes/hpke-keywrap/) | Runnable check of the HPKE export-only key agreement: the encapsulated key compresses from 65 to 33 bytes and back exactly, sender and recipient derive identical subkeys, and separately labelled subkeys are distinct. Cited by SPEC-v13.md §3. |
| [`spikes/hpke-crossimpl/`](spikes/hpke-crossimpl/) | Runnable check that a recipient written directly from RFC 9180 over WebCrypto primitives reproduces, byte for byte, the subkeys exported by a library sender. Cited by SPEC-v13.md §3 and §3.9. |
| [`spikes/angstrom-counterblock/`](spikes/angstrom-counterblock/) | Runnable demonstration of why the atom identifier occupies the high-order bits of the counter block. Cited by SPEC-v13.md §8.7.1. |

## Running the spikes

Each spike directory has its own README with the exact command and a captured
`OUTPUT.txt`. In brief:

| spike | needs | command |
|---|---|---|
| `hpke-keywrap` | Go 1.26+ | `go run .` |
| `hpke-crossimpl` | Go 1.26+, Node.js with WebCrypto | `go run . > hpke-vector.json && node hpke-recipient.mjs hpke-vector.json` |
| `angstrom-counterblock` | Go 1.25+ | `go run .` |

The spikes use only standard-library and platform cryptography and have no
third-party dependencies. All key material in them is generated for the
demonstration, or — in `hpke-crossimpl/hpke-vector.json` — is a throwaway test
value, and protects nothing.

The spikes illustrate individual properties. They are not conformance tests and
passing them says nothing about conformance; the vector suite is the measure of
that.
