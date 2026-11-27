# Spike — counter-block placement for consecutively numbered atoms

A small runnable demonstration of why Binary TDF v13 fixes the layout of the
counter block for angstrom atoms (SPEC-v13.md §8.7.1, requirement ANG-21;
DECISIONS.md D5). It is illustrative and non-normative.

```
GOTOOLCHAIN=go1.25.0 go run .
```

Requires Go 1.25 or later; standard library only. `OUTPUT.txt` is a captured
run. The program is deterministic, so a fresh run reproduces it exactly.

## Setup

Two adjacent atoms, identifiers 7 and 8, 36 bytes each, are encrypted under one
key with AES in counter mode, using two different ways of forming the initial
counter block from the atom identifier. The program then attempts to recover the
XOR of the two plaintexts using the two ciphertexts only.

| counter-block construction | XOR of plaintexts recoverable from ciphertext alone |
|---|---|
| identifier zero-extended into the **low-order** bits | **yes** |
| `identifier ‖ block_index`, identifier in the **high-order** bits | no |

```
low-order   counter(atom 7) = 00000000000000000000000000000007
            counter(atom 8) = 00000000000000000000000000000008
            recovered: true

high-order  counter(atom 7) = 00000007000000000000000000000000
            counter(atom 8) = 00000008000000000000000000000000
            recovered: false
```

## Why the placement matters

Counter mode generates keystream by encrypting successive counter-block values.
If the identifier occupies the low-order bits, atom *V* consumes counter values
*V*, *V+1*, *V+2*, … and atom *V+1* starts at *V+1* — the value atom *V* used
for its second block. Any atom longer than one 16-byte block then shares
keystream with its successor, and XORing the two ciphertexts cancels the
keystream and leaves the XOR of the plaintexts.

Three things make this worth a normative rule rather than a recommendation:

1. **It is systematic.** Identifiers are allocated consecutively, so with
   low-order placement the overlap occurs between every pair of neighbouring
   atoms longer than one block.
2. **An authentication tag does not reveal it, and the zero-authentication
   profile has none.** Keystream overlap is a confidentiality failure; nothing in
   the ciphertext signals it.
3. **Atoms are short, structured fields.** When either plaintext is guessable,
   the XOR of two plaintexts yields the other one directly.

With the identifier in the high-order bits and the block index in the low-order
bits, each atom has its own counter range and the ranges cannot meet: the
distance between the ranges of adjacent identifiers is 2⁹⁶ blocks.

## Relation to what v13 runs

v13 encrypts atoms with the AES-GCM counter construction, which forms its
initial counter block from the 96-bit nonce and increments only the low 32
bits. With the atom identifier at the top of the nonce (ANG-20), the correct
placement follows structurally (SPEC-v13.md §8.7.2). Plain counter mode per NIST
SP 800-38A, by contrast, takes the whole counter block from the caller and
leaves non-repetition to the caller. The rule is stated explicitly so that any
implementation that assembles a counter block by hand — including the
counter-mode primitive used to realise the zero-authentication keystream — has
exactly one conforming way to do it.

## Consequence for conformance testing

Both constructions round-trip perfectly: an implementation that encrypts and
decrypts with the same counter layout always recovers its own plaintext. A
round-trip test therefore cannot distinguish them. The specification requires a
vector that pins the ciphertext bytes of two **adjacent** atoms (ANG-22), which
is the only artifact that does.
