package main

// MUST-SPEC #1, demonstrated rather than asserted.
//
// angstrom atoms are numbered consecutively within a key. The counter block for
// AES-CTR must place the ATOM VALUE in the HIGH bits and the block index in the
// LOW bits. The naive reading — zero-extend the atom value into the counter —
// makes every atom longer than one AES block overlap its successor's keystream.
//
// This program encrypts two adjacent atoms both ways and tries to recover the
// XOR of their plaintexts from ciphertext alone.

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
)

func ctrEncrypt(key, counterBlock, pt []byte) []byte {
	block, _ := aes.NewCipher(key)
	out := make([]byte, len(pt))
	cipher.NewCTR(block, counterBlock).XORKeyStream(out, pt)
	return out
}

// WRONG: atom value zero-extended into the low bits of the counter block.
func naiveCounter(atom uint64) []byte {
	cb := make([]byte, 16)
	binary.BigEndian.PutUint64(cb[8:], atom)
	return cb
}

// CORRECT: atom value in the HIGH bits, block index counts in the LOW bits.
// Atom V owns blocks V*2^96 .. so the gap to V+1 is 2^96 blocks.
func correctCounter(atom uint64) []byte {
	cb := make([]byte, 16)
	binary.BigEndian.PutUint32(cb[0:], uint32(atom)) // value in the top 32 bits
	return cb
}

func xor(a, b []byte) []byte {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	o := make([]byte, n)
	for i := 0; i < n; i++ {
		o[i] = a[i] ^ b[i]
	}
	return o
}

func main() {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	// Two adjacent atoms, each longer than one 16-byte AES block.
	p1 := []byte("atom seven sample text: lorem ipsum!")
	p2 := []byte("atom eight sample text: dolor sit am")
	fmt.Printf("atom 7 plaintext: %q  (%d B, %d AES blocks)\n", p1, len(p1), (len(p1)+15)/16)
	fmt.Printf("atom 8 plaintext: %q  (%d B)\n\n", p2, len(p2))

	for _, mode := range []struct {
		name string
		ctr  func(uint64) []byte
	}{
		{"NAIVE  (value in LOW bits)", naiveCounter},
		{"CORRECT(value in HIGH bits)", correctCounter},
	} {
		c1 := ctrEncrypt(key, mode.ctr(7), p1)
		c2 := ctrEncrypt(key, mode.ctr(8), p2)

		// Attacker holds c1 and c2 only. Atom 8's keystream starts one block
		// into atom 7's under the naive scheme, so shift and XOR.
		got := xor(c1[16:], c2[:len(c2)-16])
		want := xor(p1[16:], p2[:len(p2)-16])

		recovered := string(got) == string(want)
		fmt.Printf("%s\n", mode.name)
		fmt.Printf("  counter(atom 7) = %x\n", mode.ctr(7))
		fmt.Printf("  counter(atom 8) = %x\n", mode.ctr(8))
		fmt.Printf("  XOR-of-plaintexts recovered from ciphertext alone: %v", recovered)
		if recovered {
			fmt.Printf("   <<<< KEYSTREAM REUSE\n  recovered bytes: %q\n", string(got))
		} else {
			fmt.Printf("\n")
		}
		fmt.Println()
	}
	fmt.Println("Under the naive counter, atom V+1's keystream begins at block V+1 —")
	fmt.Println("which is atom V's SECOND block. Every atom over 16 B leaks, silently,")
	fmt.Println("with no tag to catch it. The gap under the correct construction is 2^96 blocks.")
}
