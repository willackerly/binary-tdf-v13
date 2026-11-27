package main

// Spike: does the HPKE key-wrap construction actually work?
//   HPKE base mode, export-only (aead_id 0xFFFF), DHKEM(P-256),
//   ephemeral point compressed 65 -> 33 B at OUR framing layer only,
//   three labelled subkeys out of the exporter.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"fmt"
	"math/big"
)

const (
	LabelPayload = "nanotdf:v13:aead-key"
	LabelPolicy  = "nanotdf:v13:policy-key"
	LabelBinding = "nanotdf:v13:policy-binding"
)

// compress converts SEC1 uncompressed (65 B) -> compressed (33 B).
func compress(uncompressed []byte) []byte {
	out := make([]byte, 33)
	out[0] = 0x02 | uncompressed[64]&1
	copy(out[1:], uncompressed[1:33])
	return out
}

// decompress recovers the 65-byte form. p ≡ 3 mod 4, so sqrt is one exponentiation.
func decompress(c []byte) ([]byte, error) {
	p := elliptic.P256().Params().P
	b := elliptic.P256().Params().B
	x := new(big.Int).SetBytes(c[1:])
	// alpha = x^3 - 3x + b
	a := new(big.Int).Mul(x, x)
	a.Mod(a, p)
	a.Mul(a, x)
	a.Mod(a, p)
	a.Sub(a, new(big.Int).Mul(big.NewInt(3), x))
	a.Add(a, b)
	a.Mod(a, p)
	exp := new(big.Int).Rsh(new(big.Int).Add(p, big.NewInt(1)), 2)
	y := new(big.Int).Exp(a, exp, p)
	if chk := new(big.Int).Mod(new(big.Int).Mul(y, y), p); chk.Cmp(a) != 0 {
		return nil, fmt.Errorf("point not on curve")
	}
	if y.Bit(0) != uint(c[0]&1) {
		y.Sub(p, y)
	}
	out := make([]byte, 65)
	out[0] = 0x04
	x.FillBytes(out[1:33])
	y.FillBytes(out[33:])
	return out, nil
}

func main() {
	// Recipient (KAS or holder) long-term P-256 key.
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	check(err)
	pub := priv.PublicKey()

	kdf := hpke.HKDFSHA256()
	aead := hpke.ExportOnly() // aead_id 0xFFFF
	kem := hpke.DHKEM(ecdh.P256())
	_ = kem

	// info = format name + a stand-in for policy bytes. This exercises the
	// alternative that DECISIONS.md D1 considered and did not take; v13's actual
	// info is a per-suite constant (SPEC-v13.md §3.3).
	policyRaw := []byte(`{policy section raw wire bytes}`)
	info := append([]byte("BTDFv13"), policyRaw...)

	hpub, err := hpke.NewDHKEMPublicKey(pub)
	check(err)

	enc, sender, err := hpke.NewSender(hpub, kdf, aead, info)
	check(err)

	kPayload, err := sender.Export(LabelPayload, 32)
	check(err)
	kPolicy, err := sender.Export(LabelPolicy, 32)
	check(err)
	kBind, err := sender.Export(LabelBinding, 32)
	check(err)

	fmt.Printf("enc (KEM encapsulation) on the wire from HPKE: %d B\n", len(enc))
	small := compress(enc)
	fmt.Printf("compressed for OUR framing layer:              %d B   (saving %d B)\n", len(small), len(enc)-len(small))
	fmt.Printf("K_payload %x…\nK_policy  %x…\nK_bind    %x…\n", kPayload[:8], kPolicy[:8], kBind[:8])

	// --- reader side: decompress, then hand HPKE the form it expects ---
	restored, err := decompress(small)
	check(err)
	if !bytes.Equal(restored, enc) {
		fmt.Println("FAIL: decompress did not reproduce enc")
		return
	}
	fmt.Println("\ncompress -> decompress reproduces enc exactly: OK")

	hpriv, err := hpke.NewDHKEMPrivateKey(priv)
	check(err)
	recip, err := hpke.NewRecipient(restored, hpriv, kdf, aead, info)
	check(err)

	rPayload, err := recip.Export(LabelPayload, 32)
	check(err)
	rPolicy, err := recip.Export(LabelPolicy, 32)
	check(err)
	rBind, err := recip.Export(LabelBinding, 32)
	check(err)

	ok := bytes.Equal(kPayload, rPayload) && bytes.Equal(kPolicy, rPolicy) && bytes.Equal(kBind, rBind)
	fmt.Printf("sender/recipient subkeys agree:               %v\n", ok)
	fmt.Printf("three subkeys are distinct:                   %v\n",
		!bytes.Equal(kPayload, kPolicy) && !bytes.Equal(kPolicy, kBind) && !bytes.Equal(kPayload, kBind))

	// --- info is a derivation input: changing it must change the keys (the alternative discussed in README.md) ---
	info2 := append([]byte("BTDFv13"), []byte(`{TAMPERED policy section}`)...)
	recip2, err := hpke.NewRecipient(restored, hpriv, kdf, aead, info2)
	check(err)
	tPayload, err := recip2.Export(LabelPayload, 32)
	check(err)
	fmt.Printf("tampered policy in info yields a DIFFERENT key: %v  <- zero-byte policy binding\n",
		!bytes.Equal(kPayload, tPayload))
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
