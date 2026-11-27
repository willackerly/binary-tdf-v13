package main

// Emit a cross-implementation vector: Go's stdlib HPKE does the SENDER side,
// then prints everything a browser needs to do the RECIPIENT side and check it
// lands on the same three subkeys.

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	must(err)
	pub := priv.PublicKey()

	kdf, aead := hpke.HKDFSHA256(), hpke.ExportOnly()
	info := append([]byte("BTDFv13"), []byte(`{policy section raw wire bytes}`)...)

	hpub, err := hpke.NewDHKEMPublicKey(pub)
	must(err)
	enc, sender, err := hpke.NewSender(hpub, kdf, aead, info)
	must(err)

	labels := []string{"nanotdf:v13:aead-key", "nanotdf:v13:policy-key", "nanotdf:v13:policy-binding"}
	exports := map[string]string{}
	for _, l := range labels {
		k, err := sender.Export(l, 32)
		must(err)
		exports[l] = hex.EncodeToString(k)
	}

	out := map[string]any{
		"note":              "HPKE base mode, export-only (aead_id 0xFFFF), DHKEM(P-256, HKDF-SHA256) kem_id 0x0010, kdf_id 0x0001",
		"recipientPrivate":  hex.EncodeToString(priv.Bytes()),
		"recipientPublic":   hex.EncodeToString(pub.Bytes()),
		"enc":               hex.EncodeToString(enc),
		"info":              hex.EncodeToString(info),
		"exports":           exports,
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	os.Stdout.Write(b)
	fmt.Println()
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
