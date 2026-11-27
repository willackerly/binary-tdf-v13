// RFC 9180 DHKEM(P-256, HKDF-SHA256) + base-mode key schedule, export-only.
// WebCrypto only — no npm, no BigInt beyond point handling (none needed here).
// Goal: reproduce Go stdlib's exported subkeys from enc + recipient private key.

import { readFileSync } from "node:fs";
const subtle = globalThis.crypto.subtle;

const hex = (h) => Uint8Array.from(h.match(/../g).map((b) => parseInt(b, 16)));
const tohex = (u) => [...u].map((b) => b.toString(16).padStart(2, "0")).join("");
const cat = (...a) => { const n = a.reduce((s, x) => s + x.length, 0); const o = new Uint8Array(n); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const te = (s) => new TextEncoder().encode(s);
const I2OSP2 = (n) => new Uint8Array([(n >> 8) & 0xff, n & 0xff]);

// RFC 9180 §7.1–7.3: suite ids
const KEM_ID = 0x0010;   // DHKEM(P-256, HKDF-SHA256)
const KDF_ID = 0x0001;   // HKDF-SHA256
const AEAD_ID = 0xffff;  // Export-only
const KEM_SUITE = cat(te("KEM"), I2OSP2(KEM_ID));
const HPKE_SUITE = cat(te("HPKE"), I2OSP2(KEM_ID), I2OSP2(KDF_ID), I2OSP2(AEAD_ID));
const Nh = 32, Nsecret = 32;

// HKDF Extract/Expand over WebCrypto HMAC (WebCrypto's HKDF fuses them, so we
// build both halves out of HMAC-SHA256 directly).
async function hmac(key, data) {
  const k = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, data));
}
const extract = (salt, ikm) => hmac(salt.length ? salt : new Uint8Array(32), ikm);
async function expand(prk, info, L) {
  const out = new Uint8Array(L);
  let t = new Uint8Array(0), i = 0;
  while (i < L) {
    t = await hmac(prk, cat(t, info, new Uint8Array([(i / 32 | 0) + 1])));
    out.set(t.subarray(0, Math.min(32, L - i)), i);
    i += 32;
  }
  return out;
}
// RFC 9180 §4: LabeledExtract / LabeledExpand
const labeledExtract = (suite, salt, label, ikm) => extract(salt, cat(te("HPKE-v1"), suite, te(label), ikm));
const labeledExpand = (suite, prk, label, info, L) => expand(prk, cat(I2OSP2(L), te("HPKE-v1"), suite, te(label), info), L);

async function main() {
  const v = JSON.parse(readFileSync(process.argv[2], "utf8"));
  const enc = hex(v.enc), info = hex(v.info);
  const privRaw = hex(v.recipientPrivate), pubRaw = hex(v.recipientPublic);

  // --- DHKEM Decap (§4.1) ---
  const priv = await subtle.importKey("pkcs8", toPkcs8(privRaw, pubRaw), { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const peer = await subtle.importKey("raw", enc, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const dh = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: peer }, priv, 256));

  const kem_context = cat(enc, pubRaw);
  const eae_prk = await labeledExtract(KEM_SUITE, new Uint8Array(0), "eae_prk", dh);
  const shared_secret = await labeledExpand(KEM_SUITE, eae_prk, "shared_secret", kem_context, Nsecret);

  // --- KeySchedule, mode_base = 0x00 (§5.1) ---
  const psk_id_hash = await labeledExtract(HPKE_SUITE, new Uint8Array(0), "psk_id_hash", new Uint8Array(0));
  const info_hash  = await labeledExtract(HPKE_SUITE, new Uint8Array(0), "info_hash", info);
  const ks_context = cat(new Uint8Array([0x00]), psk_id_hash, info_hash);
  const secret = await labeledExtract(HPKE_SUITE, shared_secret, "secret", new Uint8Array(0));
  const exporter_secret = await labeledExpand(HPKE_SUITE, secret, "exp", ks_context, Nh);

  // --- Export (§5.3) ---
  const exportKey = (ctx, L) => labeledExpand(HPKE_SUITE, exporter_secret, "sec", te(ctx), L);

  let pass = 0, fail = 0;
  for (const [label, want] of Object.entries(v.exports)) {
    const got = tohex(await exportKey(label, 32));
    const ok = got === want;
    ok ? pass++ : fail++;
    console.log(`${ok ? "PASS" : "FAIL"}  ${label}`);
    if (!ok) console.log(`      want ${want}\n      got  ${got}`);
  }
  console.log(`\n${pass} passed, ${fail} failed — WebCrypto recipient reproduces Go stdlib HPKE: ${fail === 0}`);
  process.exit(fail === 0 ? 0 : 1);
}

// Minimal PKCS#8 wrapper for a raw P-256 scalar (WebCrypto will not import raw private keys).
function toPkcs8(d, pub) {
  const head = hex("308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420");
  const mid  = hex("a144034200");
  return cat(head, d, mid, pub);
}
main().catch((e) => { console.error(e); process.exit(1); });
