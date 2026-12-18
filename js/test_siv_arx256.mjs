import assert from "node:assert/strict";
import { bytesToHex, open, seal } from "./siv_arx256.mjs";

const enc = new TextEncoder();
const key = new Uint8Array(32).fill(0x42);
const nonce = enc.encode("nonce-01");
const aad = enc.encode("associated-data");
const pt = enc.encode("hello post-quantum world");

const { tag, ciphertext } = seal(key, nonce, aad, pt);
assert.equal(bytesToHex(tag), "abf2c8d9ec0f84d97298be81ebaa7e3c127854a124e32c1797e8702df18d4214");
assert.equal(bytesToHex(ciphertext), "1bf52f07de54f9f0cbc9d38d85db7cc6ed72b387a5358c64");

const opened = open(key, nonce, aad, tag, ciphertext);
assert.ok(opened !== null);
assert.deepEqual(opened, pt);

// Empty message
const empty = seal(key, nonce, aad, new Uint8Array(0));
assert.deepEqual(open(key, nonce, aad, empty.tag, empty.ciphertext), new Uint8Array(0));

// 1-bit tamper rejection across every tag and ciphertext byte
for (let i = 0; i < tag.length; i++) {
  const bad = tag.slice();
  bad[i] ^= 1;
  assert.equal(open(key, nonce, aad, bad, ciphertext), null);
}
for (let i = 0; i < ciphertext.length; i++) {
  const bad = ciphertext.slice();
  bad[i] ^= 1;
  assert.equal(open(key, nonce, aad, tag, bad), null);
}

// Nonce reuse independence
const pt2 = enc.encode("hello post-quantum worle");
const r2 = seal(key, nonce, aad, pt2);
assert.notEqual(bytesToHex(r2.tag), bytesToHex(tag));
assert.notEqual(bytesToHex(r2.ciphertext), bytesToHex(ciphertext));

console.log(
  JSON.stringify({
    language: "JavaScript ESM (0 deps)",
    kat_match: true,
    tamper_checks_rejected: tag.length + ciphertext.length,
    status: "JS_SELF_TEST_PASS",
  }),
);
