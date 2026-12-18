/**
 * SIV-ARX-256 — Pure Zero-Dependency JavaScript ESM (The BeaconLight Lock)
 * Works in Browsers, Node 18+, Bun, Deno, Cloudflare Workers, and wallet extensions.
 * Byte-for-byte parity with Rust, C99, Python, and Go.
 * Dual-licensed: Apache-2.0 OR MIT · BeaconLight Research
 * https://github.com/BeaconLight-Research/siv-arx-256
 *
 * Security Notice: Open research & reference implementation (external audit pending).
 */

const MASK64 = 0xffffffffffffffffn;

const RC = [
  0x243f6a8885a308d3n, 0x13198a2e03707344n, 0xa4093822299f31d0n, 0x082efa98ec4e6c89n,
  0x452821e638d01377n, 0xbe5466cf34e90c6cn, 0xc0ac29b7c97c50ddn, 0x3f84d5b5b5470917n,
  0x9216d5d98979fb1bn, 0xd1310ba698dfb5acn, 0x2ffd72dbd01adfb7n, 0xb8e1afed6a267e96n,
  0xba7c9045f12c7f99n, 0x24a19947b3916cf7n, 0x0801f2e2858efc16n, 0x636920d871574e69n,
  0xa458fea3f4933d7en, 0x0d95748f728eb658n, 0x718bcd5882154aeen, 0x7b54a41dc25a59b5n,
];

const IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];

function rotl64(x, r) {
  return ((x << r) | (x >> (64n - r))) & MASK64;
}

function loadLe64(buf, off) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) {
    v = (v << 8n) | BigInt(buf[off + i]);
  }
  return v;
}

function storeLe64(buf, off, v) {
  let x = v;
  for (let i = 0; i < 8; i++) {
    buf[off + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}

function quarter(s, ai, bi, ci, di) {
  let a = s[ai], b = s[bi], c = s[ci], d = s[di];
  a = (a + b) & MASK64;
  d = rotl64(d ^ a, 32n);
  c = (c + d) & MASK64;
  b = rotl64(b ^ c, 24n);
  a = (a + b) & MASK64;
  d = rotl64(d ^ a, 16n);
  c = (c + d) & MASK64;
  b = rotl64(b ^ c, 63n);
  s[ai] = a; s[bi] = b; s[ci] = c; s[di] = d;
}

export function arxPermute20(st) {
  for (let r = 0; r < 20; r++) {
    st[0] ^= RC[r];
    quarter(st, 0, 2, 4, 6);
    quarter(st, 1, 3, 5, 7);
    quarter(st, 0, 3, 5, 6);
    quarter(st, 1, 2, 4, 7);
  }
}

function absorbBytes(st, domain, data) {
  st[7] ^= domain;
  arxPermute20(st);
  let i = 0;
  const n = data.length;
  const blk = new Uint8Array(32);
  while (i < n) {
    blk.fill(0);
    const take = Math.min(32, n - i);
    blk.set(data.subarray(i, i + take), 0);
    if (take < 32) blk[take] = 0x80;
    for (let w = 0; w < 4; w++) {
      st[w] ^= loadLe64(blk, w * 8);
    }
    arxPermute20(st);
    i += 32;
  }
  st[6] ^= BigInt(n) & MASK64;
  arxPermute20(st);
}

function initKey(key) {
  if (!(key instanceof Uint8Array) || key.length !== 32) {
    throw new RangeError("key must be a 32-byte Uint8Array");
  }
  const st = IV.slice();
  for (let w = 0; w < 4; w++) {
    const kw = loadLe64(key, w * 8);
    st[w] ^= kw;
    st[w + 4] ^= rotl64(kw, 17n);
  }
  arxPermute20(st);
  return st;
}

function computeTag(key, nonce, aad, pt) {
  const st = initKey(key);
  absorbBytes(st, 0x01n, nonce);
  absorbBytes(st, 0x02n, aad);
  absorbBytes(st, 0x03n, pt);
  const tag = new Uint8Array(32);
  for (let w = 0; w < 4; w++) {
    storeLe64(tag, w * 8, st[w]);
  }
  return tag;
}

function xorKeystream(key, tag, inp) {
  const st = initKey(key);
  absorbBytes(st, 0x04n, tag);
  const out = new Uint8Array(inp.length);
  const blk = new Uint8Array(32);
  let i = 0;
  let ctr = 0n;
  while (i < inp.length) {
    const ks = st.slice();
    ks[5] ^= ctr & MASK64;
    arxPermute20(ks);
    for (let w = 0; w < 4; w++) storeLe64(blk, w * 8, ks[w]);
    const take = Math.min(32, inp.length - i);
    for (let j = 0; j < take; j++) out[i + j] = inp[i + j] ^ blk[j];
    i += take;
    ctr = (ctr + 1n) & MASK64;
  }
  return out;
}

function ctEq32(a, b) {
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Seal plaintext -> returns `{ tag: Uint8Array(32), ciphertext: Uint8Array }`. */
export function seal(key, nonce, aad, plaintext) {
  const tag = computeTag(key, nonce, aad, plaintext);
  const ciphertext = xorKeystream(key, tag, plaintext);
  return { tag, ciphertext };
}

/** Open ciphertext -> returns `Uint8Array` plaintext or `null` on any tamper. */
export function open(key, nonce, aad, tag, ciphertext) {
  if (!(tag instanceof Uint8Array) || tag.length !== 32) return null;
  const pt = xorKeystream(key, tag, ciphertext);
  const expected = computeTag(key, nonce, aad, pt);
  if (!ctEq32(expected, tag)) return null;
  return pt;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0) throw new RangeError("hex string must have even length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
