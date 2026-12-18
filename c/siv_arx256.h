/* ============================================================================
 * SIV-ARX-256 — Single-File Header-Only C99 Reference (The BeaconLight Lock)
 * Dual-licensed: Apache-2.0 OR MIT · BeaconLight Research
 * https://github.com/BeaconLight-Research/siv-arx-256
 *
 * HOW IT WORKS (Plain English):
 *   1. Uses only Add, Rotate, and XOR on eight 64-bit integers (20 rounds).
 *      Zero lookup tables, zero multiply instructions, zero floating point,
 *      zero heap allocation — safe to drop into $2 routers, microcontrollers,
 *      firmware, and satellites.
 *   2. Fingerprints (nonce, metadata, plaintext) FIRST to derive a 256-bit
 *      Synthetic-IV authentication tag, then encrypts with a keystream derived
 *      from that tag. Flip 1 bit -> rejected. Accidental nonce reuse -> safe.
 *   3. 256-bit key & 256-bit tag keep a 128-bit margin against Grover's
 *      quantum search algorithm.
 *
 * SECURITY NOTICE: Open research & reference implementation (not yet
 * independently audited). Complement audited TLS 1.3 ML-KEM / WireGuard.
 * ============================================================================ */
#ifndef BEACONLIGHT_SIV_ARX256_H
#define BEACONLIGHT_SIV_ARX256_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline uint64_t bl_siv_rotl64(uint64_t x, unsigned r) {
  return (x << r) | (x >> (64u - r));
}

static inline uint64_t bl_siv_load_le64(const uint8_t p[8]) {
  return ((uint64_t)p[0]) | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
         ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
         ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void bl_siv_store_le64(uint8_t p[8], uint64_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
  p[4] = (uint8_t)((v >> 32) & 0xffu);
  p[5] = (uint8_t)((v >> 40) & 0xffu);
  p[6] = (uint8_t)((v >> 48) & 0xffu);
  p[7] = (uint8_t)((v >> 56) & 0xffu);
}

static inline void bl_siv_scrub(void *ptr, size_t len) {
  volatile uint8_t *p = (volatile uint8_t *)ptr;
  for (size_t i = 0; i < len; i++) {
    p[i] = 0;
  }
}

static inline int bl_siv_ct_eq32(const uint8_t a[32], const uint8_t b[32]) {
  volatile uint8_t diff = 0;
  for (size_t i = 0; i < 32; i++) {
    diff |= (uint8_t)(a[i] ^ b[i]);
  }
  return diff == 0;
}

static inline void bl_siv_quarter(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d) {
  *a = *a + *b;
  *d = bl_siv_rotl64(*d ^ *a, 32u);
  *c = *c + *d;
  *b = bl_siv_rotl64(*b ^ *c, 24u);
  *a = *a + *b;
  *d = bl_siv_rotl64(*d ^ *a, 16u);
  *c = *c + *d;
  *b = bl_siv_rotl64(*b ^ *c, 63u);
}

static inline void bl_siv_permute20(uint64_t st[8]) {
  static const uint64_t RC[20] = {
    0x243f6a8885a308d3ULL, 0x13198a2e03707344ULL, 0xa4093822299f31d0ULL, 0x082efa98ec4e6c89ULL,
    0x452821e638d01377ULL, 0xbe5466cf34e90c6cULL, 0xc0ac29b7c97c50ddULL, 0x3f84d5b5b5470917ULL,
    0x9216d5d98979fb1bULL, 0xd1310ba698dfb5acULL, 0x2ffd72dbd01adfb7ULL, 0xb8e1afed6a267e96ULL,
    0xba7c9045f12c7f99ULL, 0x24a19947b3916cf7ULL, 0x0801f2e2858efc16ULL, 0x636920d871574e69ULL,
    0xa458fea3f4933d7eULL, 0x0d95748f728eb658ULL, 0x718bcd5882154aeeULL, 0x7b54a41dc25a59b5ULL
  };
  for (size_t r = 0; r < 20; r++) {
    st[0] ^= RC[r];
    bl_siv_quarter(&st[0], &st[2], &st[4], &st[6]);
    bl_siv_quarter(&st[1], &st[3], &st[5], &st[7]);
    bl_siv_quarter(&st[0], &st[3], &st[5], &st[6]);
    bl_siv_quarter(&st[1], &st[2], &st[4], &st[7]);
  }
}

static inline void bl_siv_absorb(uint64_t st[8], uint64_t domain, const uint8_t *data, size_t len) {
  st[7] ^= domain;
  bl_siv_permute20(st);
  size_t i = 0;
  while (i < len) {
    uint8_t blk[32];
    memset(blk, 0, sizeof(blk));
    size_t take = (len - i < 32) ? (len - i) : 32;
    memcpy(blk, data + i, take);
    if (take < 32) {
      blk[take] = 0x80u;
    }
    for (size_t w = 0; w < 4; w++) {
      st[w] ^= bl_siv_load_le64(blk + (w * 8));
    }
    bl_siv_permute20(st);
    i += 32;
  }
  st[6] ^= (uint64_t)len;
  bl_siv_permute20(st);
}

static inline void bl_siv_init_key(uint64_t st[8], const uint8_t key[32]) {
  static const uint64_t IV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
  };
  memcpy(st, IV, sizeof(IV));
  for (size_t w = 0; w < 4; w++) {
    uint64_t kw = bl_siv_load_le64(key + (w * 8));
    st[w] ^= kw;
    st[w + 4] ^= bl_siv_rotl64(kw, 17u);
  }
  bl_siv_permute20(st);
}

static inline void bl_siv_compute_tag(
    uint8_t tag_out[32],
    const uint8_t key[32],
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *pt, size_t pt_len) {
  uint64_t st[8];
  bl_siv_init_key(st, key);
  bl_siv_absorb(st, 0x01ULL, nonce, nonce_len);
  bl_siv_absorb(st, 0x02ULL, aad, aad_len);
  bl_siv_absorb(st, 0x03ULL, pt, pt_len);
  for (size_t w = 0; w < 4; w++) {
    bl_siv_store_le64(tag_out + (w * 8), st[w]);
  }
  bl_siv_scrub(st, sizeof(st));
}

static inline void bl_siv_xor_keystream(
    uint8_t *out,
    const uint8_t key[32],
    const uint8_t tag[32],
    const uint8_t *in, size_t len) {
  uint64_t st[8];
  bl_siv_init_key(st, key);
  bl_siv_absorb(st, 0x04ULL, tag, 32);
  size_t i = 0;
  uint64_t ctr = 0;
  while (i < len) {
    uint64_t ks[8];
    uint8_t blk[32];
    memcpy(ks, st, sizeof(ks));
    ks[5] ^= ctr;
    bl_siv_permute20(ks);
    for (size_t w = 0; w < 4; w++) {
      bl_siv_store_le64(blk + (w * 8), ks[w]);
    }
    size_t take = (len - i < 32) ? (len - i) : 32;
    for (size_t j = 0; j < take; j++) {
      out[i + j] = (uint8_t)(in[i + j] ^ blk[j]);
    }
    bl_siv_scrub(ks, sizeof(ks));
    bl_siv_scrub(blk, sizeof(blk));
    i += take;
    ctr++;
  }
  bl_siv_scrub(st, sizeof(st));
}

/* Seal plaintext -> writes 32-byte `tag_out` and `pt_len`-byte `ct_out`. */
static inline void bl_siv_arx256_seal(
    const uint8_t key[32],
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *pt, size_t pt_len,
    uint8_t tag_out[32],
    uint8_t *ct_out) {
  bl_siv_compute_tag(tag_out, key, nonce, nonce_len, aad, aad_len, pt, pt_len);
  bl_siv_xor_keystream(ct_out, key, tag_out, pt, pt_len);
}

/* Open ciphertext -> returns 1 on valid tag (writes `pt_out`), 0 on tamper (zeroes `pt_out`). */
static inline int bl_siv_arx256_open(
    const uint8_t key[32],
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t tag[32],
    const uint8_t *ct, size_t ct_len,
    uint8_t *pt_out) {
  uint8_t expected[32];
  bl_siv_xor_keystream(pt_out, key, tag, ct, ct_len);
  bl_siv_compute_tag(expected, key, nonce, nonce_len, aad, aad_len, pt_out, ct_len);
  int ok = bl_siv_ct_eq32(expected, tag);
  bl_siv_scrub(expected, sizeof(expected));
  if (!ok) {
    bl_siv_scrub(pt_out, ct_len);
    return 0;
  }
  return 1;
}

#ifdef __cplusplus
}
#endif

#endif /* BEACONLIGHT_SIV_ARX256_H */
