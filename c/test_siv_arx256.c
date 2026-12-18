#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "siv_arx256.h"

static void print_hex(const uint8_t *buf, size_t len) {
  for (size_t i = 0; i < len; i++) {
    printf("%02x", buf[i]);
  }
}

int main(void) {
  uint8_t key[32];
  for (size_t i = 0; i < 32; i++) key[i] = 0x42u;
  const uint8_t nonce[] = "nonce-01";
  const uint8_t aad[] = "associated-data";
  const uint8_t pt[] = "hello post-quantum world";
  const size_t pt_len = sizeof(pt) - 1;

  uint8_t tag[32], ct[64], out[64];
  bl_siv_arx256_seal(key, nonce, sizeof(nonce) - 1, aad, sizeof(aad) - 1, pt, pt_len, tag, ct);
  assert(bl_siv_arx256_open(key, nonce, sizeof(nonce) - 1, aad, sizeof(aad) - 1, tag, ct, pt_len, out) == 1);
  assert(memcmp(out, pt, pt_len) == 0);

  /* Empty plaintext */
  uint8_t empty_tag[32], empty_ct[1], empty_out[1];
  bl_siv_arx256_seal(key, nonce, sizeof(nonce) - 1, aad, sizeof(aad) - 1, empty_ct, 0, empty_tag, empty_ct);
  assert(bl_siv_arx256_open(key, nonce, sizeof(nonce) - 1, aad, sizeof(aad) - 1, empty_tag, empty_ct, 0, empty_out) == 1);

  /* 1-bit tamper rejection across every tag and ciphertext byte */
  for (size_t i = 0; i < 32; i++) {
    uint8_t bad[32];
    memcpy(bad, tag, 32);
    bad[i] ^= 1u;
    assert(bl_siv_arx256_open(key, nonce, sizeof(nonce) - 1, aad, sizeof(aad) - 1, bad, ct, pt_len, out) == 0);
  }
  for (size_t i = 0; i < pt_len; i++) {
    uint8_t bad[64];
    memcpy(bad, ct, pt_len);
    bad[i] ^= 1u;
    assert(bl_siv_arx256_open(key, nonce, sizeof(nonce) - 1, aad, sizeof(aad) - 1, tag, bad, pt_len, out) == 0);
  }

  /* Nonce reuse independence */
  const uint8_t pt2[] = "hello post-quantum worle";
  uint8_t tag2[32], ct2[64];
  bl_siv_arx256_seal(key, nonce, sizeof(nonce) - 1, aad, sizeof(aad) - 1, pt2, pt_len, tag2, ct2);
  assert(memcmp(tag, tag2, 32) != 0);
  assert(memcmp(ct, ct2, pt_len) != 0);

  printf("TAG=");
  print_hex(tag, 32);
  printf("\nCT=");
  print_hex(ct, pt_len);
  printf("\nC99_SELF_TEST=PASS\n");
  return 0;
}
