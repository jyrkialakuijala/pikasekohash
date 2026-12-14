// Copyright (c) 2026 Jyrki Alakuijala
// SPDX-License-Identifier: MIT
// sponge16 tests: inverse round trip, AVX-512 against the portable reference (permutation and
// hash at every length 0..2*896+65 and some long ones), padding distinctness, and digests of
// fixed inputs (they guard against accidental changes; they are not frozen test vectors).
// Arguments: collision files (collisions/r10_*.txt) of round A, the first version of the
// candidate, checked to collide at 10 rounds of round A and not at 12 (nor under round B).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sponge16.h"

static int failures = 0;
#define CHECK(c, ...)                                      \
  do {                                                     \
    if (!(c)) {                                            \
      failures++;                                          \
      printf("FAIL %s:%d: ", __FILE__, __LINE__);          \
      printf(__VA_ARGS__);                                 \
      printf("\n");                                        \
    }                                                      \
  } while (0)

// splitmix64 for test data.
static uint64_t sm_state = 0x0123456789abcdefull;
static uint64_t Next(void) {
  uint64_t z = (sm_state += 0x9e3779b97f4a7c15ull);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
  return z ^ (z >> 31);
}

static int HasAvx512(void) {
#if defined(__GNUC__) && (defined(__x86_64__) || defined(__i386__))
  __builtin_cpu_init();
  return __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512bw") &&
         __builtin_cpu_supports("avx512vbmi") && __builtin_cpu_supports("vaes");
#else
  return 0;
#endif
}

static void Hex(const uint8_t* d, char out[65]) {
  for (int i = 0; i < 32; i++) sprintf(out + 2 * i, "%02x", d[i]);
}

static int Unhex(const char* s, uint8_t* out, int max) {
  int n = 0;
  for (; n < max && s[0] && s[1] && s[0] != '\n'; s += 2) {
    unsigned v;
    if (sscanf(s, "%2x", &v) != 1) return -1;
    out[n++] = (uint8_t)v;
  }
  return n;
}

static void CheckCollision(const char* path) {
  FILE* f = fopen(path, "r");
  CHECK(f != NULL, "cannot open %s", path);
  if (!f) return;
  static char line[8192];
  static uint8_t m[2][2048];
  int n[2] = {0, 0}, k = 0;
  while (k < 2 && fgets(line, sizeof(line), f))
    if (line[0] != '#') n[k] = Unhex(line, m[k], 2048), k++;
  fclose(f);
  CHECK(k == 2 && n[0] > 0 && n[0] == n[1] && memcmp(m[0], m[1], (size_t)n[0]) != 0, "%s: two different messages", path);
  if (k != 2 || n[0] <= 0) return;
  uint8_t a[32], b[32];
  sponge16_hash_round_a_ref(m[0], (size_t)n[0], 10, a);
  sponge16_hash_round_a_ref(m[1], (size_t)n[1], 10, b);
  CHECK(memcmp(a, b, 32) == 0, "%s: no collision at 10 rounds of round A", path);
  sponge16_hash_round_a_ref(m[0], (size_t)n[0], 12, a);
  sponge16_hash_round_a_ref(m[1], (size_t)n[1], 12, b);
  CHECK(memcmp(a, b, 32) != 0, "%s: collision at 12 rounds of round A", path);
  sponge16_hash_ref(m[0], (size_t)n[0], 10, a);
  sponge16_hash_ref(m[1], (size_t)n[1], 10, b);
  CHECK(memcmp(a, b, 32) != 0, "%s: collision at 10 rounds of round B", path);
}

int main(int argc, char** argv) {
  const int avx = HasAvx512();
  const int nrs[] = {4, 12, 16, 20};
  uint64_t a[16][8], b[16][8], c[16][8];

  for (int t = 0; t < 20; t++)
    for (int n = 0; n < 4; n++) {
      for (int k = 0; k < 16; k++)
        for (int w = 0; w < 8; w++) a[k][w] = Next();
      memcpy(b, a, sizeof(a));
      sponge16_permute_ref(b, nrs[n]);
      CHECK(memcmp(a, b, sizeof(a)) != 0, "permutation is the identity");
      memcpy(c, b, sizeof(a));
      sponge16_invert_ref(c, nrs[n]);
      CHECK(memcmp(a, c, sizeof(a)) == 0, "round trip, %d rounds", nrs[n]);
      if (avx) {
        memcpy(c, a, sizeof(a));
        sponge16_permute_avx512(c, nrs[n]);
        CHECK(memcmp(b, c, sizeof(a)) == 0, "avx512 permutation, %d rounds", nrs[n]);
      }
    }

  enum { kMax = 3 * 896 + 70 };
  uint8_t* msg = (uint8_t*)malloc(kMax + 1);
  for (int i = 0; i <= kMax; i++) msg[i] = (uint8_t)Next();
  uint8_t d1[32], d2[32];
  for (int n = 0; n < 4; n++)
    for (size_t len = 0; len <= kMax; len += (len < 2 * 896 + 65 ? 1 : 37)) {
      sponge16_hash_ref(msg, len, nrs[n], d1);
      if (avx) {
        sponge16_hash_avx512(msg, len, nrs[n], d2);
        CHECK(memcmp(d1, d2, 32) == 0, "avx512 hash, %d rounds, length %zu", nrs[n], len);
      }
    }

  // Padding: m, m || 01, m || 00 and m || 80 differ; so do different round counts.
  {
    uint8_t m[900], e[4][32];
    for (int i = 0; i < 900; i++) m[i] = (uint8_t)i;
    for (size_t len = 0; len < 897; len += 299) {
      sponge16_hash_ref(m, len, 16, e[0]);
      const uint8_t tails[3] = {0x01, 0x00, 0x80};
      for (int t = 0; t < 3; t++) {
        uint8_t mm[900];
        memcpy(mm, m, len);
        mm[len] = tails[t];
        sponge16_hash_ref(mm, len + 1, 16, e[t + 1]);
      }
      for (int x = 0; x < 4; x++)
        for (int y = x + 1; y < 4; y++) CHECK(memcmp(e[x], e[y], 32) != 0, "padding, length %zu", len);
    }
    sponge16_hash_ref("", 0, 16, e[0]);
    sponge16_hash_ref("", 0, 20, e[1]);
    CHECK(memcmp(e[0], e[1], 32) != 0, "round count in the domain word");
  }

  // Fixed digests: empty message and "abc".
  {
    static const struct {
      int rounds;
      const char* msg;
      const char* hex;
    } kv[] = {
#include "test_digests.inc"
    };
    for (size_t i = 0; i < sizeof(kv) / sizeof(kv[0]); i++) {
      char h[65];
      sponge16_hash_ref(kv[i].msg, strlen(kv[i].msg), kv[i].rounds, d1);
      Hex(d1, h);
      CHECK(strcmp(h, kv[i].hex) == 0, "digest %d \"%s\": %s", kv[i].rounds, kv[i].msg, h);
    }
  }

  for (int i = 1; i < argc; i++) CheckCollision(argv[i]);
  if (argc > 1) printf("%d round-A collision files: equal digests at 10 rounds of round A, different at 12 and under round B\n", argc - 1);

  free(msg);
  printf("%s (AVX-512 %s)\n", failures ? "FAILED" : "PASS", avx ? "tested" : "not available, skipped");
  return failures != 0;
}
