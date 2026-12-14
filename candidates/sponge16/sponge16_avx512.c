// Copyright (c) 2026 Jyrki Alakuijala
// SPDX-License-Identifier: MIT
// sponge16, AVX-512 implementation (AVX512F, AVX512BW, AVX512VBMI, VAES). The construction
// (round B) is described in sponge16_ref.c. The 16 registers stay in zmm registers: the loop
// body is four rounds (strides 1, 2, 4, 8) with the pairs written out, in one of two forms
// (the low or the high register of each pair gives the key), and the permutation has one
// call site. No branch or memory access depends on the message bytes.
#include <immintrin.h>
#include <string.h>

#include "sponge16.h"
#include "sponge16_consts.h"

typedef __m512i V;
#define INL static inline __attribute__((always_inline))

INL V Ld(const uint64_t* p) { return _mm512_load_si512((const void*)p); }

// Key shuffle P_r: block rotation by t = 1 (even r) or 2 (odd r), then ShiftRows in each block.
// Output byte 16b + 4c + w comes from input byte 16((b + t) & 3) + 4((c + w) & 3) + w.
static const _Alignas(64) uint8_t kKeyIdx[2][64] = {
    {16, 21, 26, 31, 20, 25, 30, 19, 24, 29, 18, 23, 28, 17, 22, 27,
     32, 37, 42, 47, 36, 41, 46, 35, 40, 45, 34, 39, 44, 33, 38, 43,
     48, 53, 58, 63, 52, 57, 62, 51, 56, 61, 50, 55, 60, 49, 54, 59,
     0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11},
    {32, 37, 42, 47, 36, 41, 46, 35, 40, 45, 34, 39, 44, 33, 38, 43,
     48, 53, 58, 63, 52, 57, 62, 51, 56, 61, 50, 55, 60, 49, 54, 59,
     0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11,
     16, 21, 26, 31, 20, 25, 30, 19, 24, 29, 18, 23, 28, 17, 22, 27}};

// Pair with giver g and receiver h: u = A(r_g), a = A(r_h), k = P(u) ^ c, r_h = a ^ k,
// r_g = u ^ a ^ k (one ternary-logic xor). c is zero except for the pair holding r0.
#define PAIRC(g, h, P, c)                                                     \
  do {                                                                        \
    const V u_ = _mm512_aesenc_epi128(s##g, z_);                              \
    const V a_ = _mm512_aesenc_epi128(s##h, z_);                              \
    const V k_ = _mm512_xor_si512(_mm512_permutexvar_epi8((P), u_), (c));     \
    s##h = _mm512_xor_si512(a_, k_);                                          \
    s##g = _mm512_ternarylogic_epi64(u_, a_, k_, 0x96);                       \
  } while (0)
#define PAIRN(g, h, P)                                                        \
  do {                                                                        \
    const V u_ = _mm512_aesenc_epi128(s##g, z_);                              \
    const V a_ = _mm512_aesenc_epi128(s##h, z_);                              \
    const V k_ = _mm512_permutexvar_epi8((P), u_);                            \
    s##h = _mm512_xor_si512(a_, k_);                                          \
    s##g = _mm512_ternarylogic_epi64(u_, a_, k_, 0x96);                       \
  } while (0)
// Low register gives (rounds 4..7, 12..15, ...) or high register gives (rounds 0..3, 8..11, ...).
#define LO(i, j, P) PAIRN(i, j, P)
#define LO0(j, P, c) PAIRC(0, j, P, c)
#define HI(i, j, P) PAIRN(j, i, P)
#define HI0(j, P, c) PAIRC(j, 0, P, c)

#define FOUR_ROUNDS(rc, X, X0)                                                \
  do {                                                                        \
    X0(1, p0_, Ld((rc)[0])); X(2, 3, p0_); X(4, 5, p0_); X(6, 7, p0_);         \
    X(8, 9, p0_); X(10, 11, p0_); X(12, 13, p0_); X(14, 15, p0_);              \
    X0(2, p1_, Ld((rc)[1])); X(1, 3, p1_); X(4, 6, p1_); X(5, 7, p1_);         \
    X(8, 10, p1_); X(9, 11, p1_); X(12, 14, p1_); X(13, 15, p1_);              \
    X0(4, p0_, Ld((rc)[2])); X(1, 5, p0_); X(2, 6, p0_); X(3, 7, p0_);         \
    X(8, 12, p0_); X(9, 13, p0_); X(10, 14, p0_); X(11, 15, p0_);              \
    X0(8, p1_, Ld((rc)[3])); X(1, 9, p1_); X(2, 10, p1_); X(3, 11, p1_);       \
    X(4, 12, p1_); X(5, 13, p1_); X(6, 14, p1_); X(7, 15, p1_);                \
  } while (0)

#define LOAD_STATE(src)                                                        \
  V s0 = (src)[0], s1 = (src)[1], s2 = (src)[2], s3 = (src)[3], s4 = (src)[4],  \
    s5 = (src)[5], s6 = (src)[6], s7 = (src)[7], s8 = (src)[8], s9 = (src)[9],  \
    s10 = (src)[10], s11 = (src)[11], s12 = (src)[12], s13 = (src)[13],         \
    s14 = (src)[14], s15 = (src)[15];                                           \
  const V z_ = _mm512_setzero_si512();                                          \
  const V p0_ = _mm512_load_si512((const void*)kKeyIdx[0]);                    \
  const V p1_ = _mm512_load_si512((const void*)kKeyIdx[1])
#define PERMUTE(rounds)                                                       \
  for (int b_ = 0; b_ < (rounds); b_ += 4) {                                  \
    if ((b_ >> 2) & 1)                                                        \
      FOUR_ROUNDS(sponge16_rc + b_, LO, LO0);                                 \
    else                                                                      \
      FOUR_ROUNDS(sponge16_rc + b_, HI, HI0);                                 \
  }

void sponge16_permute_avx512(uint64_t state[16][8], int rounds) {
  V in[16];
  for (int k = 0; k < 16; k++) in[k] = _mm512_loadu_si512((const void*)state[k]);
  LOAD_STATE(in);
  PERMUTE(rounds);
  const V out[16] = {s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15};
  for (int k = 0; k < 16; k++) _mm512_storeu_si512((void*)state[k], out[k]);
}

// Rate register k of a block: 64 message bytes at m + 64k, of which `have` (0..64) exist,
// with the padding bytes of the last block when `last`.
INL V Block(const uint8_t* m, size_t have_total, int k, int last) {
  const size_t lo = 64 * (size_t)k;
  if (!last) return _mm512_loadu_si512((const void*)(m + lo));
  const size_t take = have_total > lo ? (have_total - lo > 64 ? 64 : have_total - lo) : 0;
  const __mmask64 mk = take == 64 ? ~0ull : (1ull << take) - 1;
  V x = _mm512_maskz_loadu_epi8(mk, m + lo);
  if (have_total >= lo && have_total < lo + 64)
    x = _mm512_xor_si512(x, _mm512_maskz_set1_epi8(1ull << (have_total - lo), 0x01));
  if (k == 13) x = _mm512_xor_si512(x, _mm512_maskz_set1_epi8(1ull << 63, (char)0x80));
  return x;
}

void sponge16_hash_avx512(const void* msg, size_t len, int rounds, uint8_t digest[32]) {
  const uint8_t* m = (const uint8_t*)msg;
  V iv[16];
  for (int k = 0; k < 16; k++) iv[k] = Ld(sponge16_iv[k]);
  iv[15] = _mm512_xor_si512(
      iv[15], _mm512_set_epi64((long long)((uint64_t)rounds << 56 | (uint64_t)1 << 48 | (uint64_t)896 << 32 |
                                           1024u << 16 | 256u),
                               0, 0, 0, 0, 0, 0, 0));
  LOAD_STATE(iv);
  for (;;) {
    const int last = len < 896;
#define ABSORB(k) s##k = _mm512_xor_si512(s##k, Block(m, len, k, last))
    ABSORB(0); ABSORB(1); ABSORB(2); ABSORB(3); ABSORB(4); ABSORB(5); ABSORB(6);
    ABSORB(7); ABSORB(8); ABSORB(9); ABSORB(10); ABSORB(11); ABSORB(12); ABSORB(13);
#undef ABSORB
    PERMUTE(rounds);
    if (last) break;
    len -= 896;
    m += 896;
  }
  _mm256_storeu_si256((__m256i*)digest, _mm512_castsi512_si256(s0));
}
