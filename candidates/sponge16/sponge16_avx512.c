// Copyright (c) 2026 Jyrki Alakuijala
// SPDX-License-Identifier: MIT
// sponge16, AVX-512 implementation (AVX512F, AVX512BW, VAES). The construction is described
// in sponge16_ref.c. The 16 registers stay in zmm registers: the loop body is four rounds
// (strides 1, 2, 4, 8) with the pairs written out, and the permutation has one call site.
// No branch or memory access depends on the message bytes.
#include <immintrin.h>
#include <string.h>

#include "sponge16.h"
#include "sponge16_consts.h"

typedef __m512i V;
#define INL static inline __attribute__((always_inline))

INL V Ld(const uint64_t* p) { return _mm512_load_si512((const void*)p); }

// Pair (i, j) of a round; rot1 on even rounds, rot2 on odd rounds.
#define PAIR(i, j, ROT)                              \
  do {                                                \
    s##j = _mm512_aesenc_epi128(s##j, ROT(s##i));     \
    s##i = _mm512_aesenc_epi128(s##i, s##j);          \
  } while (0)
// The pair holding r0 also gets the round constant.
#define PAIR0(j, ROT, rc)                                              \
  do {                                                                 \
    s##j = _mm512_aesenc_epi128(s##j, _mm512_xor_si512(ROT(s0), rc)); \
    s0 = _mm512_aesenc_epi128(s0, s##j);                               \
  } while (0)
#define ROT1(x) _mm512_shuffle_i64x2((x), (x), 0x39)
#define ROT2(x) _mm512_shuffle_i64x2((x), (x), 0x4E)

#define FOUR_ROUNDS(rc)                                                         \
  do {                                                                          \
    PAIR0(1, ROT1, Ld((rc)[0])); PAIR(2, 3, ROT1); PAIR(4, 5, ROT1);            \
    PAIR(6, 7, ROT1); PAIR(8, 9, ROT1); PAIR(10, 11, ROT1);                     \
    PAIR(12, 13, ROT1); PAIR(14, 15, ROT1);                                     \
    PAIR0(2, ROT2, Ld((rc)[1])); PAIR(1, 3, ROT2); PAIR(4, 6, ROT2);            \
    PAIR(5, 7, ROT2); PAIR(8, 10, ROT2); PAIR(9, 11, ROT2);                     \
    PAIR(12, 14, ROT2); PAIR(13, 15, ROT2);                                     \
    PAIR0(4, ROT1, Ld((rc)[2])); PAIR(1, 5, ROT1); PAIR(2, 6, ROT1);            \
    PAIR(3, 7, ROT1); PAIR(8, 12, ROT1); PAIR(9, 13, ROT1);                     \
    PAIR(10, 14, ROT1); PAIR(11, 15, ROT1);                                     \
    PAIR0(8, ROT2, Ld((rc)[3])); PAIR(1, 9, ROT2); PAIR(2, 10, ROT2);           \
    PAIR(3, 11, ROT2); PAIR(4, 12, ROT2); PAIR(5, 13, ROT2);                    \
    PAIR(6, 14, ROT2); PAIR(7, 15, ROT2);                                       \
  } while (0)

#define LOAD_STATE(src)                                                        \
  V s0 = (src)[0], s1 = (src)[1], s2 = (src)[2], s3 = (src)[3], s4 = (src)[4],  \
    s5 = (src)[5], s6 = (src)[6], s7 = (src)[7], s8 = (src)[8], s9 = (src)[9],  \
    s10 = (src)[10], s11 = (src)[11], s12 = (src)[12], s13 = (src)[13],         \
    s14 = (src)[14], s15 = (src)[15]
#define PERMUTE(rounds)                                                   \
  for (int b_ = 0; b_ < (rounds); b_ += 4) FOUR_ROUNDS(sponge16_rc + b_)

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
      iv[15], _mm512_set_epi64((long long)((uint64_t)rounds << 56 | (uint64_t)896 << 32 | 1024u << 16 | 256u),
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
