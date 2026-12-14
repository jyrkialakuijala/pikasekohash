// Copyright (c) 2026 Jyrki Alakuijala
// SPDX-License-Identifier: MIT
// sponge16: a candidate for a later PikasekoHash version (experimental, not the library,
// no test vectors are frozen). A sponge on an 8192-bit permutation: per round, 8 pairs of
// 512-bit registers, each an AES-round SPN pair with an S-boxed key copy (round B, see
// sponge16_ref.c). See README.md: 16 rounds are the smallest count under consideration.
#ifndef SPONGE16_H_
#define SPONGE16_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// State: 16 registers of 64 bytes (r0..r15), each 8 little-endian 64-bit words.
// Rounds: 1..64 for the reference, a multiple of 4 in [4, 64] for the AVX-512 code. The round
// count is part of the domain word, so every count is a separate function.

// Portable reference.
void sponge16_permute_ref(uint64_t state[16][8], int rounds);
void sponge16_invert_ref(uint64_t state[16][8], int rounds);
void sponge16_hash_ref(const void* msg, size_t len, int rounds, uint8_t digest[32]);

// Round A, the first version of the candidate (its 12-round version is broken). Kept for the
// 10-round collisions in collisions/.
void sponge16_hash_round_a_ref(const void* msg, size_t len, int rounds, uint8_t digest[32]);

// AVX-512 (AVX512F, AVX512BW, AVX512VBMI, VAES). Call only when the CPU has them.
void sponge16_permute_avx512(uint64_t state[16][8], int rounds);
void sponge16_hash_avx512(const void* msg, size_t len, int rounds, uint8_t digest[32]);

#ifdef __cplusplus
}
#endif

#endif  // SPONGE16_H_
