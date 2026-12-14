// Copyright (c) 2026 Jyrki Alakuijala
// SPDX-License-Identifier: MIT
// sponge16, portable reference (byte-level AES; slow, not constant time).
//
// Permutation ("round B"), round r = 0..rounds-1, stride S = 1 << (r & 3) (1, 2, 4, 8). For each
// pair of registers whose indices differ only in bit S, with lo the one with bit S clear: the
// giver g and the receiver h are g = lo, h = lo + S in rounds with (r >> 2) & 1 (rounds 4..7,
// 12..15, ...), and g = lo + S, h = lo in the other rounds (0..3, 8..11, ...). With
// A(x) = aesenc(x, 0) on each 16-byte block (ShiftRows, SubBytes, MixColumns):
//   u = A(r_g), a = A(r_h)
//   k = P_r(u) ^ [RC[r] for the pair holding r0]
//   r_h = a ^ k
//   r_g = u ^ r_h
// P_r moves byte (block b, 4c + w) of its output from byte (block b + t, 4((c + w) & 3) + w) of
// its input, t = 1 (even r) or 2 (odd r): a block rotation followed by ShiftRows inside each
// block. So the copied key is the S-box output of r_g, rotated and with its columns turned into
// diagonals of r_h's MixColumns. Each pair is invertible (u = r_g ^ r_h, then r_h and r_g), so
// every round is a bijection.
//
// Round A, the first version of the candidate (kept for the 10-round collisions in collisions/,
// sponge16_hash_round_a_ref): pair (i, j = i | S), r_j = aesenc(r_j, rot(r_i) ^ [RC[r] if i == 0]),
// then r_i = aesenc(r_i, r_j), rot = block rotation by 1 (even r) or 2 (odd r).
//
// Sponge: rate r0..r13 (896 bytes), capacity r14, r15 (1024 bits). Initial value: the
// sponge16_iv table, and word 7 of r15 xored with the domain word
//   rounds << 56 | 1 << 48 | 896 << 32 | 1024 << 16 | 256      (round A: without 1 << 48).
// Message: 896-byte blocks xored into the rate, each followed by the permutation; the last
// block (0..895 bytes, always present) gets 0x01 after the message and 0x80 in byte 895.
// Digest: bytes 0..31 of r0.
#include <string.h>

#include "sponge16.h"
#include "sponge16_consts.h"

static const uint8_t kSbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};

typedef struct {
  uint8_t b[64];
} Reg;

static uint8_t Xt(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }
static uint8_t Mul(uint8_t x, uint8_t c) {
  uint8_t r = 0;
  for (; c; c >>= 1, x = Xt(x))
    if (c & 1) r ^= x;
  return r;
}

// Byte 4c + w of a block is row w, column c of the AES state.
static Reg AesEnc(Reg x, const Reg* k) {
  Reg y;
  for (int blk = 0; blk < 4; blk++) {
    const uint8_t* in = x.b + 16 * blk;
    uint8_t t[16];
    for (int c = 0; c < 4; c++)
      for (int w = 0; w < 4; w++) t[4 * c + w] = kSbox[in[4 * ((c + w) & 3) + w]];
    for (int c = 0; c < 4; c++) {
      const uint8_t* a = t + 4 * c;
      uint8_t* o = y.b + 16 * blk + 4 * c;
      o[0] = (uint8_t)(Xt(a[0]) ^ Mul(a[1], 3) ^ a[2] ^ a[3]);
      o[1] = (uint8_t)(a[0] ^ Xt(a[1]) ^ Mul(a[2], 3) ^ a[3]);
      o[2] = (uint8_t)(a[0] ^ a[1] ^ Xt(a[2]) ^ Mul(a[3], 3));
      o[3] = (uint8_t)(Mul(a[0], 3) ^ a[1] ^ a[2] ^ Xt(a[3]));
    }
  }
  for (int i = 0; i < 64; i++) y.b[i] ^= k->b[i];
  return y;
}

// x such that AesEnc(x, 0) == z.
static Reg AesEncInv(Reg z) {
  uint8_t inv[256];
  for (int i = 0; i < 256; i++) inv[kSbox[i]] = (uint8_t)i;
  Reg x;
  for (int blk = 0; blk < 4; blk++) {
    uint8_t t[16];
    for (int c = 0; c < 4; c++) {
      const uint8_t* a = z.b + 16 * blk + 4 * c;
      t[4 * c + 0] = (uint8_t)(Mul(a[0], 14) ^ Mul(a[1], 11) ^ Mul(a[2], 13) ^ Mul(a[3], 9));
      t[4 * c + 1] = (uint8_t)(Mul(a[0], 9) ^ Mul(a[1], 14) ^ Mul(a[2], 11) ^ Mul(a[3], 13));
      t[4 * c + 2] = (uint8_t)(Mul(a[0], 13) ^ Mul(a[1], 9) ^ Mul(a[2], 14) ^ Mul(a[3], 11));
      t[4 * c + 3] = (uint8_t)(Mul(a[0], 11) ^ Mul(a[1], 13) ^ Mul(a[2], 9) ^ Mul(a[3], 14));
    }
    for (int c = 0; c < 4; c++)
      for (int w = 0; w < 4; w++) x.b[16 * blk + 4 * ((c + w) & 3) + w] = inv[t[4 * c + w]];
  }
  return x;
}

static Reg RotBlocks(const Reg* x, int by) {
  Reg y;
  for (int blk = 0; blk < 4; blk++) memcpy(y.b + 16 * blk, x->b + 16 * ((blk + by) & 3), 16);
  return y;
}

static void AddRc(Reg* k, int r) {
  for (int i = 0; i < 64; i++) k->b[i] ^= (uint8_t)(sponge16_rc[r][i >> 3] >> (8 * (i & 7)));
}

// Round A key: rot(r_i) [^ RC].
static Reg KeyA(const Reg* xi, int r, int first) {
  Reg k = RotBlocks(xi, (r & 1) ? 2 : 1);
  if (first) AddRc(&k, r);
  return k;
}

// Round B key: P_r(u) [^ RC].
static Reg KeyB(const Reg* u, int r, int first) {
  const int t = (r & 1) ? 2 : 1;
  Reg k;
  for (int blk = 0; blk < 4; blk++)
    for (int c = 0; c < 4; c++)
      for (int w = 0; w < 4; w++) k.b[16 * blk + 4 * c + w] = u->b[16 * ((blk + t) & 3) + 4 * ((c + w) & 3) + w];
  if (first) AddRc(&k, r);
  return k;
}

static Reg A(const Reg* x) {
  static const Reg zero;
  return AesEnc(*x, &zero);
}

// Giver and receiver of pair q in round r (round B).
static void Roles(int r, int q, int* g, int* h) {
  const int S = 1 << (r & 3), lo = ((q & ~(S - 1)) << 1) | (q & (S - 1));
  const int swap = !((r >> 2) & 1);
  *g = swap ? lo | S : lo;
  *h = swap ? lo : lo | S;
}

static void Load(Reg s[16], uint64_t st[16][8]) {
  for (int k = 0; k < 16; k++)
    for (int i = 0; i < 64; i++) s[k].b[i] = (uint8_t)(st[k][i >> 3] >> (8 * (i & 7)));
}
static void Store(uint64_t st[16][8], const Reg s[16]) {
  for (int k = 0; k < 16; k++)
    for (int w = 0; w < 8; w++) {
      uint64_t v = 0;
      for (int i = 7; i >= 0; i--) v = (v << 8) | s[k].b[8 * w + i];
      st[k][w] = v;
    }
}

static void Permute(Reg s[16], int rounds) {
  for (int r = 0; r < rounds; r++)
    for (int q = 0; q < 8; q++) {
      int g, h;
      Roles(r, q, &g, &h);
      const Reg u = A(&s[g]), a = A(&s[h]);
      const Reg k = KeyB(&u, r, q == 0);
      for (int b = 0; b < 64; b++) {
        s[h].b[b] = (uint8_t)(a.b[b] ^ k.b[b]);
        s[g].b[b] = (uint8_t)(u.b[b] ^ s[h].b[b]);
      }
    }
}

static void PermuteA(Reg s[16], int rounds) {
  for (int r = 0; r < rounds; r++) {
    const int S = 1 << (r & 3);
    for (int q = 0; q < 8; q++) {
      const int i = ((q & ~(S - 1)) << 1) | (q & (S - 1)), j = i | S;
      const Reg k = KeyA(&s[i], r, q == 0);
      s[j] = AesEnc(s[j], &k);
      s[i] = AesEnc(s[i], &s[j]);
    }
  }
}

void sponge16_permute_ref(uint64_t state[16][8], int rounds) {
  Reg s[16];
  Load(s, state);
  Permute(s, rounds);
  Store(state, s);
}

void sponge16_invert_ref(uint64_t state[16][8], int rounds) {
  Reg s[16];
  Load(s, state);
  for (int r = rounds - 1; r >= 0; r--)
    for (int q = 0; q < 8; q++) {
      int g, h;
      Roles(r, q, &g, &h);
      Reg u;
      for (int b = 0; b < 64; b++) u.b[b] = (uint8_t)(s[g].b[b] ^ s[h].b[b]);
      const Reg k = KeyB(&u, r, q == 0);
      for (int b = 0; b < 64; b++) s[h].b[b] ^= k.b[b];
      s[h] = AesEncInv(s[h]);
      s[g] = AesEncInv(u);
    }
  Store(state, s);
}

static void Hash(const void* msg, size_t len, int rounds, int round_a, uint8_t digest[32]) {
  const uint8_t* m = (const uint8_t*)msg;
  uint64_t st[16][8];
  memcpy(st, sponge16_iv, sizeof(st));
  st[15][7] ^= (uint64_t)rounds << 56 | (uint64_t)(round_a ? 0 : 1) << 48 | (uint64_t)896 << 32 | 1024u << 16 | 256u;
  Reg s[16];
  Load(s, st);
  for (;;) {
    const size_t take = len < 896 ? len : 896;
    for (size_t i = 0; i < take; i++) s[i >> 6].b[i & 63] ^= m[i];
    if (len < 896) {
      s[len >> 6].b[len & 63] ^= 0x01;
      s[13].b[63] ^= 0x80;
    }
    if (round_a)
      PermuteA(s, rounds);
    else
      Permute(s, rounds);
    if (len < 896) break;
    len -= 896;
    m += 896;
  }
  memcpy(digest, s[0].b, 32);
}

void sponge16_hash_ref(const void* msg, size_t len, int rounds, uint8_t digest[32]) {
  Hash(msg, len, rounds, 0, digest);
}

void sponge16_hash_round_a_ref(const void* msg, size_t len, int rounds, uint8_t digest[32]) {
  Hash(msg, len, rounds, 1, digest);
}
