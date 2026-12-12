// Copyright (c) 2026 Jyrki Alakuijala
// SPDX-License-Identifier: MIT
// sponge16 speed, AVX-512: throughput of repeated hashes of the same input (consecutive
// hashes may overlap in the core), best of 7 runs, one thread.
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "sponge16.h"

static double Now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec + 1e-9 * t.tv_nsec;
}

int main(void) {
  static const size_t kLens[] = {8, 64, 1000, 16384, 1 << 20};
  static const int kRounds[] = {12, 16, 20};
  uint8_t* m = (uint8_t*)malloc(1 << 20);
  for (int i = 0; i < 1 << 20; i++) m[i] = (uint8_t)(i * 131);
  uint8_t d[32];
  unsigned sink = 0;
  printf("rounds  length    ns/hash     GB/s\n");
  for (int r = 0; r < 3; r++)
    for (int l = 0; l < 5; l++) {
      const size_t len = kLens[l];
      const long iters = (long)(2e8 / (len + 200)) + 1;
      double best = 1e30;
      for (int rep = 0; rep < 7; rep++) {
        const double t0 = Now();
        for (long i = 0; i < iters; i++) {
          sponge16_hash_avx512(m, len, kRounds[r], d);
          sink += d[0];
        }
        const double t = (Now() - t0) / iters;
        if (t < best) best = t;
      }
      printf("%6d %7zu %10.1f %8.2f\n", kRounds[r], len, best * 1e9, len / best * 1e-9);
    }
  free(m);
  return sink == 12345;
}
