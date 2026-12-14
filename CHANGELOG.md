# Changelog

All notable changes to this project are listed here. Any version that
changes the output of the function changes the test vectors.

## Unreleased

No change to the function or the library.

* candidates/sponge16: an experimental version 2 candidate, a sponge on a
  bijective 8192-bit permutation (AES-round Feistel pairs in a butterfly),
  with a portable reference, an AVX-512 implementation, tests and
  `make candidates`. Not built by CI.
* analysis/reviews/sponge16: four reviews of its 12-round version
  (differential, linear, structural, rebound): practical collisions at 10
  rounds, three of which are in candidates/sponge16/collisions, and a
  probability-1 distinguisher of the 12-round permutation.
* ANALYSIS.md section 13, README: pointers to the candidate.
* candidates/sponge16, round B: the permutation's key copy is now the
  S-box output of the giving register, rotated and ShiftRows-shuffled (one
  VPERMB per pair), and the giving register alternates by 4-round block. The
  AVX-512 code needs AVX512VBMI. The domain word gains `1 << 48`, so the
  digests change. Round A stays in the reference as
  `sponge16_hash_round_a_ref`, and its 10-round collisions are still checked.
* analysis/reviews/sponge16/round-b.md: round A at 16 rounds, the S-boxed key
  variants, and round B (11-round permutation property instead of 13;
  cheapest one-round cancellation steps 2^56 / 2^88 instead of 2^32 / 2^40;
  collision margin in rounds unchanged at 3 to 6).

## 0.1.0 (version 1) - 2026-10-27

New function version: the test vectors change. The step, the constants, the
padding and the fold are those of version 0.

* Domain word in the initial value (version, keyed flag, hashed-key flag, key
  length, digest length): the unkeyed hash, keyed hashes with every key length
  (an empty or all-zero key included) and the 256-bit and 64-bit digests are
  separate functions.
* Keys are byte strings of any length; keys longer than 64 bytes are hashed
  first.
* The products are formed after the second step of an absorption and xored in
  after the third (the next absorption's first step, or the first final
  step), which removes the unkeyed attacker's control over them.
* API: `pikaseko256_unkeyed`, `pikaseko256_keyed`, `pikaseko64_unkeyed`,
  `pikaseko64_keyed`, `pikaseko256_init_unkeyed`, `pikaseko256_init_keyed`,
  `pikaseko64_init_unkeyed`, `pikaseko64_init_keyed`, `pikaseko256_update`,
  `pikaseko256_final`, `pikaseko64_final`; digests as bytes. The per-
  implementation functions moved to the internal header `src/pikaseko256_impl.h`.
* Key material is wiped after use.
* Python reference, SPEC, ANALYSIS and paper updated; the version 0 reviews
  are kept and marked as such.

## 0.0.2 (version 0) - 2026-10-27

Same function and test vectors as 0.0.1.

* Paper (paper/pikasekohash.md) describing the design and its analysis.
* Statistical results of the final design in analysis/results/statistics.txt.
* Security targets per mode (ANALYSIS.md); figure of the step (docs/step.svg).
* The analysis entry points `pikaseko256_steps` and `pikaseko256_steps_portable`
  moved to `include/pikaseko256_analysis.h`.
* Streaming interface: `pikaseko256_init`, `pikaseko256_update`,
  `pikaseko256_final` and their `_portable` versions, sharing one context type.
  Output unchanged.
* Run-time CPU dispatch: `pikaseko256`, `pikaseko256_unkeyed`, `pikaseko64`,
  the streaming functions and `pikaseko256_steps` now pick the AVX-512 or the
  portable code and work on every CPU and in every build. The AVX-512 code is
  available by name with the suffix `_avx512` (API change: these were the
  unsuffixed names). `pikaseko256_uses_avx512()` reports the choice.
* AVX2 + VAES and AES-NI implementations (`src/pikaseko256_simd.h`), chosen
  by the dispatch on x86-64 CPUs without AVX-512; `pikaseko256_implementation()`
  names the choice; `bench --impl` measures any of them.
* ARMv8 (AArch64, little-endian) implementation with AESE/AESMC, chosen by the
  dispatch when the CPU has the AES extension. The build flag for portable-only
  builds is now `PIKASEKO256_PORTABLE_ONLY` (the old `PIKASEKO256_NO_AVX512` is
  still accepted); the CMake option is `PIKASEKO256_SIMD`.
* MSVC: the sources, benchmarks and tools build with MSVC (CMake), with the
  x86 implementations; Windows CI job.
* `make fuzz`: libFuzzer target comparing every implementation (one-shot and
  streaming) with the portable one under ASan and UBSan; run in CI.
* Python reference implementation from the specification (`ref/pikaseko256.py`,
  `make test-python`): reproduces all test vectors and the checksum; run in CI.
* Cryptanalysis challenges on reduced versions (analysis/challenges.md); the
  Python reference computes them (`--final`, `absorb`).
* Faster short messages without AVX-512: the AVX2, AES-NI, ARMv8 and portable
  code start the unkeyed hash from the precomputed state after step 0 and set up
  the key with vector operations (AVX2 unkeyed 93 to 85 ns, keyed 160 to 101 ns;
  portable 6.1 to 5.4 µs). Output unchanged.
* One benchmark for every implementation and platform (`bench --impl`): the
  iteration count is set by time, it reports the median, the minimum and the
  spread, and prints the cpufreq governor; `bench_portable` is gone
  (`make bench-portable` runs `bench --impl portable`).
* Guard-page test: messages that end at, or start right after, an inaccessible
  page, for every implementation (POSIX systems).
* `pikaseko256_key_from_bytes` and `pikaseko256_digest_to_bytes`: byte forms
  of the key and the digest, independent of the host byte order.

## 0.0.1 (version 0) - 2026-10-26

Initial public release.

* Specification of PikasekoHash-256 version 0 (SPEC.md) with test vectors.
* AVX-512 + VAES implementation and a portable C implementation without
  tables, bit-identical on every platform.
* Tests, benchmark, statistical battery, diffusion tool and a checker for
  the published one-step collision pairs.
* Security and quality analysis (ANALYSIS.md) and five review reports
  (analysis/reviews/). Known: free-start collisions are practical; the
  semi-free-start question is open. Experimental; not for production
  cryptographic use.
