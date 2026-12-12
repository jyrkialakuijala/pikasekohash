# crypt5 / structural: B12 (`s16::HashBfly<12, 0, 2>`, `PermuteBfly<12, 0>`) (2026-12-11)

Written by the structural reviewer (subagent); saved by the main session, which re-ran `pairs12.cc`
and reproduced section 1's probability-1 result (100000/100000 pairs, same 12 output bytes).
`common.h` mirrors `BflyRound` (B2 0); `rt.cc` checks it against `PermuteBfly<12,0>` (100/100) and that
`Bwd` inverts it. xoshiro256** seeded through splitmix64. Build:
`g++ -O2 -std=c++17 -march=znver5 -I <development repository> -I . X.cc -o X`.

## 1. The full 12-round permutation has an O(1) distinguisher (inside-out)

Middle = boundary between rounds 4 and 5, one active byte of r0 (every byte of r0 and every phase
behaves alike: `truncsearch.txt`, `intsearch.txt`).

* Probability-1 truncated differential [measured, 1e5/1e5 pairs, `pairs12.cc`, outputs from
  `PermuteBfly<12,0>`]: input difference zero in 512 fixed bytes (two of four blocks in every register),
  output difference zero in r15 bytes 52..63 (96 bits). Generic cost about 2^48 [argued].
* Zero-sum over 2^8 states [measured, `zerosum12.cc`]: 512-519 input bytes and 44-51 output bytes
  (r15: 32, r13: 12) sum to zero; about 4 each expected by chance.
* 13 rounds with 2^16 states [measured, `zs 13 5`]: two active bytes in one column of r0; 512 input and
  16 output bytes sum to zero.
* Directions [measured, `integral.cc`, `trunc.cc`, `int32_col_r0.txt`]: forward integral 7 rounds at 2^8,
  8 rounds at 2^16, 2^24, 2^32 (34 bytes at 8 rounds; 5 at 9 rounds = noise); forward zero-difference
  truncation 7 rounds; backward 5 rounds for 2^8..2^24. Combined 7 + 5 = 12 and 8 + 5 = 13. Search over
  phases, registers, single bytes and linked byte pairs: maximum 12 rounds at 2^8. No probabilistic 13th
  round (largest Pr[zero difference] 0.0045 against 0.0039 random).
* Why [argued]: one S-box layer per round: r_j' = A(r_j) ^ rot(r_i), r_i' = A(r_i) ^ A(r_j) ^ rot(r_i)
  (plus constants). The key-copy edge has no S-box: r0 -> r1 -> r3 -> r7 -> r15 is four copy edges, so a
  byte of r0 reaches r15 after 4 rounds through zero S-boxes (r15 is always the second branch). Full
  diffusion: 8 rounds forward; 6 backward (rotA is the only block mixer; after 5 inverse rounds every
  register is still confined to two blocks). 12 < forward + backward diffusion. The README's "1.5x
  margin over 8 rounds" counted one direction only.
* Consequence: no ideal-permutation argument for the sponge at NR 12. NR 16 leaves about 3 rounds over
  the 13-round zero-sum. No way found to start the trail from sponge inputs: its input difference is
  active in r14 and r15 (capacity).

## 2. Symmetries

* Column rotation x block rotation (Z4 x Z4, same on all registers): all 15 nontrivial maps commute with
  the constant-free round in all 4 phases [proven, measured `sym.txt`]. None of the 64 RCs is invariant
  under any of them [measured]. Self-difference forward: 2, 4, 8, 16 registers after 1-4 rounds
  (128/255/510/1020 bytes); backward 1, 3, 7, 15 (`symback.txt`); inside-out 3 + 4 = 7 rounds with
  probability 1. The constant injects a dense 64-byte self-difference every round [argued].
* Index xor i -> i^c is not a symmetry even without RC: it commutes in 4 - popcount(c) of the 4 phases
  [measured]; the only register permutation commuting with all four strides is the identity [proven].
  The comment in `sponge16.h` claiming it commutes with every stride is wrong (harmless).
* No block potential: cycle sum rotA (1 or 2) + 0 is nonzero; a one-byte difference reaches all 1024
  bytes in 8 rounds [measured].

## 3. Slide

Without RC: Round_{R+2}(rho2 x) = rho2(Round_R(x)), rho2 = 4-bit index rotation by 2 [measured 4/4,
proven]; one step R -> R+1 fails because rotA alternates. So the constant-free permutation is
(rho2^-1 o H)^6 with H = 2 rounds [proven]. RCs are distinct and dense: slid self-difference 128, 256,
510, 1021 bytes after 1-4 rounds [measured]. Slide attacks on the sponge need a period in the constants;
there is none [argued].

## 4. Degree and cubes

* Forward upper bound <= 7^R; with Boura-Canteaut (n = 8192): 7, 49, 343, 2401, 7365, 8074, 8175, 8189,
  8190 [proven]. The inverse round has two S-box layers (degree <= 49^R). Degree alone under 2^512 gives
  only a 4-round zero-sum (3 forward + 1 backward).
* Byte-level degree model (`degmodel.cc`, sound): reproduces 7 forward / 5 backward; one block of r0
  active (2^128): 8 + 5 = 13 rounds, all phases (`degmodel.txt`); a whole register active gives fewer.
* Digest of `HashBfly<N,0,2>`, digest bits summing to zero in all 12 backgrounds:

| cube | N=4 | N=5 | N=6 | N=7 |
|---|---|---|---|---|
| one byte (d=8) | 128 | 0 | 0 | 0 |
| bit 0 of 8 bytes in one block of r0 (d=8) | 129 | 0 | 0 | 0 |
| bit 0 of byte 0 of 8 registers (d=8) | 128 | 128 | 0 | 0 |
| 16 bits, one per register (d=16) | 256 | 128 | 128 | 0 |
| 24 bits, one per register (d=24) | 256 | 256 | 128 | 0 |
| 24 random bits (d=24) | 256 | 256 | 128 | 0 |

Byte integrals on the digest end at N = 4-5. The digest is r0 after the stride-8 round: digest blocks
0-1 = A(r0)[0,1] ^ A(r8)[0,1] ^ r0[2,3] ^ RC [proven].

## 5. Other structure

* Copy-edge identities: r_i' ^ r_j' = A(r_i) and r_j' ^ rotA(r_i) = A(r_j) ^ c [proven]; the same edge
  the crypt4 cheapest trails use.
* Backward block confinement: a one-byte difference covers 1, 2, 2, 2, 2 blocks per register after 1-5
  inverse rounds, then 4 [measured].

## Suggestions (not measured)

* Size NR from forward + backward diffusion + integral allowance: 8 + 6 + 1-2, i.e. NR 18-20.
* Or remove the S-box-free copy path: key with A(rot r_i), or alternate which branch of a pair is
  updated first. Re-check any change with `truncsearch` and `intsearch` (under a second each).

## Files

common.h, rt.cc; sym.cc/.txt, symback.cc/.txt; integral.cc, integral_runs.txt, int32_col_r0.txt;
intsearch.cc/.txt, trunc.cc/trunc_r0_M5.txt, truncsearch.cc/.txt; pairs12.cc/.txt, zerosum12.cc, zs.cc;
hashint.cc, cube.cc, cube24_regs.txt, cube24_rand.txt; degmodel.cc/.txt.
