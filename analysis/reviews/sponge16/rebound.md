# crypt5/rebound: constructive attacks on B12 (`s16::HashBfly<12, 0, 2>`), 2026-12-11

Written by the rebound reviewer (subagent); saved by the main session, which verified pairs10 seeds 1, 3
and 7 with its own checker calling `HashBfly<N,0,2>` from the unmodified sponge16.h: equal digests at
NR 10, different at NR 11 and 12 (1792-byte messages, ~1020 differing bytes).
Tags: [measured] run and checked with the real HashBfly; [proven] exact algebra; [argued] reasoning
without a complete experiment.

## 1. Findings (most important first)

1. **Practical collisions from the real IV for 10 of 12 rounds** [measured]: `HashBfly<10,0,2>`, two
   1792-byte (two-block) messages with the same digest, 0.05-0.23 s on one core, 8/8 seeds. The
   first-block pair gives equal capacity after the permutation (internal collision); the second block
   cancels the rate difference. The 10-round construction also collides for NR 1-3 and 6-10; `attack9`
   covers every NR <= 9.
2. **Independent of the capacity value** [proven; measured for the IV]: free-start, semi-free-start and
   real-IV cost the same; collisions after any common prefix; Joux k-multicollisions in k runs.
3. **Margin: 2 rounds** [argued]. No attack on 11 or 12 rounds found; the extensions examined need an
   exact cancellation of >= 1024 dense bits two or more rounds past the last controlled layer (~2^-1024
   per characteristic), above generic 2^128 (digest) and 2^512 (capacity).
4. **The crypt4 bound (>= 64 active S-boxes at 12 rounds) is irrelevant here** [measured/proven]: the
   10-round pair has 2398 active S-boxes in rounds 0..9 at O(1) cost. A capacity collision needs only 2 of
   16 registers zero; register-level truncated patterns propagate with probability 1 (key copy + Feistel
   pair); all S-box conditions sit in rounds 3..6, whose values the attacker sets byte by byte.
5. **Structural causes, about one round each:**
   * (a) Rounds 0..2 (strides 1, 2, 4) never mix r0..r7 with r8..r15, and r0..r7 is all rate: 3 free
     rounds [proven].
   * (b) After a stride-2 round with activity in {0,1,4,5,8,9,12,13}, strides 4, 8, 1 never reach r14,
     r15: 3 free rounds at the end [proven].
   * (c) The Feistel pair self-cancel `F(x)^F(x^a) = rot2(a)` is solvable in microseconds for dense a, and
     the round-5/6 cancellations split into independent byte/column problems [measured].
6. **Mode and implementation** [measured]: padding injective, masked loads safe at a guard page, branches
   on length only, an independent reference matches `HashBfly`. No bug. Test gap: `sponge16/test.cc` never
   hashes with `HashBfly` (sponge tests use the pivot `Hash256`); no known-answer, reference or guard-page
   test.
7. **Permutation distinguisher (limited birthday), 10 rounds** [measured; generic bound argued]: input
   difference in r0..r7 (dimension 4096), output difference in {r0..r3, r8..r11} (dimension 4096), O(1)
   against ~2^2048 generic.
8. **Preimages** [argued]: rebound fixes differences, not values; MITM through the inverse still matches
   1024 capacity bits (2^512); generic digest preimage 2^256. Reduced versions up to ~4 rounds have easy
   preimages through the free rate half.

**Recommendation** [argued]: B12 is not acceptable at 12 rounds. At 16 rounds this attack still reaches 10
and each further round needs a dense uncontrolled cancellation (margin ~6). Optionally place one capacity
register in each half of every stride split (e.g. {r7, r8}): removes cause 5a, estimated 1-2 rounds,
untested. Count rounds against this attack, not against the byte-level differential bound.

## 2. 9-round construction (`attack9.cc`), real IV

Notation: F(x) = aesenc(x, 0) = L(S(x)) per block (L = MixColumns o ShiftRows); rot_k: block b of the
result = block b+k. Round 3: stride 8, rot2; round 4: stride 1, rot1; round 5: stride 2, rot2. x_k =
registers at the input of round 3; v_{k+8}, w_k at the input of round 4; r'' at the input of round 5.
States A, B differ only in x0 (by a0) and x2 (by a2).

* Rounds 0..2 free [proven]: fix the upper message (m8..m13), which fixes U = r8..r15 at round 3's input;
  any x0..x7 is reached by inverting rounds 2..0 on r0..r7 alone (redteam: 0/100 counterexamples).
* Round 3 self-cancel [measured]: v_{k+8} = F(U_{k+8}) ^ rot2(x_k) ^ RC, w_k = F(x_k) ^ v_{k+8}. The
  difference of w_k vanishes if F(x)^F(x^a) = rot2(a); with a dense in blocks {1,3} only, the conditions on
  a are 32 byte-wise DDT-compatibility checks (~10^5 trials), then x byte by byte from DDT lists. The lower
  quarter stays clean; v8, v10 carry d8 = rot2 a0, d10 = rot2 a2.
* Round 5 cancels r10, r11 (conditions derived exactly, verified by the run):
  C1: F(r11'') ^ F(r11''^rot3 a2) = rot1 a0;
  C2: F(r10'') ^ F(r10''^Δr10'') = rot2(ΔF(v8)) ^ rot1 a0, Δr10'' = ΔF(v10) ^ rot3 a2.
  With a0, a2 active only in blocks {1,3} both split by block with no circular dependency: blocks {0,2}
  r10'', r11'' from DDT lists, v10 = F^-1(r10''^r11'') exactly; blocks {1,3} r10'' bytes free, v8 bytes from
  DDT lists; v11 free (through x3) absorbs r11''. U8 (blocks 1,3) and U10 (blocks 0,2) reached block by
  block through the round-2 inputs r8, r10: U8_b = F(r8_b) ^ F(r12_b) ^ r8_{b+1}; only two blocks per
  register targeted, so no 128-bit fixed-point problem.
* Rounds 6..8 free [proven]: after round 5 activity {8,9}; strides 4, 8, 1 keep it inside
  {0,1,4,5,8,9,12,13}; round 9 (stride 2) pairs r12 with r14 and ends it.
* Trace (`attack9.log`): active registers after rounds 3..8: {8,10}, {8..11}, {8,9}, {8,9,12,13},
  {0,1,4,5,8,9,12,13} twice; after round 9 all 16.

## 3. 10-round construction (`attack10.cc`), real IV

* Two copies of section 2: left x0, x2, quarter r8..r11, blocks {1,3}; right x4, x6, quarter r12..r15,
  differences rotated by one block, blocks {0,2}. U targets share round-2 pairs (8,12), (10,14) and are
  all met: U12_b = F(r12_b) ^ r8_{b+1}, U8_b = F(r8_b) ^ U12_b; likewise 10, 14.
* Round 6 (stride 4) merges [measured]: activity after round 5 {8,9,12,13}; r12, r13 clean after round 6
  iff, byte by byte, S-difference(r12''' block b) = S-difference(r8'' block b+1) (and r13''' / r9''). Left:
  r8'', r9'' bytes still free (v9 via x1 shifts both; zero-difference blocks of v8 via free blocks of x0
  separate them): DDT lists. Right: block b of r12''' = F(r12''_b) ^ F(r14''_b) ^ r12''_{b+2}; block pair
  (b, b+2) solved with one random block and a column-by-column search (145-244 column trials per run).
* Rounds 7..9 free: after round 6 activity {8,9}; strides 8, 1, 2 keep it inside {0..3, 8..11}; round 10
  (stride 4, pairs (10,14), (11,15)) ends it.
* Trace: after rounds 3..9 {8,10,12,14}, {8..15}, {8,9,12,13}, {8,9}, {0,1,8,9}, {0,1,8,9},
  {0..3,8..11}; all 16 after round 10. Active S-boxes per round 0..11: 511 256 256 128 128 384 191 96 192
  256 | 510 1020. NR 4, 5 do not collide with this pair (right copy's capacity carries differences after
  rounds 3, 4, cancelled only in round 5); attack9 covers them.

## 4. Why 11 and 12 rounds resist this method [argued]

* The last 3 rounds of a capacity collision must be a probability-1 register pattern; before them some
  round must cancel activity in a set fixed by the stride phase: round 6 for NR 10, round 7 for NR 11
  (upper half clean after it), round 8 for NR 12 (every register with bit 1 set clean after it).
* Values are set byte by byte at the inputs of rounds 3, 4, 5. The round-6 merge works because block b of
  a round-5 output contains a raw byte-wise term r''_{b+2} that is still free; round-7 inputs have no such
  term (they are F of round-6 values already fixed by the round-6 conditions).
* NR 11: every pattern checked needs an exact match of >= 1024 bits between dense differences at round 7
  or later (e.g. Δr10 = Δr11 = 0 after round 9): ~2^-1024 as a characteristic.
* Digest-only collisions: NR 11 needs a clean lower half after round 7, NR 12 clean even registers after
  round 8: dense uncontrolled cancellations, nothing beats generic 2^128.
* Degrees of freedom are not the limit: a few thousand bits remain free after the 10-round solution (U9,
  U11, U13, U15, r12a, r13a, DDT-list choices). A third inbound would need a way to set round-7 values
  locally; none found. Not excluded.

## 5. Mode and implementation (`redteam.cc`, `redteam.log`, all PASS)

* Independent byte-level reference from the spec text matches `HashBfly<12,0,2>` on lengths 0..2700 and
  NR 1, 9, 10, 16 at length 1900: 0 mismatches.
* Padding: m, m||00, m||01, m||80, m||81 pairwise different for lengths 0..1999; injective by
  construction (0x01 marks the end, 0x80 the last rate byte, length 895 gives 0x81); a full final block is
  followed by a padding-only block.
* Masked tail loads: lengths 0..2000 ending at a PROT_NONE page and n = 0 with the pointer at the guard
  page: no fault, same digests. Minor: `m + 64*i` past the end forms an out-of-object pointer (formally UB,
  harmless in practice).
* Constant time [argued, code read]: branches/masks depend only on n; AES instructions only.
* No length extension: digest is 256 of 7168 rate bits; the capacity is never output.
* IV and constants: the attack takes the capacity as input, so the IV is neither weakness nor defence; the
  same RC schedule per block is normal; the constant on one pair did not hinder the attack (round-3 pair
  (0, 8) carries RC3 and is part of it).
* `sponge16/test.cc` coverage: round-trips PermuteBfly/InvertBfly (NR 1, 5, 8, 12 B2 0; NR 7, 12 B2 1);
  its padding and empty-message tests use the pivot `Hash256`, so HashBfly is never hashed; missing a
  HashBfly known-answer test, a reference comparison, and a guard-page/ASan run.

## 6. Files and reproduction

    cd results/crypt5/rebound
    g++ -O2 -std=c++17 -march=znver5 -I ../../.. -o attack10 attack10.cc   # same for attack9, check, redteam
    ./attack10 SEED pairs10        # writes pairs10/coll_nr{9,10}_seedSEED.txt
    ./check 10 pairs10/coll_nr10_seed1.txt

aesb.h (byte-level model, self-checked against the intrinsics), attack9.cc/.log/pairs9/ (NR 1..9, seeds
1..8), attack10.cc/.log/pairs10/ (NR 9, 10, seeds 1..8), check.cc (all 88 pair files pass), redteam.cc/.log.
One thread, under a second per run; rng.h (xoshiro256** seeded through splitmix64).
