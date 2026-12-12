# crypt4: differential bounds for the sponge16 butterfly permutation (2026-12-11)

Object: `PermuteBfly<NR, 0>` in `sponge16/sponge16.h` (per stride pair (i, j = i | s):
`r_j = aesenc(r_j, rot1/rot2(r_i))`, `r_i = aesenc(r_i, r_j)`; strides 1, 2, 4, 8). Model:
`bfmodel.py`, the byte-level truncated model of `results/crypt2/differential/tdiff.py` (one S-box per
active byte entering an AES round, MixColumns branch number 5, truncated xor, constants cancel), CP-SAT,
4 workers on a shared machine (load ~185). "Proven" = bound reached by the solver; it bounds single
characteristics with AES S-box DP <= 2^-6, clustering ignored.

| rounds | phase 0 | phase 1 | phase 2 | phase 3 | status |
|---|---|---|---|---|---|
| 1 | 1 | 1 | 1 | 1 | optimal |
| 2 | 6 | 6 | 6 | 6 | optimal |
| 3 | >= 16 (best 18) | >= 16 (18) | >= 16 (18) | >= 17 (18) | 1500 s, open |
| 4 | >= 16 (best 33) | >= 17 (43) | >= 17 (33) | >= 18 (36) | 2400 s, open; 3+1 composition gives 17 |

Composition: the permutation is a bijection, so a nonzero difference never vanishes and the bound of
consecutive round blocks adds up (any phase, take the minimum: 1, 6, 16).

| NR | proven bound | probability per characteristic | composition |
|---|---|---|---|
| 8 | >= 38 | <= 2^-228 | 3 + 3 + 2 |
| 12 | >= 64 | <= 2^-384 | 4 x 3 |
| 16 | >= 81 | <= 2^-486 | 5 x 3 + 1 |

Cheapest 2-round trail (6): four diagonal bytes in r_j collapse through MixColumns to one byte, which the
Feistel copies into r_i through the key without an S-box. The key copy is the structure's cheap edge.

Inverse diffusion (`sponge16_diffusion 256 inv`): random-like per-bit statistics after 6 rounds
(forward: 8).

## What this does and does not cover

* Covers: single differential characteristics of the permutation, any input/output difference, so in
  particular internal-collision trails of the sponge (rate-only input and output differences).
* Does not cover: rebound / message modification. In crypt3 a chosen state solved ~90 S-boxes of one F175
  step in O(1). Here the step is bijective (no one-step collision exists), but an inbound phase will still
  make some rounds free. A rough allowance of 3-4 free rounds leaves 12-13 outbound rounds at NR 16
  (>= 64-65 S-boxes) and 8-9 at NR 12 (>= 38-48). Not modelled: clustering, linear trails (the dual model
  is the next run), integral / invariant-subspace properties (the B2 1 block invariant shows the type),
  algebraic degree.
* The 3- and 4-round solves did not close; longer runs or the decomposition used in crypt3 (HiGHS on
  pieces) would raise the 3-round bound to at most 18 and the 4-round one to at most 33.
