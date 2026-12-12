# crypt5/linear: linear trails of the sponge16 butterfly permutation, B12 = `HashBfly<12, 0, 2>` (2026-12-11)

Viewpoint: linear cryptanalysis (single-trail correlation bounds in a byte-level truncated model, linear-hull caveats), plus differential-linear.

Labels:
- [proven]: in the stated truncated model, by a CP-SAT optimum or a proven dual bound.
- [measured]: on the real code.
- [argued]: reasoning, not computed.
- [from memory]: not checked here.

## Findings (most important first)

1. **12-round permutation: at least 57 active S-boxes per linear trail.** That is |corr| ≤ 2^-171 per trail, so data ≥ 2^342 [proven; composed as 4 + 4 + 4 rounds from 4-round blocks of at least 19 at phase 0; rounds 0, 4 and 8 all start at phase 0]. That is above 2^256 for a single trail. Under an AES-like linear-hull discount (finding 6) it drops to about 2^251 [argued]. 8 rounds: at least 38 (2^228). 16 rounds: at least 76 (2^456).

2. **Message to digest, one permutation call: at least 166 active S-boxes, |corr| ≤ 2^-498** [proven]. This is rounds 0–7 (at least 38) plus the last 4 rounds with the output mask on the digest only (at least 128).
   - The digest restriction is very costly for the attacker. With the output mask on r0 bytes 0..31 only, the last 1/2/3/4 rounds cost at least 2, 20, 68 and 128 S-boxes; the first three are optimal, the last is a 2100 s dual bound with best trail 196.
   - Restricting the input mask to the rate costs nothing: the first 1 and 2 rounds still cost 1 and 5.
   - No linear distinguisher from message to digest comes close to 2^128 or 2^256.

3. **Linear is the weak direction.** Optimal trails cost 1, 5 and 10 S-boxes for 1, 2 and 3 rounds at every phase [proven]. The differential numbers from crypt4 are 1, 6 and at least 16.
   - The cheap edge is the dual of the differential one. The new r_j is used twice (output and key of r_i), and so is r_i (its own AES and the key of r_j). A mask on a full MixColumns column therefore passes through the key path with no S-box.
   - The 3-round optimum is 4 + 1 + (1+4): one byte → 4 S-boxes → column → copied through the key → 1 S-box → column → key → 1 S-box, with 4 S-boxes on the other side (`perm3_p0.log`).

4. **4 rounds: at least 19 / 19 / 18 / 19 at phases 0 / 1 / 2 / 3** [proven dual bounds; the solves did not close]. The best trails found cost 72 / 53 / 97 / 32, so the true minimum is between 18 and 32. Closing the gap to about 25 would raise the 12-round bound to about 75.

5. **Model validated on the real code** [measured; `lincheck.cc`, xoshiro256** from rng.h, `BflyRound<0,0>` and `<0,1>`].
   - **1-round trail:** all 16 block/column copies measure |corr| = 0.12493 against a predicted 2^-3, signs correct (2^24 samples).
   - **Best 2-round trail (5 S-boxes):** masks a1 = 0x01, u1 = 0x48; round-0 S-box input masks 2d, 2d, 39, 34. Predicted ±2^-15.00 per copy. Measured sign-aligned mean 2^-15.01 (ratio 0.993, 11σ, 2^33 samples), with all 16 signs as predicted (they depend on the RC[0] bits).
   - The hull of this approximation is a single trail, because every intermediate byte mask is forced [argued]. The measurement agrees.

6. **Linear-hull caveat** [argued; AES numbers from memory].
   - For AES, the exact 2-round maximum expected linear probability (MELP) is about 1.64 × 2^-28, against 2^-30 for the best trail: about 2^1.7 of clustering.
   - The proven 4-round AES MELP bound is about 1.88 × 2^-110, against 2^-150 per 25-S-box trail. That is about 4.4 instead of 6 bits of linear probability per S-box.
   - **Applied to B12:** 57 × 4.4 ≈ 251, so a full-state distinguisher needs about 2^251 data. The single-trail margin over 2^256 does not survive this discount at 12 rounds. It does at 16 rounds (about 334 bits) and for the sponge (about 730 bits).
   - **Why hulls could be larger than in AES:** the key forks give extra paths with the same S-box count. The 16 block/column copies of a trail are disjoint and do not merge into one hull.

7. **Differential-linear** [composed proven bounds; attack model argued].
   - Bias ≤ p·q², with p from crypt4 and q from here, minimised over every split of the 12 rounds. Bias is at most 2^-294 with no free middle rounds, 2^-264 with 1 and 2^-240 with 2.
   - The worst split always uses 1 differential round; the free middle rounds model a DLCT-style connection.
   - Data is about bias^-2, at least 2^480. Not competitive with plain linear.

8. **Side remark on the README's symmetry claim** [argued].
   - README and sponge16.h say i → i^c commutes with every stride. For c ≠ 0 it does not.
   - When c has bit s, the map swaps the key-giver and keyed roles in the stride-s pairs. The pair map (x_i, x_j) → (F(x_i)^F(x_j)^A x_i, F(x_j)^A x_i) is not symmetric in i and j, so there is no register-xor symmetry.
   - The solver did not use one. The round constant is still needed against the all-equal state.

## Data a linear distinguisher needs

A trail with correlation c needs about c^-2 samples. AES S-box |corr| ≤ 2^-3 [maximum LAT entry 16 of 128, from memory; the best 1-round trail on the real S-box in `design.py` reaches exactly 2^-3]. So n active S-boxes need data ≥ 2^(6n): n ≥ 22 against 2^128, n ≥ 43 against 2^256.

| setting | rounds | S-boxes [proven] | data per trail | beats 2^128? | beats 2^256? |
|---|---|---|---|---|---|
| permutation, full state | 12 | ≥ 57 | ≥ 2^342 | yes | yes (about 2^251 with hull discount: marginal) |
| sponge, rate in, digest out | 12 | ≥ 166 | ≥ 2^996 | yes | yes |
| permutation | 8 | ≥ 38 | ≥ 2^228 | yes | no |
| permutation | 16 | ≥ 76 | ≥ 2^456 | yes | yes |

- From the public IV nothing is secret, so row 1 is a property of the permutation (known-key style), not an attack on a security claim.
- Row 2 is what an attacker who sees only digests can use.
- Trails across two calls go through at least 24 rounds.

## Method

### Model (`linmodel.py`)

The round, per pair (i, j = i | s), with F = MC·SR·SB, A = rot1 (even rounds) or rot2 (odd rounds), and c = RC[R] on the pair of r0:

```
k   = A(x_i) ^ c
y_j = F(x_j) ^ k
y_i = F(x_i) ^ y_j
```

Masks propagate backwards from the output masks b_i, b_j. A fork becomes a mask xor; an xor becomes a three-way branch with equal masks.

- **y_j fork** (output and key of y_i): the mask inside the round is m = b_i ^ b_j.
- **Key xor of y_j:** the F(x_j) output mask and the key mask are both m.
- **Key xor of y_i:** the F(x_i) output mask is b_i.
- **x_i fork** (its own F and the key A(x_i)): mask(x_i) = γ(b_i) ^ A^T(m), where A^T rotates the blocks back by R.
- **x_j** feeds only F(x_j): mask(x_j) = γ(m).
- **γ:** one S-box per nonzero byte. Per MixColumns column, the 4 output-mask bytes and the 4 S-box bytes feeding that column through ShiftRows are either all zero or at least 5 nonzero (MC^T has branch number 5).
- **Truncation:** xor allows any cancellation; constants only change signs; one boolean per byte.
- **Solver:** CP-SAT, using OR-tools from crypt2/differential/pylib and the helpers in tdiff.py, with 3 workers.
- **Symmetry:** block- and column-rotation symmetry is broken when the masks are unrestricted.

Every real trail is a feasible point of the model, so optima and dual bounds are lower bounds on active S-boxes.

**Composition:** a nonzero output mask forces a nonzero input mask. If m = 0 then b_i ≠ 0 and x_i = γ(b_i) ≠ 0; if m ≠ 0 then x_j ≠ 0. So bounds of consecutive blocks add. `compose.py` runs a dynamic program over blocks of 1–4 rounds with per-phase bounds.

**Sponge variants:**
- `dout`: the output mask is only on r0 bytes 0..31.
- `din`: the input mask is zero on r14 and r15.
- No symmetry breaking in either.

### Value-level checks

- **`design.py`** builds concrete masks and predicts each copy's signed correlation, using the real AES S-box LAT, a bit-level MC^T (checked against w·MC(x) = MC^T(w)·x on random inputs) and the RC[0] bit in the sign. It writes 16 block × column copies of each trail to `masks.txt`.
- **`lincheck.cc`** runs the real round on random states. r0..r3 (the dependency cone) are fresh each sample; r4..r15 are refreshed every 4096 samples; 2 threads.
  Build: `g++ -O2 -std=c++17 -march=znver5 -I <development repository> -pthread lincheck.cc -o lincheck`.

## Logs

| file | content |
|---|---|
| `perm2_p*.log`, `perm3_p*.log` | 2 and 3 rounds, all phases: optimal at 5 and 10, with trails |
| `perm4_p*.log` | 4 rounds: dual bounds 19 / 19 / 18 / 19 (1500 s at phase 0, 700 s at the others) |
| `dout1..4.log` | digest-only output, last 1–4 rounds: 2, 20, 68 (optimal), ≥ 128 (best 196) |
| `din1..2.log` | rate-only input, first 1–2 rounds: 1, 5 |
| `lincheck_r1.log`, `lincheck_r2.log` | measured correlations |
| `compose.log` | composed bounds and differential-linear splits |
| `lindec.py` | decision variant: "at most 24 S-boxes in 4 rounds" was UNKNOWN after 900 s, not used |

Other files: `linmodel.py`, `design.py`, `masks.txt`, `lincheck.cc`, `compose.py`, `run3.sh`, `run4.sh`, `runsponge.sh`.

## Not done

- **4-round bound not closed.** The next step would be a decomposition by per-round cost profile.
- **No hull computation.** The expected-linear-probability sum over truncated patterns was not computed.
- **Zero-correlation and integral properties not modelled.** Probability-1 propagation lasts until every byte is reached: about 6 rounds backwards and 8 forwards. A zero-correlation hull for an 8192-bit state needs codebook-scale data [argued].
