# crypt5 / differential: truncated-differential bounds for B12 (butterfly sponge, 12 rounds)

Target: `s16::HashBfly<12, 0, 2>` (`PermuteBfly<12, 0>`, rate r0..r13, capacity r14, r15, digest = bytes
0..31 of r0). Model: the byte-level truncated model of `results/crypt2/differential/tdiff.py` / `crypt4/bfmodel.py`
(one S-box per active byte entering an aesenc, MixColumns branch number 5 per column, truncated xor, round
constants cancel). A bound of N active S-boxes means every single differential characteristic has probability
<= 2^-6N (AES S-box DP <= 2^-6). Clustering is ignored. Labels: [proven] = HiGHS closed the gap, or a
composition or decomposition of closed results, in this model; [measured]; [argued]; [from memory].
At most 3 solver threads were used at any time.

## 1. Findings, most important first

1. **Rebound-style outbound bound, the key number [proven, composition]**. Internal collision: input difference
   only in r0..r13 at X_0, capacity difference zero at X_12. k consecutive rounds, placed anywhere, are given
   away for free (inbound). The table gives the minimum outbound cost over all placements:

   | free rounds k | min outbound S-boxes | probability per characteristic | worst placement: backward \| free \| forward |
   |---|---|---|---|
   | 0 | **>= 107** | 2^-642 | [0..3] start-cond + [4..8] + [9..11] end-cond = 33 + 48 + 26 |
   | 1 | >= 87 | 2^-522 | [0..3] \| 4 \| [5..6] + [7..11] = 33 + 6 + 48 |
   | 2 | **>= 72** | 2^-432 | [0..2] \| 3..4 \| [5..6] + [7..11] = 18 + 6 + 48 |
   | 3 | **>= 60** | 2^-360 | [0..1] \| 2..4 \| [5..6] + [7..11] = 6 + 6 + 48 |
   | 4 | **>= 55** | 2^-330 | [0] \| 1..4 \| [5..6] + [7..11] = 1 + 6 + 48 |
   | 5 | >= 50 | 2^-300 | [0] \| 1..5 \| [6] + [7..11] |
   | 6 | >= 39 | 2^-234 | [0..3] \| 4..9 \| [10..11] |

   With up to 6 free rounds, every bound is far below the generic collision costs (2^-128 for the 256-bit
   digest, 2^-512 for the capacity). These are lower bounds obtained by composing window bounds. Every worst
   placement contains a cheap 1- or 2-round fragment (1 or 6 S-boxes) cut off by the free rounds. That cheapness
   comes from the composition method, so the true outbound costs are probably higher. Full table: `compose.log`.
2. **12-round permutation [proven]: >= 102 active S-boxes** (crypt4 had 64): [0..1] + [2..6] + [7..11] =
   6 + 48 + 48 (2^-612). Three phase-0-aligned 4-round blocks also give >= 99 = 3 x 33.
3. **Per-window bounds [proven]** (minimum over phases unless stated):

   | rounds | bound | status | crypt4 |
   |---|---|---|---|
   | 1 | 1 | optimal | 1 |
   | 2 | 6 | optimal | 6 |
   | 3 | **18** | optimal, all 4 phases (HiGHS 17-30 s each) | >= 16 (open) |
   | 4, phases 0/2 | **33** | optimal (HiGHS 2202 s on the 8-register coset) | >= 16 |
   | 4, phases 1/3 | **>= 28** (best found 33) | grid decomposition; direct HiGHS for 2400 s reached only bound 19 | >= 17 |
   | 5 | **48** | optimal, all phases (grid lower bound 48 + trails of 48 at phases 0 and 1) | - |
   | 3, forward, capacity-zero end (rounds 9..11) | **26** | optimal (vs 18 with no end condition) | - |
   | 4, forward, capacity-zero end (rounds 8..11) | **36** | optimal (grid LB 36 + a trail of 36; vs 33 with no end condition) | - |
   | 5, backward, capacity-zero start (rounds 0..4) | >= 48 | grid; no gain over no condition | - |
   | 4, forward, digest end (rounds 8..11) | >= 28 (grid) | below the unconditioned 33, so no gain | - |

   Composing windows: 8 rounds >= 66, 10 rounds >= 96, 12 rounds >= 102 (`compose.log`).
4. **The sponge end conditions buy little [proven]**. A capacity-zero output raises the last 3 rounds from 18
   to 26 and the last 4 from 33 to 36. A capacity-zero input changes nothing up to 5 rounds. The reason is the
   coset lemma (section 2.1): an n-round window with a free end has only n-1 constrained transitions. Those
   couple only registers within one coset, so the condition costs nothing as long as some coset avoids
   r14/r15. The optimal 36 trail simply ends in r0, r4, r8, r12.
5. **Digest collision (zero difference only in bytes 0..31 of r0 at X_12) [proven]**. The numbers are the same as
   for the internal collision, except that the last 3-round window bound is 18 instead of 26:
   - no inbound: >= 102;
   - k = 1: >= 84;
   - k = 2: >= 72;
   - k = 3: >= 60;
   - k = 4: >= 55.

   The near-collision freedom lowers no bound, because the unconditioned window bounds already allow any output
   difference. It only removes the small gain from the end condition.
6. **Trail structure [argued, read from the optimal trails]**:
   * *Key copy edge*: `r_j = aesenc(r_j, rot(r_i))`, `r_i = aesenc(r_i, r_j_new)`. If Δr_i = 0, the pair's
     outputs are equal, Δr_i' = Δr_j', copied through the key with no S-box. If Δr_j = 0, the difference of r_i
     is copied into r_j', rotated by one or two blocks, also with no S-box. Every optimal trail uses this edge.
   * *Diagonal collapse*: a full diagonal (4 bytes) in r_j collapses through MixColumns to one byte, which then
     appears in both r_i' and r_j'. This is the 2-round optimum, 6 = 4 + 2.
   * *Block cancellation*: a full 16-byte block in r_i is rotated into the key, and its copy is cancelled in r_j'
     by the aesenc output of r_j (X1 -> X2 below). The optimal 5-round trail (phase 0) costs
     10 + 20 + 4 + 2 + 12 = 48 (`ub5_p0_mid4.log`):
     ```
     X0 (10): r4 block 0 column 0 (4); r5 1 byte; r6 1 byte; r7 one diagonal (4)
     X1 (20): r4 all of block 0 (16); r6 block 2 column 0 (4)
     X2 (4):  r4 one diagonal
     X3 (2):  r0, r4 one byte each (same position)
     X4 (12): r0, r4: one column + 1 byte each; r8, r12: 1 byte each
     ```
     The 3-round optimum (4 + 2 + 12, `trail3_p0.log`) is its tail: one diagonal -> one byte in two
     registers -> 2 x (column + byte) + 2 copies. The cheapest state is always "one byte in two registers"
     (w = 2), in the middle of a window. The optimal capacity-zero 3-round end window (`trailF3_p1.log`,
     20 + 4 + 2) is the same pattern reversed: all its cost comes before the end.
   * None of this yields a cheap long trail. Window bounds grow 1, 6, 18, 33, 48, about 15 per round from
     round 3 on, and a one-byte state costs >= 4 before it and >= 12 after it.
   * What the composition does not check, and what a rebound would need: the inbound must actually connect
     the two outbound parts, and the split bound relaxes that. In the real sponge the attacker controls only 14
     of the 16 registers at X_0 (the capacity is fixed). So the only inbound reachable directly with message
     freedom is one at the start (a = 0), and there the bounds are higher: k = 2: >= 96, k = 3: >= 84,
     k = 4: >= 74 (column a = 0 in `compose.log`) [argued: placement; proven: numbers]. A middle inbound needs a
     match on the 1024-bit capacity at X_0 [argued].

## 2. Method

### 2.1 Structural lemmas (exact, used everywhere)

* **Cost = sum of state weights** [proven, from the definition]: each register passes through exactly one
  aesenc per round, so the S-boxes of round t are the active bytes of the state X_t entering that round. The
  cost of rounds [x, y) is `sum_{t=x}^{y-1} wt(X_t)`.
* **Free last transition**: X_{y-1} needs no outgoing transition unless an end condition sits on X_y, because
  every X_{y-1} has a successor. An n-round window therefore has n-1 constrained transitions (n with an end
  condition).
* **Coset decomposition**: transitions with stride set S couple only registers in one coset of the subgroup
  <S> of Z_2^4 (the register indices). A minimal trail lives in one coset. So a 2-round window is one pair,
  3 rounds involve 4 registers, 4 rounds 8 registers, 5 rounds all 16. Phases 0/2 and 1/3 are isomorphic
  (relabel the index bits).
* **Symmetries**: block rotation (all registers together) and column rotation (all blocks together) leave the
  truncated model invariant. Both are broken on X_0 (block 0 and column 0 carry the most bytes); block
  rotation is not broken under the digest condition.
* **Pair cut**: in + out >= 6 for every active pair (the 2-round optimum on one pair), added as a redundant
  constraint. Window cuts (`--cut n:B`) add earlier proven window bounds.
* **Composition**: a trail is nonzero in every state (the permutation is a bijection), so bounds of consecutive
  windows add.

### 2.2 Solvers

`bfwin.py` builds the window model: coset, start/end conditions, free rounds, register restrictions.
`tomilp.py` converts the CP-SAT proto into a 0/1 MILP for scipy's HiGHS (single-threaded). HiGHS closes
3 rounds in 17-30 s and 4 rounds (phase 0) in 2202 s. CP-SAT with 1 worker gets no useful dual bound on these
models (3 rounds: bound 0 after 300 s; 5 rounds: bound 28, best 969 after 1500 s, `ub5_p0_cp.log`), so every
proof here comes from HiGHS.

### 2.3 Grid (middle-state) decomposition, `gridg.py`

Take a window whose transitions s_0..s_{kp+kf-1} all have distinct strides (kp + kf <= 4), and split it at the
middle state X_kp:
* The past transitions couple only registers within one coset of <s_0..s_{kp-1}>, called a row.
* The future transitions couple only registers within one coset of the remaining strides, called a column.
* A row and a column meet in exactly one register.

Split the cost as cost = sum over rows of [w_0 + .. + w_{kp-1} + lam w_kp] + sum over columns of
[(1-lam) w_kp + w_{kp+1} + ..]. Then define two lemma values:
* alpha(row, T): the minimum past cost of a row whose active registers in the middle state are exactly T.
* beta(col, T): the same for the future cost of a column.

Then LB = min over nonempty middle activity sets S of [sum_rows alpha(S cap row) + sum_cols beta(S cap col)].
This is a valid relaxation, because the rows and columns share only which registers are active. Each lemma is
a 4-register (or one-pair) model that HiGHS closes in 1-900 s; the results are cached in `lemma_cache/`.
Results with lam = 1/2:

| window | split | LB | best trail | log |
|---|---|---|---|---|
| 5 rounds, phase 0 | 2 + 2 | 48 | 48 (`ub5_p0_mid4.log`, X2 restricted to r4) | `g5_p0_l0.5.log` |
| 5 rounds, phase 1 | 2 + 2 | 48 | 48 (`ub5_p1_mid8.log`, X2 restricted to r8) | `g5_p1_l0.5.log` |
| 4 rounds, phase 1 | 1 + 2 | 23 | 33 | `g4_p1_k12_l0.5.log` |
| 4 rounds, phase 1 | 2 + 1 | **28** (lam = 1: 26, `g4_p1_k21_l1.log`) | 33 | `g4_p1_k21_l0.5.log` |
| 4 rounds, phase 0, capacity-zero end | 2 + 2 | 36 | 36 (`ubF4_p0_mid4.log`) | `gF4_p0_rate_l0.5.log` |
| 4 rounds, phase 0, digest end | 2 + 2 | 28 | - | `gD4_p0_l0.5.log` |
| 5 rounds, phase 0, capacity-zero start | 2 + 2 | 48 | - | `gB5_p0_l0.5.log` |

In each case where a trail is listed, restricting the middle state to the register the grid points at gave
a trail whose cost equals the proven lower bound, so that trail is optimal for the full window.

### 2.4 Composition (`compose.py bounds.json`)

Dynamic programming over partitions of rounds [x, y) into proven windows. It is phase-aware, and it uses
start-condition windows at round 0 and end-condition windows at round 12. For the rebound question, for
each k and each placement a of the free rounds [a, a+k), the bound is best(0, a, start) + best(a+k, 12, end),
minimised over a. This relaxes the inbound: its rounds cost nothing, and its truncated pattern need not
connect the two outbound parts. The result is therefore a lower bound on any rebound characteristic whose
outbound S-boxes are paid probabilistically.

## 3. Limits

* Single characteristics, DP 2^-6 per S-box. No clustering, no linear trails, no algebraic or integral properties.
* The inbound allowance is generous (any k rounds free, anywhere). With the fixed capacity only an inbound at
  the start is reachable with message freedom, and that placement gives higher numbers (section 1, item 6).
* Open: 4 rounds at phases 1/3 (28 <= B <= 33). Windows of 6 or more rounds are bounded only by composition
  (6 rounds >= 49, the true value is probably far higher), and that is what holds the k-free-round bounds at
  55-72. A 6-round grid needs 8-register lemmas (255 activity subsets per coset), which was out of budget here.

## 4. Files and logs

* Code and inputs: `bfwin.py`, `tomilp.py`, `grid.py` (lemma builder; its own `main` is superseded by
  `gridg.py`), `gridg.py`, `compose.py`, `bounds.json`, `compose.log`.
* 3 rounds: `n3p{0..3}_highs.log`, trail `trail3_p0.log`.
* 4 rounds: `n4p0_highs.log` (optimal 33), `n4p1_highs.log` (open, bound 19).
* 3-round capacity-zero end window: `f3p1_rate_highs.log`, trail `trailF3_p1.log`.
* Grid logs: `g*.log`. The `old_*.log` and `*_rev.log` files are partial or parallel runs whose lemma values
  were reused through the cache.
