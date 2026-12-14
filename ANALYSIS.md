# PikasekoHash-256: security and quality analysis

This document collects what is known about PikasekoHash-256 version 1 as
defined in [SPEC.md](SPEC.md). It summarises the designer's own measurements
and five targeted reviews made in October 2026 (reports in
[analysis/reviews/](analysis/reviews/)). None of this replaces outside
cryptanalysis.

Version 1 keeps the step, the constants, the padding and the fold of version
0 and changes three things: a domain word in the initial value, keys of any
length, and products formed one step later (SPEC.md, sections 4 and 7). The
reviews and most measurements below were made on version 0; section 15 says
which results carry over and what was measured again.

Labels, as in the reviews:

* **proven**: an exact argument, or a solver run that closed the gap in a
  stated model. A bound proven in a truncated model is a bound in that model.
* **measured**: computed on the real function. Logs and scripts are in the
  development repository, which is not part of this release. The diffusion
  counts, the statistical battery and the one-step collisions can be
  reproduced with this repository (`tools/`, `analysis/results/`,
  `analysis/data/`).
* **argued**: reasoning consistent with the measurements, no complete
  experiment.

Step counts below are counted from the step that follows a packet injection.
After the last packets, 2 steps of the last absorption and 6 final steps
follow: 8 steps in total.

## Summary

* No collision, second preimage or preimage of the hash is known. No
  distinguisher of the full hash is known.
* The step function is not injective. Collisions of one step are constructed
  in constant time from a chosen state (measured). So free-start collisions
  of the compression function and of the finalization are practical. They do
  not give a hash collision because the chaining values involved are not
  reachable from the fixed initial value.
* The semi-free-start collision of one absorption (same chaining value,
  different packets) is the main open question.
* Differential, linear and related-key bounds exist in byte-level truncated
  models (proven in those models). They count probability only for steps the
  attacker cannot steer; with a chosen state an attacker solves a whole step.
* The largest number of post-injection steps covered by any output
  distinguisher found is 2 of 8 (margin 6 steps).
* In version 0 the unkeyed attacker could steer the multiplications; version
  1 forms them two steps after the injection, which removes that handle
  (argued, section 7).
* Unkeyed and keyed hashing, every key length and both digest widths are
  separated by a domain word in the initial value.

### Security targets (design goals, not claims)

The levels the design aims for, so that an attack can be measured against
them. None of them is claimed for version 0; the status column says what
stands in the way.

| mode | property | target | status |
|---|---|---|---|
| unkeyed, 256-bit | collision | 2^128 | open: semi-free-start collision of one absorption (section 5) |
| unkeyed, 256-bit | second preimage | 2^256 | open; the 8192-bit state rules out the generic long-message attack |
| unkeyed, 256-bit | preimage | 2^256 | open |
| keyed (uniform secret key of k = 16..64 bytes), 256-bit | PRF / MAC: distinguishing, forgery | 2^min(128, 4k) work and queries; forgery success q / 2^256 for q tag guesses | open; free-start collisions are practical (section 4) but need a chosen chaining value |
| keyed (uniform secret key of k = 16..64 bytes) | key recovery | 2^min(256, 8k) | open |
| keyed, 64-bit output (`pikaseko64`) | hash flooding: collisions without the key | generic (2^32 queries per collision) | open; forgery success q / 2^64 |
| any | length extension | not applicable | the output compresses the 8192-bit state (section 11) |

Out of scope: related-key attacks with attacker-chosen key differences (the
truncated-model bounds of section 10 are for information only), keys that
are not uniform or shorter than 16 bytes, and side channels other than
timing. Keys of different lengths give different functions (the length is in
the domain word), so a key cannot be extended or truncated into another.

## 1. Design rationale

* **Throughput, not latency, sets the budget.** On Zen 5 the bulk loop is
  bound by the two AES pipes: the 96 AES rounds per 256 bytes need 48 of its
  about 58 cycles, and the block shuffles and multiplies share one of them.
  A step is 32 AES rounds on 512-bit registers, 12 xors and 8 block
  rotations. Sixteen independent AES chains per step hide the 4-cycle AES
  latency; smaller states (eight or four registers) were measured
  latency-bound and slower per byte.
* **Grouping.** A step joins four registers. Every register's two round keys
  come from the other registers of its group, and the second key is rotated
  by one or two blocks, which is the only cross-block data movement. The
  strides cycle through 1, 2, 4, 8, so the groups change every step, and the
  rotation alternates between one and two blocks. With a fixed two-stride
  pattern the block hop locks to the register move and 5/8 of the
  (register, block) positions are never reached (measured).
* **Xor keys.** Keys are formed with xor, so the key layer is GF(2)-linear
  and the classical byte-level wide-trail model is exact for the step except
  for the products. An earlier version used 64-bit adds; the change cost no
  speed and slightly lowered diffusion (entropy after three steps 0.907
  against 0.921, measured).
* **Step constant.** One 512-bit constant from pi enters one group per step.
  Without it the step commutes with 16 linear maps of the state (block
  rotations, the swap of lanes inside a block, column rotations) and the
  all-equal state is invariant. With it, none of the 16 maps commutes with
  the step and the all-equal state breaks in the first step (measured, 0 of
  64 random states). No key makes the keyed initial value all-equal: the
  7680 linear conditions on the 512 key bits are inconsistent (proven,
  rank argument). The constant cancels in differences and zero sums and does
  not change any trail bound.
* **Feeds.** Packets enter r0, r5, r10, r15. This set meets every group of
  every stride exactly once, so no two packets share a pair or a group in
  any step, and no key ever contains two packets. Every injection is
  followed by three steps, the depth at which a one-bit difference reaches
  every register (section 2).
* **Products.** One 32 x 32 -> 64-bit product per packet, from the feed
  register and its neighbour f ^ 1 after the step that follows the
  injection, xored into r3, r6, r9 or r12 after one more step. Both operands
  are AES outputs, never raw input. With a secret key they add integer
  non-linearity outside the AES algebra. Unkeyed, they can be steered
  (section 7).
* **Finalization.** Six steps after the last absorption, then a fold through
  two AES rounds. With the two remaining steps of the last absorption, the
  last packets are followed by eight steps, twice the four steps a one-bit
  difference needs to reach 99% of the state bytes (section 2).
  A linear sum fold, as in the previous finalization, left an exact zero-sum
  on output bit 0 after one final step.

## 2. Diffusion (measured)

Bytes of the 1024-byte state that differ after n steps, starting from a
one-bit state difference (`tools/diffusion.c`, all 8192 bit positions, all
four phases; output in `analysis/results/diffusion.txt`):

| steps | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---:|---:|---:|---:|---:|---:|
| mean | 28 | 220 | 891 | 1020 | 1020 | 1020 |
| worst | 22 | 182 | 751 | 1009 | 1011 | 1011 |

1020 of 1024 is the expected count for a random difference (each byte equal
with probability 1/256). After three steps every register is reached from
any start. Further measured properties: the mean binary entropy of the bit
flip probabilities from a one-bit packet difference is 0.25, 0.91 and 0.9998
after 2, 3 and 4 steps; no packet difference can be cancelled by the next
absorption's additions (0 of 16 feed/phase cases); chosen differences +d / -d
in two feed registers leave at least 91 non-feed bytes active after one
step; the 2048 single-bit packet differences of one absorption have full
GF(2) rank 2048 on the state.

## 3. Statistical testing (measured)

* The 256-bit battery (`tools/battery.c`: avalanche, bit independence,
  differential, sparse keys, cyclic, two-byte, window, permutation, seed and
  length tests, with Poisson tails for small expectations) passed for
  version 0 with 6, 2, 1 and 0 final steps, and passes for version 1 with
  its 6 final steps (the run with `make battery` is in
  `analysis/results/battery.txt`). Reduced versions of version 1 were not
  re-run, except the window test of section 7.
* Structured-input histograms of the final design (2^34 inputs into 2^20
  buckets, two input layouts) and 768 small bucket tests (2^24 inputs into
  2^16 buckets) put the hash inside the random null; SHA-256, BLAKE3,
  HighwayHash and xxh3 measured with the same histogram tool look the same.
  The numbers are in `analysis/results/statistics.txt`. Neighbourhood
  context models of the pictures, run on the previous finalization (same
  absorption, 4 final steps and a linear sum fold) alongside SHA-256, BLAKE3,
  HighwayHash, xxh3 and rapidhash, found no reproducible deviation.

These results do not measure security. The battery passes at 0 final steps,
where four messages distinguish the output (section 6). Margins below come
from targeted analysis, not from the battery.

## 4. The step is not injective; free-start collisions

The step maps the state to itself but is not a permutation: the round keys
of a register depend on the other registers that the same step overwrites.
In image-size experiments on scaled-down models of the group map (small
S-boxes and blocks) it behaves like a random function (image fraction
0.632, measured), and the linear skeleton of a group has rank 1920-2016 of
2048 (measured).

**One-step collisions (measured).** Two states that differ in 54 bytes of the
four registers of one group give identical outputs of one step. All 90
active S-boxes of the characteristic are solved directly, through linear
handles: the middle (first-round) keys are raw xors of other registers of
the group in the same block. The construction succeeded at the first
attempt at steps t = 1, 3, 5, 7, 9 and in every group, including the group
that receives the step constant. It applies to odd steps (rotation by two
blocks). For even steps a proven lower bound of 76 active S-boxes and a
78-S-box characteristic exist; its values were not completed. The five
pairs are in `analysis/data/step_collision_t{1,3,5,7,9}.txt` and
`tools/verify_step_collisions.c` checks them against the implementation in
this repository (`make test`). One solution leaves about 2^7000 further solutions.

**Half-invertibility (measured).** For any pair keys and any target outputs
of the two lower registers of a group, eight inverse AES rounds give an
input with exactly those outputs. Half of the state after a step can be
chosen at will by an attacker who controls the state before it.

**Free-start collisions (measured).** An absorption that starts at an odd
step (t = 3, 9, 15, ...) absorbs any packets from two different chaining
values into the same state. Two different states before the first final
step give the same 256-bit digest after the six final steps and the fold
(for messages of at most 247 bytes the first final step is t = 3, odd). The
colliding chaining values are not shown to be reachable from the initial
value, so this is not a collision of the hash.

Finding a collision of one step is therefore not a generic 1024-bit
random-function collision problem. In the tradition of the SHA-3 competition this is a
serious certificational weakness: no argument may rest on collision
resistance of the compression function, and no permutation-based (sponge)
proof applies. The collision resistance of the hash rests on the fixed
initial value and on the open question of section 5.

**Truncated models overestimate what exists (proven).** The byte-level model
found a 36-S-box one-step local collision; it is infeasible, because it
needs an exact relation between round-1 S-box output differences that the
truncated model cannot see. A sharper model, which keeps the invertibility
of MixColumns, proves at least 57 active S-boxes (odd steps) and 76 (even
steps) for any one-step collision. Its 57-point is itself infeasible. The
exact minimum is in [57, 90] for odd steps and [76, 78] for even steps.

## 5. Semi-free-start collisions (open)

Same chaining value, different packets, one absorption:

* Step t+1 (the first after injection) cannot produce a collision: a
  difference that enters a group through one register cannot vanish in that
  step (proven). The feeds put at most one packet into each group.
* A collision in step t+2 needs two linked inbound phases, over steps t+1 and
  t+2 (argued). The smallest path has two active feed registers.
* The degrees of freedom suffice by a wide margin: about 2400 bits of
  conditions against 8192 free bits (argued). If only one of the two steps
  can be covered by an inbound phase, the cost is about 2^-1260; if both can,
  the attack is probably practical. This is undecided.

No security claim should be made before this question is settled.

## 6. Output margins (measured)

Steps after the last injection that a distinguisher on the output covers.
The previous finalization (4 final steps, linear sum fold) is shown for
comparison.

| attack | previous finalization (6 steps) | final design (8 steps) |
|---|---|---|
| per-bit output-difference bias | 2 | none found at 2 steps or more |
| low-order derivative on lane lsbs (keyed, no state knowledge) | 3 (third order, 8 messages, P = 1) | 2 (second order, 4 messages, P = 1) |
| cube / zero-sum on the output | 3 (2^15 messages) | 2 (2^8 to 2^15); nothing at 3 with cubes up to 2^32 and derivatives up to order 5 |
| integral on the state (absorption only) | 3 full state, 4 one block | same |
| largest step count with any output distinguisher | 3 (margin 3) | 2 (margin 6) |

The 2-step distinguisher comes from the fold (section 8). "Nothing at 3
steps" is empirical: there is no division-property or degree bound that
proves it. The numeric-mapping degree bound gives degree at most 42 after
three steps for 48 spread variables, so the whole state is a proven zero sum
over 2^48 inputs after three steps (proven); no output bit is provably
balanced.

## 7. Products in the unkeyed mode (measured in version 0, argued in version 1)

In version 0 the product operands were read after step t+1, one AES round (or
a linear key path) from the freely chosen feed register. With the state known
(unkeyed hash), inverting that round set the operands: all four products of
an absorption were forced to zero in milliseconds (measured). This was not a
collision (the packet still enters through the addition), but in the unkeyed
mode the products added no non-linearity an attacker had to pay for.

Version 1 reads the operands after step t+2 and xors the products in after
step t+3. Each operand is then two steps (four AES rounds, with keys from
three other registers of each group) away from the packet, and the second of
those steps already mixes in registers the packet has not reached, so
setting an operand means solving a step of the state for it (argued; not
measured). The bounds below are still stated for "any product behaviour"
where this matters. With a secret key the state is unknown and the products
cannot be steered in either version.

The change was measured in the development repository as variant F174 (no
speed cost) and, with the version 0 finalization, F176. F176 passed the
256-bit battery at 6 and 1 final steps; at 2 final steps one structured-input
"window" test reached z = +4.5. That test uses fixed inputs (a zero message,
a fixed key and a 20-bit counter), so it was repeated for 32 random keys on
F176 and on version 0, both at 2 final steps: 11,520 and 26,880 sub-tests per
variant (32- and 72-byte messages) gave z with mean within 0.07 of 0 and
standard deviation 0.94 to 1.05 for every output slice, and as many |z| > 3.5
as expected by chance (4 and 16 against 5.4 and 12.5; version 0: 10 and 11).
The single +4.5 was a property of that one input set, not of the design
(measured, October 2026).

## 8. The fold (measured and argued)

The fold is s = aesenc(aesenc(a, r1 + r2), rot1(r3 + r4)) on the sum a of
all registers, then out = lanes 0..3 of s + rot2(s).

* It removes the linear zero-sum of a plain sum fold: the correlation
  between an output lsb and the xor of 32 state lsbs is 0.002 (1 for the
  plain sum).
* The two AES rounds act per block and the fold never mixes blocks {0, 2}
  with {1, 3}. Output lanes 0 and 1 (and the 64-bit hash) depend
  non-linearly only on blocks 0 and 2; lanes 2 and 3 on blocks 1 and 3. The
  second key rot1(r3 + r4) passes through no AES round.
* Additive kernel: differences that keep the sum, r1 + r2 and r3 + r4 fixed
  (for example +d in one register and -d in another, for 68 of the 120
  register pairs) leave the output unchanged with probability 1. This is
  inherent to a compressing sum fold. It needs a structured difference in
  the final state, which six final steps do not provide (argued).
* These properties are the source of the 2-step distinguisher and matter
  only with 0 or 1 final steps, where free-start collisions are already
  trivial. Feeding s ^ rot1(s) into the second AES round removes the 2-step
  distinguisher in a model (not timed, not part of version 0).

## 9. Differential bounds (proven in the truncated model)

Byte-level truncated-differential model: one active S-box per active byte
entering an AES round, MixColumns branch number 5, truncated xor (every
cancellation allowed), the step constant cancels. A bound of B active
S-boxes bounds a single characteristic by 2^-6B (AES differential
probability at most 2^-6); clustering is ignored. Local collision means: a
difference injected by one absorption and cancelled by the next.

| property | bound |
|---|---|
| local collision, products strict (they pass differences only through the multiply) | >= 100 |
| local collision, any product behaviour (steered, zeroed or cancelling) | >= 64 |
| last step of the cancelling absorption alone (two steps free to the attacker) | >= 36 (2^-216) |
| same with only one step free | >= 42 |
| internal collision over any number of absorptions (strict products) | >= 100 |
| six final steps, any trail not ending in an internal collision | >= 81 (2^-486) |
| one-step collision (sharper model, section 4) | >= 57 odd steps, >= 76 even steps |

Caveat: these numbers count probability for every step. Section 4 shows that
an attacker who chooses the state solves all 90 S-boxes of a step at no
cost, and that half of the state after a step is free. A bound is therefore
meaningful only for the steps outside the attacker's control. In a
semi-free-start setting the attacker controls the chaining value and the
packets, and the real cost of the last step may be the only cost. The
best characteristics found have 438-672 active S-boxes; these are upper
estimates, not bounds.

## 10. Linear and related-key bounds (proven in the truncated model)

Linear (backward mask propagation, one cost per active S-box, |correlation|
at most 2^-3 per S-box):

| property | bound |
|---|---|
| one step, nonzero input and output mask | >= 5 |
| biased output combination of one step (zero input mask, nonzero output mask; exists because the step is not surjective) | >= 60 (phases 0, 2), >= 50 (phases 1, 3) |
| two steps, all masks nonzero | >= 15 (phases 1, 3; phase 0 not completed) |
| last injection to output (2 + 6 steps + fold) | >= 55, single-trail correlation <= 2^-165 |

A linear distinguisher on one trail that needs at most 2^256 data must
have fewer than 43 active S-boxes (correlation 2^-3B, data 2^6B), so 43
active S-boxes suffice against it. Six final steps give 55; four would give 40.

The products: output bit i of a product depends on operand bits 0..i, with
best |correlation| from 2^-1 (bit 0) to 2^-6.1 (bit 9) (measured,
exhaustive). They are a free branch in the model and do not lower the
per-step bounds.

Related keys: the key enters only the initial value, every register contains
every key word, and step 0 runs before the first packet. Every nonzero key
difference activates all 16 registers before the first packet arrives. Step
0 costs at least 56 active S-boxes (2^-336); confining the difference to the
feed registers costs at least 144 (proven in the model). In keyed use, 512
random keys and many difference patterns showed no key-independent
differential and no key-independent collision (measured).

## 11. Other properties

* **Length extension** does not apply: the output is a compressing function
  of the 8192-bit state after six further steps.
* **Generic attacks**: the 256-bit output limits collisions to 2^128 and
  preimages to 2^256. Internal-state collisions are bounded generically by
  the wide state (about 2^3072, argued), far above the output limit.
* **Padding**: Merkle-Damgard strengthening with the byte length in the last
  lane is injective without any assumption on the state (proven; checked for
  all lengths 0..1200 and long ones). The implementations read only the
  message bytes (masked loads in the AVX-512 code).
* **Adversarial multiplications** of the kind found in xxh3, HighwayHash and
  aHash (a zero multiplicand that drops input) do not apply: the operands
  are AES outputs, the packet always enters through the addition, and no key
  contains two packets.
* **Near-collisions**: with the attacker's best single-bit difference in the
  last packet, the output Hamming distance is indistinguishable from random
  even with 0 final steps (measured, 2^16 messages per setting).

## 12. Deployment properties

* **Constant time.** The x86 implementations (AVX-512, AVX2 + VAES, AES-NI)
  have no branches and no memory accesses that depend on the key or the
  message contents; they branch, and choose copy lengths, only on the length
  and on whether a key pointer is given. Their instructions (AES rounds,
  32 x 32 -> 64-bit multiplies, xor, and, 64-bit adds, block shuffles,
  VPTERNLOGQ, and in the AVX-512 key setup VPERMQ and VPROLVQ; loads, masked
  loads and masked moves) have operand-independent latency on current x86
  cores (argued from public documentation). The portable implementation is a bitsliced
  AES (the Boyar-Peralta S-box circuit on 64-bit words, ShiftRows and
  MixColumns as fixed shifts and masks), without tables and without
  data-dependent branches, loop bounds or shift amounts, so it has no table
  lookups indexed by secret data; it assumes a constant-time 32 x 32 -> 64-bit
  multiply, as on current 64-bit CPUs. Whether a given compiler preserves
  this is not verified. There is no lazy initialization.
* **Length is not hidden.** The running time depends on the message length.
* **Domain separation.** The domain word (SPEC.md, section 4) separates the
  unkeyed hash, keyed hashes with each key length (an empty or all-zero key
  is a key like any other, never the public hash), keys longer than 64 bytes
  (hashed first, flagged), and the 256-bit and 64-bit digests. Unkeyed
  hashing has its own functions; there is no NULL-key convention.
* **Byte orders** are defined in SPEC.md: key words and output words are
  little-endian; the portable code is independent of host byte order.
* **Streaming interface** (init, update, final), equal to the one-shot
  function; run-time CPU dispatch to the AVX-512 or the portable code.

## 13. Open problems and planned changes

1. **Semi-free-start collision of one absorption** (section 5): attempt the
   two-step inbound before any security claim.
2. **Remove the linear middle-key handles.** The one-step collisions use the
   raw xor middle keys and the sharing of kk between the upper registers. A
   step change that processes or rotates the first-round key, followed by a
   re-run of the one-step collision construction, is planned. The
   alternative, a permutation step, was measured 28% slower and lowers the
   truncated-model bounds (last step alone >= 20); with delayed products its
   absorption is not a bijection either, so it would need a redesign.
   That redesign is explored in candidates/sponge16: a sponge (896-byte rate,
   1024-bit capacity) on a bijective permutation of the 16 registers made of
   AES-round Feistel pairs in a butterfly. Its reviews
   (analysis/reviews/sponge16/) found practical collisions of the hash at 10
   rounds and a probability-1 distinguisher of the permutation at 12 rounds,
   so 12 rounds of that first round function are broken. The candidate's
   round now puts an S-box on the key path (round B,
   analysis/reviews/sponge16/round-b.md): at 16 rounds its longest
   probability-1 property is 11 rounds, but its collision margin is still
   3 to 6 rounds, set by the free message-side and digest-side rounds. Not a
   planned change yet.
3. (Done in version 1: the domain word, keys of any length, separate
   unkeyed functions.)
4. (Done: streaming interface, init, update, final.)
5. (Done in version 1: products read after step t+2, section 7.)
6. A fold that mixes the block halves (section 8).
7. An extendable output mode and a tree mode for several cores; the domain
   word has room for them.
8. Bounds with bit-level models, a super-box model or a stronger solver; a
   division-property bound for the output; measurements on Intel cores;
   measurements of the AVX2 + VAES, AES-NI and ARMv8 implementations on the
   CPUs they are meant for.
9. Repeat the version 0 reviews (analysis/reviews/) on version 1, in
   particular the semi-free-start question with the new product timing.
10. Not planned: mixing the key in again before the fold. The key enters the
    8192-bit state at the start, as in KMAC and keyed BLAKE3; recovering that
    state from 256-bit outputs is not a known risk (argued).

Any of the changes 2, 6 or 7 changes the test vectors (7 only for the new
modes).

## 14. Review history

Two review rounds were made by the designer in October 2026. The first
(eight viewpoints) examined the same absorption with the previous
finalization. Its findings led to the current finalization: six final steps
and the nonlinear fold. The second round (five reviews in
[analysis/reviews/](analysis/reviews/)) examined the final design and found
the one-step collisions. Permutation-step variants were measured during
development and not adopted.

## 15. Version 1: what carries over from version 0

Version 1 changes the initial value (domain word, key handling) and the
timing of the products; the step, the constants, the padding and the fold
are unchanged.

* **Unchanged, still valid**: everything about the step alone: the one-step
  collisions of section 4 (checked by `make test`), the diffusion of
  section 2 (`tools/diffusion.c` uses only the step), the single-step and
  finalization bounds of sections 9 and 10, and the fold (section 8).
* **Changed, argued**: the products now leave the unkeyed attacker no handle
  (section 7). After the last packet injection the output still sees 2 + 6
  steps; after the last product injection it sees 5 (version 0: 6).
* **Changed, measured again**: the test vectors, reproduced by the C
  implementations and by the Python reference written from SPEC.md; the
  structured-input "window" collision test over 32 keys at two final steps
  (section 7); the 256-bit statistical battery (`make battery`, keyed with
  a 64-byte key: pass, worst 32-bit collision z +3.3; output in
  analysis/results/battery.txt).
* **Not yet repeated**: the review reports (analysis/reviews/), the margin
  measurements of section 6, the histogram statistics
  (analysis/results/statistics.txt) and the trail and integral solver runs
  for absorptions. The semi-free-start question (section 5) must be
  revisited first, since the inbound phases it considers now meet the
  products one step later.
