# sponge16 round B: 16-round review and the S-boxed key (December 2026)

This report covers two pieces of work done after the 12-round reviews ([summary.md](summary.md)):

- a review of round A, the first candidate round, at 16 rounds;
- a comparison of key-path changes, which led to round B, the round now in
  [candidates/sponge16](../../../candidates/sponge16/).

The work was done against the development code. There:
- round A at NR rounds is `HashBfly<NR, 0, 2>`, and round B is `HashBfly<NR, 5, 2>`;
- the intermediate variants are B2 2 and B2 3;
- `sponge16_permute_ref` equals `PermuteBfly<NR, 5>` on random states at 4, 8, 12, 16 and 20 rounds.

Scripts and logs are in the development repository, which is not part of this release.

Labels:
- [measured]: on the real round;
- [proven in model]: a solver optimum or bound in the byte-level truncated model;
- [best found]: an upper bound from search;
- [argued]: reasoning only.

## The rounds compared

With A(x) = aesenc(x, 0) on each block (ShiftRows, SubBytes, MixColumns), pair (i, j = i + S), and rot = a block rotation:

| round | key copied into the receiver | receiver | giver |
|---|---|---|---|
| A | rot(r_i), no S-box | aesenc(r_j, key) | aesenc(r_i, new r_j) |
| B2 2 | rot(A(r_i)) | A(r_j) ^ key | A(r_i) ^ new r_j |
| B2 3 | ShiftRows(rot(A(r_i))) | as B2 2 | as B2 2 |
| **B (B2 5)** | as B2 3, with the giver and receiver swapped in rounds 0–3, 8–11, ... | as B2 2 | as B2 2 |

- All four are bijections.
- All use 16 AES rounds per round of the permutation.
- B2 3 and B add one byte shuffle (vpermb) per pair.

## Results at 16 rounds

| measure | A | B2 2 | B2 3 | B |
|---|---|---|---|---|
| probability-1 rounds from one byte, forward / backward [measured] | 8 / 5 (from r0) | 6 / 5 | 7 / 6 (from r0), 6 / 5 elsewhere | 6 / 5 from every register and start round |
| two-sided (inside-out) probability-1 property [measured] | 13 rounds | 11 | 13 | 11 |
| reach through the hash: 3 free message rounds + k [measured] | 8 | 8 | 8 | 8 |
| free final rounds before the digest (one-byte difference, real rounds) [measured] | 5 | 5 | 5 | 5 |
| cheapest one-round capacity cancellation [proven in model; B2 2 also measured] | 2^-32 | **2^-8** (measured 2^-7.99) | 2^-56 | 2^-56 [argued: same last 4 rounds as B2 3] |
| cheapest one-round digest cancellation | 2^-40 | 2^-16 | 2^-88 [best found] | 2^-88 [argued, as above] |
| collision at 12–13 rounds if 4 rounds of values are controlled | 2^40 | 2^16 | 2^88 | 2^88 [argued] |
| collision margin in rounds: generous / demonstrated inbound | 3 / 6 | 3 / 6 | 3 / 6 | 3 / 6 |
| optimal active S-boxes, 2 / 3 / 4 / 5 rounds [proven in model] | 6 / 18 / 33 / 48 | 6 / 17 / 36 / 40 | 6 / 17 / 36 / 52..55 | 6 / 17 / 36 at every start round; 5 rounds ≥ 52 at the start rounds computed |
| 4-round linear [proven in model] | 19..32 | 36 | 36 | 36 |
| linear, last 1 / 2 / 3 rounds into the digest [proven in model] | 2 / 20 / 68 | 3 / 21 / 75 | 12 / 54 / 126 | 12 / 54 / 126 |
| 16-round bounds, differential / linear [proven in model] | ≥ 295 / ≥ 76 | ≥ 168 / ≥ 168 | ≥ 157 / ≥ 144 (composed from ≤ 5-round windows) | not computed |

## Findings

1. **Round A at 16 rounds is not broken, but its margins are thin.**
   - The permutation has a 13-round probability-1 property, a margin of 3 rounds.
   - The 10-round collision technique of [rebound.md](rebound.md) gives a collision margin of 6 rounds with the inbound phase that has been demonstrated.
   - If 4 value-controlled rounds could end in a sparse state, the margin would be 3 rounds. This is not shown either way.
   - The 12-round reviews also estimated "2^0 at 11 rounds". An exact recount shows that target is infeasible for every variant here, so 12–13 rounds set the frontier.
   - Through the hash interface the reach is 8 rounds.

2. **An S-box on the copied key alone (B2 2) is worse.**
   - It removes the copy-only path and shortens the permutation property to 11 rounds.
   - But A(r_j) ^ rot(A(r_i)) puts both S-box outputs under the same MixColumns. One byte in each register then cancels a whole column with probability 2^-8 [measured].
   - The cheapest collision steps drop from 2^32 / 2^40 to 2^8 / 2^16.

3. **ShiftRows on the copied key (B2 3) removes that cancellation.**
   - The copied column becomes a diagonal, which one MixColumns column cannot cancel.
   - The 8-bit trail never occurred in 2^24 trials.
   - The one-round steps cost 2^56 / 2^88, the 5-round trail bound rises to at least 52, and the linear windows into the digest grow to 12 / 54 / 126.
   - But the 13-round property returns, starting from r0.

4. **Why r0 was special, and round B.**
   - In A and B2 3 the low register of every pair gives the key. So r0 gives, and r15 receives, at every stride. The r0 → r15 path then closes one round later than any other path. This is a dependency gap, not a cancellation, and round constants do not affect it.
   - Round B swaps giver and receiver in rounds 0–3, 8–11, ... As a result every register and start round gives 6 / 5 rounds, and the two-sided property is 11 rounds.
   - The last block (rounds 12–15 at 16 rounds) is the same as in B2 3, so B2 3's end-of-hash results carry over.
   - Every 1–4-round trail window, at all 8 start rounds, equals B2 3's, including the windows that cross a swap.
   - Other swap patterns fail:
     - every odd round moves the gap to r10;
     - index parity leaves it at half the starts;
     - swapping rounds 4–7, 12–15 adds a sixth free round before the digest.

5. **No key change moves the collision margin in rounds.** It is set by two things that the key path does not touch:
   - the 3 free rounds at the message end (strides 1, 2, 4 never mix r0..r7 with r8..r15);
   - the 5 free rounds before the digest.

   More rounds or a different input or output schedule would be needed to change it.

## Checks on the real round

- Truncated-model trails replayed on the real round: 0 / 8 / 16 bits predicted against 0.18 / 8.04 / 16.23 measured (A); 2^-8 predicted against 2^-7.99 measured (B2 2).
- A 2-round characteristic of B2 3 predicted at 2^-13 for its second round: measured 32757 against 32768 ± 181 in 2^28 samples, and 2056 against 2048 ± 45 in a rerun with another seed.
- For every pair of rounds 0..7 of round B, the giver and the byte positions it reaches in the receiver match the model.

## Not done

- 16-round chain bounds for round B, and its 5-round bound at start rounds 0 and 1. These are slow under load.
- A direct recount of round B's collision end steps. They are argued equal to B2 3's from identical last rounds.
- The constructive review: actual collision attempts at 11–13 rounds, and whether 4 controlled rounds can end sparse.
- An idle-machine speed comparison. Under load, best-of-5 runs at 16 KiB gave A 17.4 GB/s and B 17.9 GB/s, with a spread of about 2×.

## Conclusion

Round B keeps the cost of round A (16 AES rounds per round, plus one vpermb per pair). It:
- shortens the permutation's probability-1 property from 13 to 11 rounds;
- raises the cheapest one-round cancellation steps from 2^32 / 2^40 to 2^56 / 2^88;
- raises the short-window trail bounds.

Its collision margin in rounds is still 3 (generous) / 6 (demonstrated) at 16 rounds, as for round A. So 16 rounds remains the smallest count under consideration, and 20 rounds the conservative one.
