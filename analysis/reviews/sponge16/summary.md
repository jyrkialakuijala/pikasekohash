# Cryptanalysis of the 12-round butterfly sponge B12 = `s16::HashBfly<12, 0, 2>` (2026-12-11)

Target: the sponge16 butterfly Feistel permutation (strides 1, 2, 4, 8; rotA = rot1/rot2), 12 rounds,
rate r0..r13 (896 B), capacity r14, r15 (1024 bits), pad10*1, digest = r0 lanes 0..3.
Four independent reviews: [structural.md](structural.md), [rebound.md](rebound.md), [differential.md](differential.md), [linear.md](linear.md).

**Verdict: B12 is broken.** There are practical collisions of the hash at 10 of 12 rounds, and an O(1)
distinguisher on the full 12-round permutation. The wide-trail bounds are large, but they do not limit
the attacks that work.

## Findings, ranked

1. **Practical collisions of `HashBfly<10,0,2>` from the real IV** [rebound; checked by us on seeds 1, 3, 7 with an
   independent checker against the unmodified header: equal digests at NR 10, different at NR 11 and 12].
   - Each pair is two 1792-byte messages differing in about 1020 bytes, found in 0.05–0.23 s.
   - The attack never uses the capacity values, so it also works after any common prefix, and k-fold multicollisions cost k runs.
   - Causes: rounds 0..2 (strides 1, 2, 4) never mix the rate half r0..r7 with r8..r15, so they are free.
     Each Feistel pair can cancel its own difference. Strides 8, 1 and 2 in the last 3 rounds never carry the cancelled
     state into r14 and r15.
   - **Margin at 12 rounds: 2 rounds.** 11 rounds needs an uncontrolled dense match of at least 1024 bits [argued].
2. **The full 12-round permutation has a probability-1 distinguisher (inside-out)** [structural; checked by us,
   100000/100000 pairs].
   - Input difference zero in 512 fixed bytes; output difference zero in r15 bytes 52..63.
   - Zero-sums at 12 rounds (2^8 states) and 13 rounds (2^16 states).
   - Cause: the key-copy edge has no S-box. r0→r1→r3→r7→r15 is four copy edges, so forward diffusion takes 8 rounds and backward 6, and 12 < 8 + 6.
   - The README's "1.5x margin over 8 rounds" counted one direction only.
   - It starts from capacity differences, so it is not a hash attack. But it removes any ideal-permutation argument at 12 rounds.
3. **Differential (wide-trail) bounds are high but not attack costs** [differential; HiGHS-closed truncated model].
   - Windows of 1–5 rounds: minimum active S-boxes 1, 6, 18, 33 (≥ 28 at phases 1/3) and 48.
   - 12-round permutation: ≥ 102 (crypt4 had 64).
   - Internal or digest collision with k free inbound rounds: ≥ 72 / 60 / 55 S-boxes for k = 2 / 3 / 4.
   - Finding 1 shows why these numbers don't limit attacks. The rebound pair has about 2,400 active S-boxes and costs O(1).
     The attacker fixes values in rounds 0..6 to meet S-box conditions. In the last rounds the active S-boxes sit in registers whose difference is never constrained.
     The model charges every active byte 2^-6, so it does not measure this attack. Rounds must be counted against the constructive attack.
4. **Linear bounds are comfortable for the hash and marginal for the permutation** [linear; CP-SAT].
   - 12-round permutation: ≥ 57 active S-boxes, |corr| ≤ 2^-171. With an AES-like hull discount this is about 2^251 data, just under 2^256.
   - Message to digest, one call: ≥ 166 active S-boxes, so data ≥ 2^996.
   - Linear trails are cheaper than differential ones at short lengths: 1, 5 and 10 for 1, 2 and 3 rounds.
   - The model was checked on the real code: the best 2-round trail is predicted at 2^-15.00 and measured at 2^-15.01.
   - Differential-linear: bias ≤ 2^-240, not competitive.
5. **Mode and implementation are clean** [rebound red team].
   - An independent reference implementation matches `HashBfly`.
   - pad10*1 is injective.
   - The masked tail loads are safe at a guard page.
   - Test gap: `sponge16/test.cc` never hashes with `HashBfly`.
6. **Documentation error** [linear and structural, independently]. README and `sponge16.h` say that i → i^c commutes with every stride.
   That is false for c ≠ 0, because c swaps the key-giver and keyed roles. No attack depends on it.

## What would fix it (not measured)

| change | source | expected effect | speed (measured earlier, CAP 2) |
|---|---|---|---|
| NR 16 | rebound | ~6-round margin against the collision attack; ~3 rounds over the 13-round zero-sum | 19.4 GB/s, 35 ns at 8 B |
| NR 18–20 | structural | covers forward + backward diffusion (8 + 6) + integral allowance | ~15–17 GB/s (interpolated) |
| capacity {r7, r8} instead of {r14, r15} | rebound | the first 3 rounds are no longer free; estimated 1–2 rounds gained | same |
| an S-box on the key path (or no plain copy) | structural | removes the S-box-free r0→r15 chain; diffusion becomes shorter | costs uops; untested |
| HashBfly KAT + padding tests | rebound | test coverage | – |

Next steps worth measuring:
- rerun the rebound construction on NR 11–16 with capacity {r7, r8};
- rerun the structural integral search with a key-path S-box.

For comparison, the development build of the version 1 design (F175) runs at 23.4 GB/s and 32 ns at 8 B on the same machine. Its step is not a permutation, and it has practical free-start collisions (ANALYSIS.md, section 4).
At NR 16–20, the butterfly sponge would be about 1.2–1.6x slower in bulk than that. NR 16–20 has not been shown to be secure.
