# Reviews of the sponge16 candidate

These reports analyse the version 2 candidate in
[candidates/sponge16](../../../candidates/sponge16/). They were written in December 2026
against the development code, where the function is called `HashBfly<NR, 0, 2>` (NR
rounds, capacity 2 registers) and the permutation `PermuteBfly<NR, 0>`.

- The permutation is the same as `sponge16_permute_ref`. This was checked against the
  development code on random states at 4, 12, 16 and 20 rounds.
- The sponge differs in one point: the published domain word also holds the round count
  (`rounds << 56`).
- The attacks do not depend on that. The 10-round collisions in
  [collisions/](../../../candidates/sponge16/collisions/) were produced by rerunning the
  rebound construction with the published domain word, and `make candidates` checks them.

Scripts and logs named in the reports are in the development repository, which is not part
of this release.

| report | viewpoint |
|---|---|
| [summary.md](summary.md) | Combined reading of the four reviews of the 12-round version; ranked findings and what would fix them. **Start here.** |
| [rebound.md](rebound.md) | Constructive attacks: practical collisions of the hash at 9 and 10 rounds from the real initial value; why 11 and 12 rounds resist this construction; mode and implementation red team. |
| [structural.md](structural.md) | Inside-out probability-1 distinguisher and zero-sums on the full 12-round permutation; symmetries, slide, degree. |
| [differential.md](differential.md) | Truncated differential bounds, per window of rounds and for collisions with free inbound rounds (HiGHS). |
| [linear.md](linear.md) | Linear trail bounds (CP-SAT), checked against correlations measured on the real round; differential-linear. |
| [bounds-first.md](bounds-first.md) | The first differential bounds (CP-SAT, 1–4 rounds), made before the reviews; superseded by differential.md. |
