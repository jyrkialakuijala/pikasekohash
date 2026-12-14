# sponge16: a version 2 candidate (experimental)

**Status: research code. No round count is claimed to be secure. The first round function
(round A) is broken at 12 rounds; the current one (round B) is analysed at 16.
This is not part of the library. The function can change, and the digests in
`test_digests.inc` are not frozen test vectors.**

sponge16 is an answer to open problem 2 in [ANALYSIS.md](../../ANALYSIS.md), section 13:
replace the non-injective step with a permutation. The PikasekoHash-256 step cannot be
inverted, and that is why its free-start collisions are practical (ANALYSIS.md, section 4).
sponge16 keeps the same resources: 16 zmm registers (8192 bits) and VAES rounds. It uses
them as a sponge on a bijective permutation, and the permutation is a butterfly of pairs of
AES rounds.

## Construction

The portable reference [sponge16_ref.c](sponge16_ref.c) is the specification.

**Permutation (round B).** The state is 16 registers r0..r15 of 64 bytes, each holding four
AES blocks. Round r (r = 0, 1, ...) uses stride S = 1, 2, 4, 8 for r mod 4 = 0, 1, 2, 3. The
registers pair up by index bit S. In each pair one register gives the key (g) and the other
receives it (h): the low index gives in rounds 4..7, 12..15, ..., the high index in rounds
0..3, 8..11, .... With A(x) = aesenc(x, 0):

```
u = A(r_g),  a = A(r_h)
k = P_r(u) ^ [RC[r] for the pair holding r0]
r_h = a ^ k
r_g = u ^ r_h
```

- `aesenc` is one AES round on each block: ShiftRows, SubBytes, MixColumns, xor key.
- P_r rotates the blocks (block b <- block b+1 on even r, b+2 on odd r) and then applies
  ShiftRows inside each block. The copied key is therefore an S-box output, and its columns
  land on diagonals of the receiver's MixColumns.
- Every round is a bijection: u = r_g ^ r_h, then r_h and r_g follow. The test inverts it.
- A round is 16 VAESENC and 8 VPERMB. After 4 rounds, every register depends on all 16.
- The round constant on the pair of r0 breaks the all-equal state.

Why this round: [round-b.md](../../analysis/reviews/sponge16/round-b.md) compares it with round A
and two intermediate forms. The S-boxed key removes round A's S-box-free copy path. The
ShiftRows in P_r stops one byte in each register from cancelling a whole column. Alternating
the giver by 4-round block removes the last register (r0) that gave the key at every stride.

**Round A** (the first version, broken at 12 rounds, kept in `sponge16_hash_round_a_ref` for
the collisions in [collisions/](collisions/)): pair (i, j = i + S),
`r_j = aesenc(r_j, rot(r_i) ^ [RC[r] if i == 0])`, then `r_i = aesenc(r_i, r_j)`.

**Sponge.**
- Rate: r0..r13 (896 bytes). Capacity: r14, r15 (1024 bits).
- Initial value: the fractional parts of the square roots of the first 128 primes (row 0 is
  the SHA-512 initial value). Word 7 of r15 is xored with the domain word
  `rounds << 56 | 1 << 48 | 896 << 32 | 1024 << 16 | 256` (round A: without `1 << 48`).
- Padding: the last block (0 to 895 bytes, always present) gets 0x01 after the message and
  0x80 in byte 895.
- Digest: bytes 0..31 of r0 after the last permutation.
- Round constants: cube roots of primes 129 onwards ([gen_consts.py](gen_consts.py)).

## Cryptanalysis

The reviews are in [analysis/reviews/sponge16](../../analysis/reviews/sponge16/).
[round-b.md](../../analysis/reviews/sponge16/round-b.md) covers round B and round A at 16
rounds. [summary.md](../../analysis/reviews/sponge16/summary.md) covers the four reviews of
round A at 12 rounds.

**Round B at 16 rounds:**

| finding | value | status |
|---|---|---|
| Longest probability-1 property of the permutation | 11 rounds (round A: 13) | measured |
| Reach through the hash interface (3 free message rounds + k) | 8 rounds | measured |
| Cheapest one-round capacity / digest cancellation | 2^-56 / 2^-88 (round A: 2^-32 / 2^-40) | truncated model, exact costs; argued for round B from its last 4 rounds |
| Collision margin in rounds, generous / demonstrated 4-round inbound | 3 / 6 (same as round A) | argued from the truncated model; the inbound question is open |
| Optimal active S-boxes over 2 / 3 / 4 rounds; 5 rounds | 6 / 17 / 36 at every start round; ≥ 52 | proven in the byte-level model |
| Linear trails, last 1 / 2 / 3 rounds into the digest | 12 / 54 / 126 active S-boxes (round A: 2 / 20 / 68) | proven in the same model |

The round-in-rounds collision margin comes from two features that round B shares with
round A: the 3 free rounds at the message end, and the 5 rounds before the digest that a
sparse difference can stay out of r0. Round B makes each step of such a path much more
expensive, but not shorter.

**Round A at 12 rounds** (broken):

| finding | rounds | status |
|---|---|---|
| Collisions of the hash from the real initial value, about 0.1 s each; multicollisions; independent of the capacity | 10 | measured: three pairs in [collisions/](collisions/), checked by `make candidates` |
| Probability-1 truncated differential and zero-sums on the permutation (inside-out, starting from the capacity) | 12, 13 | measured on the permutation, not a hash attack |
| Differential trail bound, whole permutation | ≥ 102 active S-boxes at 12 rounds | proven in the byte-level truncated model |
| Linear trail bound, whole permutation | ≥ 57 at 12 rounds; ≥ 166 from message to digest | proven in the same model; trails checked on the real round |

Round A's collisions use the free first rounds, a Feistel pair that cancels its own
difference, and the last three rounds that never carry the cancelled state into the
capacity. The attacker chooses values wherever the S-box conditions are, so S-box bounds do
not measure this attack.

**What is still open:**
- whether 4 value-controlled rounds can end in the sparse state the cheaper paths need (this
  decides between a margin of 3 and of 6 rounds);
- actual collision attempts on round B at 11 to 13 rounds;
- 16-round trail bounds for round B.

16 rounds is the smallest count under consideration and 20 the conservative one.

## Speed

Measured on an AMD Ryzen 9 9950X3D (Zen 5), one thread, gcc, AVX-512 code, for round A. The
machine was otherwise idle; these are the development implementation's numbers, and the C11
port was within 10% of it when the two ran side by side on a loaded machine.

Round B has not been measured on an idle machine. On a loaded machine (best of five runs,
16 KiB, development code) it ran at 17.9 GB/s against 17.4 GB/s for round A, with a run to run
spread of about 2x. It adds one VPERMB per pair, and A(r_g) and A(r_h) no longer depend on each
other.

| rounds | 8 B | 1000 B | bulk (16 KiB) |
|---|---|---|---|
| 12 (broken in round A) | 24 ns | 58 ns | 26.1 GB/s |
| 16 | 35 ns | 80 ns | 19.4 GB/s |
| 24 | 58 ns | 125 ns | 12.9 GB/s |

For comparison, the version 1 library takes 37 to 39 ns per short input and runs at 23.7 GB/s
in bulk on the same machine (README.md, Speed). Its step is not a permutation.

## Files and build

`make candidates` (x86-64) builds and runs the tests. It also checks that
`sponge16_consts.h` matches the generator. CI does not build the candidate.

| file | content |
|---|---|
| `sponge16.h` | API: permutation, inverse and hash, reference and AVX-512; round-A hash (reference) |
| `sponge16_ref.c` | portable reference, byte-level AES (slow, not constant time) |
| `sponge16_avx512.c` | AVX512F + AVX512BW + AVX512VBMI + VAES; the state stays in registers |
| `sponge16_consts.h`, `gen_consts.py` | initial value and round constants |
| `test.c`, `test_digests.inc` | tests (described below) |
| `collisions/r10_*.txt` | three 10-round collisions of round A (two 1792-byte messages each) |
| `bench.c` | `./build/sponge16_bench` |

`test.c` covers:
- the inverse round trip;
- AVX-512 against the reference, for the permutation and for the hash at every length up to
  2 × 896 + 65;
- padding distinctness;
- separation of round counts;
- fixed digests;
- the 10-round collisions of round A (they collide under round A at 10 rounds, and not at 12
  or under round B).

The AVX-512 parts are skipped on CPUs without AVX512F, AVX512BW, AVX512VBMI and VAES.
