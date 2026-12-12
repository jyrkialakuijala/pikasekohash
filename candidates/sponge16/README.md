# sponge16: a version 2 candidate (experimental)

**Status: research code. 12 rounds are broken, and no round count is claimed to be secure.
This is not part of the library. The function can change, and the digests in
`test_digests.inc` are not frozen test vectors.**

sponge16 is an answer to open problem 2 in [ANALYSIS.md](../../ANALYSIS.md), section 13:
replace the non-injective step with a permutation. The PikasekoHash-256 step cannot be
inverted, and that is why its free-start collisions are practical (ANALYSIS.md, section 4).
sponge16 keeps the same resources: 16 zmm registers (8192 bits) and VAES rounds. It uses
them as a sponge on a bijective permutation, and the permutation is a butterfly of AES-round
Feistel pairs.

## Construction

The portable reference [sponge16_ref.c](sponge16_ref.c) is the specification.

**Permutation.** The state is 16 registers r0..r15 of 64 bytes, each holding four AES blocks.
Round r (r = 0, 1, ...) uses stride S = 1, 2, 4, 8 for r mod 4 = 0, 1, 2, 3. For each pair
(i, j = i + S) with bit S clear in i:

```
r_j = aesenc(r_j, rot(r_i) ^ [RC[r] if i == 0])     rot: block b <- block b+1 (even r), b+2 (odd r)
r_i = aesenc(r_i, r_j)                              (the new r_j)
```

- `aesenc` is one AES round on each block: ShiftRows, SubBytes, MixColumns, xor key.
- Each pair is a two-branch Feistel network, so every round is a bijection. The test inverts
  it.
- A round is 16 VAESENC and 8 block shuffles. After 4 rounds, every register depends on all
  16.
- The round constant on the pair of r0 breaks the all-equal state.

**Sponge.**
- Rate: r0..r13 (896 bytes). Capacity: r14, r15 (1024 bits).
- Initial value: the fractional parts of the square roots of the first 128 primes (row 0 is
  the SHA-512 initial value). Word 7 of r15 is xored with the domain word
  `rounds << 56 | 896 << 32 | 1024 << 16 | 256`.
- Padding: the last block (0 to 895 bytes, always present) gets 0x01 after the message and
  0x80 in byte 895.
- Digest: bytes 0..31 of r0 after the last permutation.
- Round constants: cube roots of primes 129 onwards ([gen_consts.py](gen_consts.py)).

## Cryptanalysis

Four reviews of the 12-round version are in
[analysis/reviews/sponge16](../../analysis/reviews/sponge16/). Start with
[summary.md](../../analysis/reviews/sponge16/summary.md).

| finding | rounds | status |
|---|---|---|
| Collisions of the hash from the real initial value, about 0.1 s each; multicollisions; independent of the capacity | 10 | measured: three pairs in [collisions/](collisions/), checked by `make candidates` |
| Probability-1 truncated differential and zero-sums on the permutation (inside-out, starting from the capacity) | 12, 13 | measured on the permutation, not a hash attack |
| Rounds needed to diffuse every input bit | 8 forward, 6 backward | measured |
| Differential trail bound, whole permutation | ≥ 102 active S-boxes at 12 rounds | proven in the byte-level truncated model |
| Linear trail bound, whole permutation | ≥ 57 at 12 rounds; ≥ 166 from message to digest | proven in the same model; trails checked on the real round |

**Why the collisions are cheap:**
- The first three rounds (strides 1, 2, 4) never mix r0..r7 with r8..r15. The upper half
  includes the capacity, so the message controls the lower half completely there.
- A Feistel pair can cancel its own difference.
- The cancelled state leaves the capacity untouched for the last three rounds.

The attacker chooses values wherever the S-box conditions are, so the S-box bounds do not
measure this attack. The round count has to be set against the constructive attack.

**Why the permutation distinguisher exists:** the key path `rot(r_i)` has no S-box, so a byte
of r0 reaches r15 through four plain copies.

**What would be needed (not measured):**
- at least 16 rounds, which gives about 6 rounds of margin against the collision
  construction;
- 18 to 20 rounds to cover the forward and backward diffusion;
- or one of these structural changes:
  - put one capacity register in each half of every stride split (for example r7 and r8);
  - put an S-box on the key path.

## Speed

Measured on an AMD Ryzen 9 9950X3D (Zen 5), one thread, gcc, AVX-512 code. The machine was
otherwise idle; these are the development implementation's numbers, and this C11 port
was within 10% of it when the two ran side by side on a loaded machine.

| rounds | 8 B | 1000 B | bulk (16 KiB) |
|---|---|---|---|
| 12 (broken) | 24 ns | 58 ns | 26.1 GB/s |
| 16 | 35 ns | 80 ns | 19.4 GB/s |
| 24 | 58 ns | 125 ns | 12.9 GB/s |

For comparison, the version 1 library takes 37 to 39 ns per short input and runs at 23.7 GB/s
in bulk on the same machine (README.md, Speed). Its step is not a permutation.

## Files and build

`make candidates` (x86-64) builds and runs the tests. It also checks that
`sponge16_consts.h` matches the generator. CI does not build the candidate.

| file | content |
|---|---|
| `sponge16.h` | API: permutation, inverse and hash, reference and AVX-512 |
| `sponge16_ref.c` | portable reference, byte-level AES (slow, not constant time) |
| `sponge16_avx512.c` | AVX512F + AVX512BW + VAES; the state stays in registers |
| `sponge16_consts.h`, `gen_consts.py` | initial value and round constants |
| `test.c`, `test_digests.inc` | tests (described below) |
| `collisions/r10_*.txt` | three 10-round collisions (two 1792-byte messages each) |
| `bench.c` | `./build/sponge16_bench` |

`test.c` covers:
- the inverse round trip;
- AVX-512 against the reference, for the permutation and for the hash at every length up to
  2 × 896 + 65;
- padding distinctness;
- separation of round counts;
- fixed digests;
- the 10-round collisions.

The AVX-512 parts are skipped on CPUs without AVX-512 and VAES.
