# Copyright (c) 2026 Jyrki Alakuijala
# SPDX-License-Identifier: MIT
# PikasekoHash-256. Targets: all (default), test, test-python, bench, bench-portable, battery, fuzz,
# candidates (candidates/sponge16, x86-64 only), clean.
#   make                     library, tests, tools: on x86-64 the AVX-512, AVX2 and AES-NI
#                            code, on AArch64 the ARMv8 AES code, and the portable code
#   make PORTABLE=1          portable code only (the default on other targets); the programs
#                            are built with -DPIKASEKO256_PORTABLE_ONLY
#   make test                tests; implementations the CPU lacks are skipped
#   make test RUN=qemu-s390x run the test programs under an emulator (cross builds)
# Variables: CC, AR, CFLAGS, LDFLAGS (e.g. LDFLAGS=-static), PORTABLE, RUN.
CC ?= cc
AR ?= ar
CFLAGS ?= -O2 -Wall -Wextra -std=c11
LDFLAGS ?=
RUN ?=
ISA = -mavx512f -mavx512bw -mvaes
# gcc: code hoisting and tree PRE make the step spill registers; switched off for the AVX-512 file.
AVXOPT = $(shell $(CC) -fno-code-hoisting -fno-tree-pre -E -x c /dev/null >/dev/null 2>&1 && echo -fno-code-hoisting -fno-tree-pre)
INC = -Iinclude -Isrc

# Target: x86-64, little-endian AArch64, or other (portable-only by default).
MACHINE := $(shell $(CC) -dumpmachine 2>/dev/null)
ARCH := $(if $(filter x86_64-% amd64-%,$(MACHINE)),x86,$(if $(filter aarch64-% arm64-%,$(MACHINE)),arm64,other))
ifeq ($(ARCH),other)
PORTABLE ?= 1
else
PORTABLE ?= 0
endif

ifneq ($(PORTABLE),0)
OBJ = build/pikaseko256_portable.o build/pikaseko256_dispatch.o
DEFS = -DPIKASEKO256_PORTABLE_ONLY
else ifeq ($(ARCH),x86)
OBJ = build/pikaseko256_avx512.o build/pikaseko256_avx2.o build/pikaseko256_aesni.o build/pikaseko256_portable.o build/pikaseko256_dispatch.o
DEFS =
else ifeq ($(ARCH),arm64)
OBJ = build/pikaseko256_neon.o build/pikaseko256_portable.o build/pikaseko256_dispatch.o
DEFS =
else
$(error PORTABLE=0 needs an x86-64 or AArch64 target)
endif
BIN = build/test build/vectors build/bench build/battery build/diffusion build/verify_step_collisions
LIB = build/libpikaseko256.a

all: $(BIN)

build:
	mkdir -p build

# Rebuild everything when the build mode changes.
MODE = PORTABLE=$(PORTABLE) CC=$(CC) AR=$(AR) CFLAGS=$(CFLAGS) LDFLAGS=$(LDFLAGS)
build/mode: FORCE | build
	@echo '$(MODE)' | cmp -s - $@ || echo '$(MODE)' > $@

build/pikaseko256_avx512.o: src/pikaseko256_avx512.c src/pikaseko256_consts.h include/pikaseko256.h include/pikaseko256_analysis.h build/mode | build
	$(CC) $(CFLAGS) $(AVXOPT) $(ISA) $(INC) -c $< -o $@

SIMD_DEPS = src/pikaseko256_simd.h src/pikaseko256_impl.h src/pikaseko256_consts.h include/pikaseko256.h include/pikaseko256_analysis.h build/mode
build/pikaseko256_avx2.o: src/pikaseko256_avx2.c $(SIMD_DEPS) | build
	$(CC) $(CFLAGS) -mavx2 -mvaes -maes $(INC) -c $< -o $@

build/pikaseko256_aesni.o: src/pikaseko256_aesni.c $(SIMD_DEPS) | build
	$(CC) $(CFLAGS) -maes $(INC) -c $< -o $@

build/pikaseko256_neon.o: src/pikaseko256_neon.c $(SIMD_DEPS) | build
	$(CC) $(CFLAGS) -march=armv8-a+crypto $(INC) -c $< -o $@

build/pikaseko256_portable.o: src/pikaseko256_portable.c src/pikaseko256_consts.h include/pikaseko256.h include/pikaseko256_analysis.h build/mode | build
	$(CC) $(CFLAGS) $(INC) -c $< -o $@

build/pikaseko256_dispatch.o: src/pikaseko256_dispatch.c src/pikaseko256_impl.h include/pikaseko256.h include/pikaseko256_analysis.h build/mode | build
	$(CC) $(CFLAGS) $(DEFS) $(INC) -c $< -o $@

$(LIB): $(OBJ)
	rm -f $@
	$(AR) rcs $@ $^

HDRS = include/pikaseko256.h include/pikaseko256_analysis.h build/mode
build/test: test/test.c $(HDRS) $(LIB)
	$(CC) $(CFLAGS) $(DEFS) $(INC) $< $(LIB) $(LDFLAGS) -o $@
build/vectors: test/vectors.c $(HDRS) $(LIB)
	$(CC) $(CFLAGS) $(DEFS) $(INC) $< $(LIB) $(LDFLAGS) -o $@
build/bench: bench/bench.c $(HDRS) $(LIB)
	$(CC) $(CFLAGS) $(DEFS) $(INC) $< $(LIB) $(LDFLAGS) -o $@
build/battery: tools/battery.c $(HDRS) $(LIB)
	$(CC) $(CFLAGS) $(DEFS) -D_POSIX_C_SOURCE=200809L $(INC) $< $(LIB) $(LDFLAGS) -lm -o $@
build/diffusion: tools/diffusion.c $(HDRS) $(LIB)
	$(CC) $(CFLAGS) $(DEFS) $(INC) $< $(LIB) $(LDFLAGS) -o $@
build/verify_step_collisions: tools/verify_step_collisions.c $(HDRS) $(LIB)
	$(CC) $(CFLAGS) $(DEFS) $(INC) $< $(LIB) $(LDFLAGS) -o $@

test: build/test build/vectors build/verify_step_collisions
	$(RUN) ./build/test test/test_vectors.txt
	$(RUN) ./build/vectors | diff - test/test_vectors.txt && echo "test_vectors.txt reproduced"
	$(RUN) ./build/verify_step_collisions analysis/data/step_collision_t*.txt

# Speed of the implementation pikaseko256() uses; ./build/bench --impl NAME for another.
bench: build/bench
	$(RUN) ./build/bench
	$(RUN) ./build/bench --keyed

bench-portable: build/bench
	$(RUN) ./build/bench --impl portable --max 65536 --reps 5
	$(RUN) ./build/bench --impl portable --max 65536 --reps 5 --keyed

battery: build/battery
	$(RUN) ./build/battery

# The Python reference (ref/pikaseko256.py, from SPEC.md) against the test vectors.
test-python:
	python3 ref/pikaseko256.py --checksum
	python3 tools/gen_step0.py | diff - src/pikaseko256_step0.h && echo "src/pikaseko256_step0.h reproduced"

# Fuzzing (clang with libFuzzer): every implementation against the portable one, one-shot
# and streaming, under ASan and UBSan. make fuzz FUZZTIME=60
FUZZ_CC ?= clang
FUZZTIME ?= 60
FZ = -O1 -g -std=c11 -fsanitize=address,undefined -fno-sanitize-recover=all $(INC)
FUZZ_SRC = src/pikaseko256_portable.c src/pikaseko256_dispatch.c
ifeq ($(PORTABLE)-$(ARCH),0-x86)
FUZZ_SIMD = $(FUZZ_CC) $(FZ) -mavx512f -mavx512bw -mvaes -c src/pikaseko256_avx512.c -o build/fuzzobj/avx512.o && \
            $(FUZZ_CC) $(FZ) -mavx2 -mvaes -maes -c src/pikaseko256_avx2.c -o build/fuzzobj/avx2.o && \
            $(FUZZ_CC) $(FZ) -maes -c src/pikaseko256_aesni.c -o build/fuzzobj/aesni.o
else ifeq ($(PORTABLE)-$(ARCH),0-arm64)
FUZZ_SIMD = $(FUZZ_CC) $(FZ) -march=armv8-a+crypto -c src/pikaseko256_neon.c -o build/fuzzobj/neon.o
else
FUZZ_SIMD = true
endif
build/fuzz: test/fuzz.c $(wildcard src/*.c src/*.h include/*.h) build/mode | build
	rm -rf build/fuzzobj && mkdir -p build/fuzzobj
	$(FUZZ_SIMD)
	$(FUZZ_CC) $(FZ) $(DEFS) -fsanitize=fuzzer $< $(FUZZ_SRC) $$(ls build/fuzzobj/*.o 2>/dev/null) -o $@
fuzz: build/fuzz
	mkdir -p build/fuzz-corpus
	./build/fuzz -max_total_time=$(FUZZTIME) -max_len=5000 build/fuzz-corpus

# Version 2 candidate: candidates/sponge16 (x86-64; the AVX-512 code is tested only on CPUs
# with AVX512F, AVX512BW, AVX512VBMI and VAES). Not part of the library and not built by CI.
C16 = candidates/sponge16
C16_DEPS = $(C16)/sponge16.h $(C16)/sponge16_consts.h build/mode
build/sponge16_ref.o: $(C16)/sponge16_ref.c $(C16_DEPS) | build
	$(CC) $(CFLAGS) -c $< -o $@
build/sponge16_avx512.o: $(C16)/sponge16_avx512.c $(C16_DEPS) | build
	$(CC) $(CFLAGS) $(ISA) -mavx512vbmi -c $< -o $@
build/sponge16_test: $(C16)/test.c $(C16)/test_digests.inc build/sponge16_ref.o build/sponge16_avx512.o
	$(CC) $(CFLAGS) $< build/sponge16_ref.o build/sponge16_avx512.o $(LDFLAGS) -o $@
build/sponge16_bench: $(C16)/bench.c build/sponge16_ref.o build/sponge16_avx512.o
	$(CC) $(CFLAGS) $< build/sponge16_ref.o build/sponge16_avx512.o $(LDFLAGS) -o $@
candidates: build/sponge16_test build/sponge16_bench
	$(RUN) ./build/sponge16_test $(C16)/collisions/r10_*.txt
	python3 $(C16)/gen_consts.py | diff - $(C16)/sponge16_consts.h && echo "sponge16_consts.h reproduced"

clean:
	rm -rf build

.PHONY: all test test-python bench bench-portable battery fuzz candidates clean FORCE
