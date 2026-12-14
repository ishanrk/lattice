CC ?= cc
PYTHON ?= python3
CFLAGS ?= -O3
BASE := -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude
SOURCES := $(wildcard src/*.c)
HEADERS := $(wildcard include/lattice/*.h src/*.h src/*.inc)

.PHONY: all test clean
all: build/liblattice.so cli

build:
	mkdir -p $@

build/liblattice.so: $(SOURCES) $(HEADERS) Makefile | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) -fPIC -shared $(SOURCES) $(LDFLAGS) -o $@

build/portable.so: $(SOURCES) $(HEADERS) Makefile | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) -DLAT_SHAKE4_FORCE_PORTABLE -DLAT_NO_SIMD_FILTER -fPIC -shared $(SOURCES) $(LDFLAGS) -o $@

test: build/liblattice.so build/portable.so test-matrix prove probes tiny fixed stream demo check-header
	$(PYTHON) tests/test_geometry.py
	CC="$(CC)" $(PYTHON) tests/test_tiny_xof.py
	$(PYTHON) -m unittest discover -s tests -p test_tails.py
	$(PYTHON) tests/test_corpus.py --lib build/liblattice.so
	$(PYTHON) tests/test_shake.py build/liblattice.so
	$(PYTHON) tests/test_shake.py build/portable.so
	$(PYTHON) tests/test_ball.py build/liblattice.so
	$(PYTHON) tests/test_ball.py build/portable.so

clean:
	rm -rf build

build/test_filter: tests/test_filter.c src/reject.c $(HEADERS) | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) -UNDEBUG tests/test_filter.c src/reject.c $(LDFLAGS) -o $@

build/test_filter_portable: tests/test_filter.c src/reject.c $(HEADERS) | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) -UNDEBUG -DLAT_NO_SIMD_FILTER tests/test_filter.c src/reject.c $(LDFLAGS) -o $@

build/test_queue: tests/test_queue.c src/matrix.c src/reject.c $(HEADERS) | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) -UNDEBUG tests/test_queue.c src/matrix.c src/reject.c $(LDFLAGS) -o $@

.PHONY: test-matrix
test-matrix: build/test_filter build/test_filter_portable build/test_queue
	./build/test_filter
	./build/test_filter_portable
	./build/test_queue

BTVG ?= ../btvg
NATIVE ?= ../mlkem-native
BACKEND ?= portable
.PHONY: corpus native
corpus: build/liblattice.so build/portable.so
	$(PYTHON) scripts/check_corpus.py --repo "$(BTVG)" --lib build/liblattice.so --csv build/corpus.csv
	$(PYTHON) scripts/check_corpus.py --repo "$(BTVG)" --lib build/portable.so

native: build/liblattice.so
	$(PYTHON) tests/native/run.py --mlkem-native "$(NATIVE)" --btvg "$(BTVG)" --backend "$(BACKEND)"

DSA_SUITE ?= ../crypto-benchmark
.PHONY: dsa
dsa: build/liblattice.so
	$(PYTHON) tests/replay_ball.py --repo "$(DSA_SUITE)" --lib build/liblattice.so

.PHONY: prove
prove:
	CC="$(CC)" $(PYTHON) scripts/prove_round.py

.PHONY: bench
bench: | build
	CC="$(CC)" $(PYTHON) bench/run.py --csv build/bench.csv

SAN_FLAGS := -O2 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -fno-pie -no-pie
.PHONY: sanitize
sanitize: | build
	$(CC) $(CPPFLAGS) $(BASE) $(SAN_FLAGS) tests/test_safety.c $(SOURCES) $(LDFLAGS) -o build/check_safety
	./build/check_safety
	$(CC) $(CPPFLAGS) $(BASE) $(SAN_FLAGS) -DLAT_SHAKE4_FORCE_PORTABLE -DLAT_NO_SIMD_FILTER tests/test_safety.c $(SOURCES) $(LDFLAGS) -o build/check_safety_c
	./build/check_safety_c

build/census: scripts/census.c | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) $< $(LDFLAGS) -o $@

.PHONY: probes
probes: build/liblattice.so build/portable.so build/census minimum probe-header
	./build/census
	$(PYTHON) scripts/diagram.py > build/layout.svg
	cmp docs/layout.svg build/layout.svg
	$(PYTHON) scripts/probes.py
	$(PYTHON) scripts/probes.py --lib build/portable.so
	$(PYTHON) scripts/layout.py AAAA BBBB CCCC DDDD
	$(PYTHON) scripts/layout.py AABB AABB CCDD CCDD
	$(PYTHON) scripts/layout.py AAA ABB BBC
	$(PYTHON) scripts/layout.py AAB AAB BBC

build/minimum: scripts/minimum.c | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) $< $(LDFLAGS) -o $@

.PHONY: minimum
minimum: build/minimum
	./build/minimum

build/test_probes: tests/test_probes.c vectors/transpose.h $(SOURCES) $(HEADERS) | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) tests/test_probes.c $(SOURCES) $(LDFLAGS) -o $@

.PHONY: probe-header
probe-header: build/test_probes
	$(PYTHON) scripts/export_probes.py > build/transpose.h
	cmp vectors/transpose.h build/transpose.h
	./build/test_probes

.PHONY: tiny tiny-openssl
tiny: build/liblattice.so tiny-basis
	$(PYTHON) scripts/tiny_roots.py > build/tiny_roots.inc
	cmp src/tiny_roots.inc build/tiny_roots.inc
	$(PYTHON) tests/test_tiny.py

build/tiny_openssl: tests/tiny_openssl.c src/tiny.c src/tiny_xof.c $(HEADERS) | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) tests/tiny_openssl.c src/tiny.c src/tiny_xof.c $(LDFLAGS) -lcrypto -o $@

tiny-openssl: build/tiny_openssl
	./build/tiny_openssl --fixtures > build/tiny.txt
	cmp tests/data/tiny.txt build/tiny.txt
	./build/tiny_openssl --firmware > build/firmware.txt
	cmp examples/firmware/fixture.txt build/firmware.txt
	./build/tiny_openssl

M4_PYTHON ?= .venv-m4/bin/python
M4_JOBS ?= 3
.PHONY: arm
arm:
	$(M4_PYTHON) tests/arm/test_stack.py
	$(M4_PYTHON) tests/arm/run.py --jobs $(M4_JOBS)
	$(M4_PYTHON) tests/arm/stack.py build/arm/tiny.elf --max-stack 288 --json build/arm/stack.json

build/test_tiny_math: tests/test_tiny_math.c src/tiny.c $(HEADERS) | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) $< $(LDFLAGS) -o $@

.PHONY: tiny-basis algebra
tiny-basis: build/test_tiny_math
	$(PYTHON) scripts/sweep_bound.py
	./build/test_tiny_math

algebra: build/test_tiny_math
	$(PYTHON) scripts/sweep_bound.py
	./build/test_tiny_math --full

.PHONY: firmware
firmware:
	$(M4_PYTHON) examples/firmware/demo.py
	$(M4_PYTHON) tests/arm/stack.py --firmware build/firmware/demo.elf --max-stack 288 --json build/firmware/stack.json
	$(M4_PYTHON) tests/arm/test_firmware_stack.py build/firmware/demo.elf

.PHONY: fixed
fixed: build/liblattice.so
	$(PYTHON) tests/test_check_key.py
	$(PYTHON) tests/test_fixed.py build/liblattice.so

.PHONY: stream
stream: build/liblattice.so
	$(PYTHON) tests/test_stream.py build/liblattice.so

build/lattice-verify: tools/verify.c src/tiny.c src/tiny_xof.c src/stream.c $(HEADERS) | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) tools/verify.c src/tiny.c src/tiny_xof.c src/stream.c $(LDFLAGS) -o $@

.PHONY: cli cli-test package-test header
cli: build/lattice-verify

cli-test: cli
	$(PYTHON) tests/cli.py build/lattice-verify
	$(PYTHON) tests/cli_memory.py build/lattice-verify

header: | build
	$(PYTHON) scripts/amalgamate.py > build/lattice_verify.h

package-test:
	$(PYTHON) tests/test_package.py

.PHONY: firmware-fixed
firmware-fixed:
	$(M4_PYTHON) examples/firmware/demo.py --fixed
	$(M4_PYTHON) tests/arm/stack.py --fixed build/fixed/demo.elf --max-stack 200 --json build/fixed/stack.json
	$(M4_PYTHON) tests/arm/test_firmware_stack.py --fixed build/fixed/demo.elf

.PHONY: prove-arm
prove-arm: firmware firmware-fixed
	$(M4_PYTHON) tests/arm/test_permutation.py build/firmware/demo.elf
	$(M4_PYTHON) tests/arm/test_permutation.py --fixed build/fixed/demo.elf
	$(M4_PYTHON) tests/arm/test_registers.py build/firmware/demo.elf
	$(M4_PYTHON) tests/arm/test_registers.py --fixed build/fixed/demo.elf

.PHONY: demo check-header
demo: cli
	$(PYTHON) examples/verify_image.py

check-header: header
	cmp dist/lattice_verify.h build/lattice_verify.h
