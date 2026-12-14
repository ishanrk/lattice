CC ?= cc
PYTHON ?= python3
CFLAGS ?= -O3
BASE := -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude
SOURCES := $(wildcard src/*.c)
HEADERS := $(wildcard include/lattice/*.h src/*.h)

.PHONY: all test clean
all: build/liblattice.so

build:
	mkdir -p $@

build/liblattice.so: $(SOURCES) $(HEADERS) Makefile | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) -fPIC -shared $(SOURCES) $(LDFLAGS) -o $@

build/portable.so: $(SOURCES) $(HEADERS) Makefile | build
	$(CC) $(CPPFLAGS) $(BASE) $(CFLAGS) -DLAT_SHAKE4_FORCE_PORTABLE -fPIC -shared $(SOURCES) $(LDFLAGS) -o $@

test: build/liblattice.so build/portable.so
	$(PYTHON) tests/test_geometry.py
	$(PYTHON) tests/test_shake.py build/liblattice.so
	$(PYTHON) tests/test_shake.py build/portable.so

clean:
	rm -rf build
