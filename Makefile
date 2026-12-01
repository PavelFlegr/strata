# Directory holding this repo's sibling checkouts. In a git worktree that is the
# parent of the main checkout, not of the worktree.
MAIN_CHECKOUT := $(patsubst %/.git,%,$(shell git rev-parse --path-format=absolute --git-common-dir 2>/dev/null))
SIBLINGS := $(abspath $(or $(MAIN_CHECKOUT),$(CURDIR))/..)

# The Lattice compiler. Override on the command line or in the environment.
# Lattice review-9-fixes (imperative Plane 0); lattice main is the purely algebraic
# language, which has no while/set/load/store and cannot compile strata
LATTICE ?= $(SIBLINGS)/lattice-r9/lattice
# The test scripts compile helpers too (net_regression_test.py): give them the same compiler
export LATTICE
# Optional: set STRATA_KERNEL_DIR to a directory containing boot.S and linker.ld
# to also link a bootable Ring-0 Multiboot ELF (build/strata-lats-kernel.elf).
# When unset, `make kernel` builds and verifies the freestanding build/kernel.o.
STRATA_KERNEL_DIR ?=
KERNEL_LINK_SKIP = Ring-0 kernel ELF not linked: no boot.S in $(STRATA_KERNEL_DIR)

.PHONY: all build check clean test test-bin dst-bin regress server lats-server cli dst kernel freestanding bench-client microbench lib lib-test lib-test-bin

all: freestanding test lats-server cli dst kernel

build:
	@command -v $(LATTICE) >/dev/null || { echo "Lattice compiler not found: $(LATTICE) (set LATTICE=/path/to/lattice)"; exit 1; }
	mkdir -p build

freestanding: build
	$(LATTICE) compile src/core/lats_core.lats -o build/strata_core.o --freestanding
	test -z "$$(nm -u build/strata_core.o)"
	@echo "[OK] build/strata_core.o is 100% freestanding .lats core (0 undefined symbols)"

# Build everything, then run core_test, DST, the embedded library tests and every
# scripts/*_test.py, all through run_tests.py so their [SKIP] and [KNOWN FAILURE]
# lines reach the summary
check: freestanding test-bin lats-server cli dst-bin kernel bench-client microbench lib-test-bin
	python3 scripts/run_tests.py $(if $(STRATA_KERNEL_DIR),$(if $(wildcard $(STRATA_KERNEL_DIR)/boot.S),,--skip "$(KERNEL_LINK_SKIP)")) build/core_test build/strata-lats-dst $(EMBEDDED_TESTS)

test-bin: build
	$(LATTICE) compile src/test/core_test.lats -o build/core_test

test: test-bin
	./build/core_test

# Only the scripts/*_test.py suites, against a live server
regress: lats-server cli bench-client microbench
	python3 scripts/run_tests.py

server: lats-server

lats-server: build
	$(LATTICE) compile src/server/lats_server.lats -o build/strata-lats-server

cli: build
	$(LATTICE) compile src/cli/main.lats -o build/strata-lats-cli

dst-bin: build
	$(LATTICE) compile src/dst/main.lats -o build/strata-lats-dst

dst: dst-bin
	./build/strata-lats-dst

kernel: build
	$(LATTICE) compile src/kernel/kernel.lats -o build/kernel.o --freestanding
	test -z "$$(nm -u build/kernel.o)"
	@echo "[OK] build/kernel.o is 100% freestanding Ring-0 .lats (0 undefined symbols)"
	@# An ELF from an earlier build would otherwise be booted by kernel_boot_test.py
	@# although it no longer matches build/kernel.o
	rm -f build/strata-lats-kernel.elf build/strata-lats-kernel.elf64 build/boot.o
	@if [ -n "$(STRATA_KERNEL_DIR)" ]; then \
		if [ -f "$(STRATA_KERNEL_DIR)/boot.S" ]; then \
			as --64 "$(STRATA_KERNEL_DIR)/boot.S" -o build/boot.o && \
			ld -nostdlib -static -T "$(STRATA_KERNEL_DIR)/linker.ld" build/boot.o build/kernel.o -o build/strata-lats-kernel.elf64 && \
			objcopy -O elf32-i386 build/strata-lats-kernel.elf64 build/strata-lats-kernel.elf && \
			echo "[OK] Linked Ring-0 KVM Multiboot ELF: build/strata-lats-kernel.elf"; \
		else \
			echo "[SKIP] $(KERNEL_LINK_SKIP)"; \
		fi; \
	fi

# Pipelined GET throughput client: build/fast_client <tcp-port> <unix-socket-path> [rounds]
bench-client: build
	$(LATTICE) compile src/bench/fast_client.lats -o build/fast_client

# In-process storage microbenchmarks
microbench: build
	$(LATTICE) compile src/test/lats_strata_bench.lats -o build/lats_strata_bench

# Embedded SQLite-style static library (build/libstrata.a + include/strata.h)
# Only the strata_* functions declared in strata.h stay global: the engine's own
# functions (now_ms, crc32_ieee, sha256_*, ...) are made local so they can't clash
# with a host program's symbols. libc/pthread references stay undefined as usual.
lib: build
	$(LATTICE) compile src/lib/libstrata.lats -o build/libstrata-all.o
	grep -o '\bstrata_[a-z_]*(' include/strata.h | tr -d '(' | sort -u > build/libstrata.syms
	objcopy --keep-global-symbols=build/libstrata.syms build/libstrata-all.o build/libstrata.o
	test -z "$$(nm -g --defined-only build/libstrata.o | awk '{print $$3}' | grep -vxF -f build/libstrata.syms)"
	test "$$(nm -g --defined-only build/libstrata.o | wc -l)" -eq "$$(wc -l < build/libstrata.syms)"
	rm -f build/libstrata.a
	ar rcs build/libstrata.a build/libstrata.o
	@echo "[OK] Built embedded library: build/libstrata.a (header: include/strata.h, exports only strata_*)"

EMBEDDED_TESTS = build/embedded_c_test build/embedded_regression_test build/embedded_gate_batch_test build/embedded_lats_test build/embedded_rules_test

lib-test-bin: lib
	gcc -O2 -Iinclude examples/embedded_c_test.c build/libstrata.a -lpthread -o build/embedded_c_test
	gcc -O2 -Wall -Iinclude examples/embedded_regression_test.c build/libstrata.a -lpthread -o build/embedded_regression_test
	gcc -O2 -Wall -Iinclude examples/embedded_gate_batch_test.c build/libstrata.a -lpthread -o build/embedded_gate_batch_test
	$(LATTICE) compile examples/embedded_lats_test.lats -o build/embedded_lats_test
	$(LATTICE) compile examples/embedded_rules_test.lats -o build/embedded_rules_test

lib-test: lib-test-bin
	for t in $(EMBEDDED_TESTS); do ./$$t || exit 1; done

stress: lib
	gcc -O2 -Wall -Iinclude bench/stress_test.c build/libstrata.a -lpthread -o build/stress_test
	gcc -O2 -Wall -Iinclude bench/breaker_test.c build/libstrata.a -lpthread -o build/breaker_test
	./build/stress_test
	./build/breaker_test

clean:
	rm -rf build
