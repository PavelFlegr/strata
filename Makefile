# Directory holding this repo's sibling checkouts. In a git worktree that is the
# parent of the main checkout, not of the worktree.
MAIN_CHECKOUT := $(patsubst %/.git,%,$(shell git rev-parse --path-format=absolute --git-common-dir 2>/dev/null))
SIBLINGS := $(abspath $(or $(MAIN_CHECKOUT),$(CURDIR))/..)

# The Lattice compiler. Override on the command line or in the environment.
LATTICE ?= $(SIBLINGS)/lattice/lattice
# Optional: the Ring-0 ELF link step uses boot.S and linker.ld from a sibling
# checkout of the Odin strata repo (../strata). Without it `make kernel` still
# builds and checks build/kernel.o, and skips the link.
STRATA_KERNEL_DIR ?= $(SIBLINGS)/strata/src/kernel
KERNEL_LINK_SKIP = Ring-0 kernel ELF not linked: no boot.S in $(STRATA_KERNEL_DIR) (set STRATA_KERNEL_DIR)

.PHONY: all build check clean test test-bin dst-bin regress server lats-server cli dst kernel freestanding bench-client microbench lib lib-test

all: freestanding test lats-server cli dst kernel

build:
	@command -v $(LATTICE) >/dev/null || { echo "Lattice compiler not found: $(LATTICE) (set LATTICE=/path/to/lattice)"; exit 1; }
	mkdir -p build

freestanding: build
	$(LATTICE) compile src/core/lats_core.lats -o build/strata_core.o --freestanding
	test -z "$$(nm -u build/strata_core.o)"
	@echo "[OK] build/strata_core.o is 100% freestanding .lats core (0 undefined symbols)"

# Build everything, then run core_test, DST and every scripts/*_test.py
check: freestanding test-bin lats-server cli dst-bin kernel bench-client microbench
	python3 scripts/run_tests.py $(if $(wildcard $(STRATA_KERNEL_DIR)/boot.S),,--skip "$(KERNEL_LINK_SKIP)") build/core_test build/strata-lats-dst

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
	@if [ -f $(STRATA_KERNEL_DIR)/boot.S ]; then \
		as --64 $(STRATA_KERNEL_DIR)/boot.S -o build/boot.o && \
		ld -nostdlib -static -T $(STRATA_KERNEL_DIR)/linker.ld build/boot.o build/kernel.o -o build/strata-lats-kernel.elf64 && \
		objcopy -O elf32-i386 build/strata-lats-kernel.elf64 build/strata-lats-kernel.elf && \
		echo "[OK] Linked Ring-0 KVM Multiboot ELF: build/strata-lats-kernel.elf"; \
	else \
		echo "[SKIP] $(KERNEL_LINK_SKIP)"; \
	fi

# Pipelined GET throughput client: build/fast_client <tcp-port> <unix-socket-path> [rounds]
bench-client: build
	$(LATTICE) compile src/bench/fast_client.lats -o build/fast_client

# In-process storage microbenchmarks
microbench: build
	$(LATTICE) compile src/test/lats_strata_bench.lats -o build/lats_strata_bench

# Embedded SQLite-style static library (build/libstrata.a + include/strata.h)
lib: build
	$(LATTICE) compile src/lib/libstrata.lats -o build/libstrata.o
	ar rcs build/libstrata.a build/libstrata.o
	@echo "[OK] Built embedded library: build/libstrata.a (header: include/strata.h)"

lib-test: lib
	gcc -O2 -Iinclude examples/embedded_c_test.c build/libstrata.a -lpthread -o build/embedded_c_test
	./build/embedded_c_test
	$(LATTICE) compile examples/embedded_lats_test.lats -o build/embedded_lats_test
	./build/embedded_lats_test

clean:
	rm -rf build
