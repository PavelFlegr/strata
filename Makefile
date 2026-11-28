LATTICE ?= ../lattice/lattice
# Optional: the Ring-0 ELF link step uses boot.S and linker.ld from a sibling
# checkout of the Odin strata repo (../strata). Without it `make kernel` still
# builds and checks build/kernel.o, and just skips the link.
STRATA_KERNEL_DIR ?= ../strata/src/kernel

.PHONY: all clean test regress server lats-server cli dst kernel freestanding bench-client microbench

all: freestanding test lats-server cli dst kernel

build:
	mkdir -p build

freestanding: build
	$(LATTICE) compile src/core/lats_core.lats -o build/strata_core.o --freestanding
	test -z "$$(nm -u build/strata_core.o)"
	@echo "[OK] build/strata_core.o is 100% freestanding .lats core (0 undefined symbols)"

test: build
	$(LATTICE) compile src/test/core_test.lats -o build/core_test
	./build/core_test

# End-to-end regression suites against a live server (slower than `make test`)
regress: lats-server cli
	python3 scripts/audit_regression_test.py
	python3 scripts/review_regression_test.py
	python3 scripts/raft_cluster_test.py
	python3 scripts/fault_injection_test.py

server: lats-server

lats-server: build
	$(LATTICE) compile src/server/lats_server.lats -o build/strata-lats-server

cli: build
	$(LATTICE) compile src/cli/main.lats -o build/strata-lats-cli

dst: build
	$(LATTICE) compile src/dst/main.lats -o build/strata-lats-dst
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
	fi

# Pipelined GET throughput client: build/fast_client <tcp-port> <unix-socket-path>
bench-client: build
	$(LATTICE) compile src/bench/fast_client.lats -o build/fast_client

# In-process storage microbenchmarks
microbench: build
	$(LATTICE) compile src/test/lats_strata_bench.lats -o build/lats_strata_bench

clean:
	rm -rf build
