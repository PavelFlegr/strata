LATTICE ?= ../lattice/lattice
STRATA_KERNEL_DIR ?= ../strata/src/kernel

.PHONY: all clean test server lats-server cli dst kernel freestanding db

all: freestanding test lats-server cli dst kernel

build:
	mkdir -p build

build/strata-synth: build synth/synth_main.c synth/graph_db.c synth/synth_x64.c synth/elf_emit.c
	gcc -std=c11 -O2 -Wall -Wextra synth/synth_main.c synth/graph_db.c synth/synth_x64.c synth/elf_emit.c -o build/strata-synth -lm

build/strata_db.o: build/strata-synth strata.lats
	./build/strata-synth emit-all strata.lats -o build/strata_db.o

db: build/strata_db.o

freestanding: build/strata_db.o
	$(LATTICE) compile src/core/lats_core.lats -o build/strata_core_app.o --freestanding
	ld -r build/strata_core_app.o build/strata_db.o -o build/strata_core.o
	test -z "$$(nm -u build/strata_core.o)"
	@echo "[OK] build/strata_core.o is 100% freestanding .lats core (0 undefined symbols)"

test: build/strata_db.o
	$(LATTICE) compile src/test/core_test.lats -o build/core_test --ldflags build/strata_db.o
	./build/core_test

server: lats-server

lats-server: build/strata_db.o
	$(LATTICE) compile src/server/lats_server.lats -o build/strata-lats-server --ldflags build/strata_db.o

cli: build/strata_db.o
	$(LATTICE) compile src/cli/main.lats -o build/strata-lats-cli --ldflags build/strata_db.o

dst: build/strata_db.o
	$(LATTICE) compile src/dst/main.lats -o build/strata-lats-dst --ldflags build/strata_db.o
	./build/strata-lats-dst

kernel: build/strata_db.o
	$(LATTICE) compile src/kernel/kernel.lats -o build/kernel_app.o --freestanding
	ld -r build/kernel_app.o build/strata_db.o -o build/kernel.o
	test -z "$$(nm -u build/kernel.o)"
	@echo "[OK] build/kernel.o is 100% freestanding Ring-0 .lats (0 undefined symbols)"
	@if [ -f $(STRATA_KERNEL_DIR)/boot.S ]; then \
		as --64 $(STRATA_KERNEL_DIR)/boot.S -o build/boot.o && \
		ld -nostdlib -static -T $(STRATA_KERNEL_DIR)/linker.ld build/boot.o build/kernel.o -o build/strata-lats-kernel.elf64 && \
		objcopy -O elf32-i386 build/strata-lats-kernel.elf64 build/strata-lats-kernel.elf && \
		echo "[OK] Linked Ring-0 KVM Multiboot ELF: build/strata-lats-kernel.elf"; \
	fi

clean:
	rm -rf build
