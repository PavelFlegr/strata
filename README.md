# Strata

A high-performance, multi-database relational & key-value storage engine built in [Lattice](https://github.com/PavelFlegr/lattice) using a declarative `.lats` Semantic Graph (`strata.lats`), 16 `mmap`-backed shards, lock-free x86-TSO Seqlock reads, zero-dependency Linux `io_uring`, and a 37 KiB freestanding Ring-0 KVM unikernel target.

## Architecture

- **Declarative `.lats` Storage Core (`strata.lats`):** Synthesizes Robin-Hood hash indexes with hardware SSE4.2 CRC-32C WAL + crash recovery, branchless B-Tree range scans, variable-length blob storage (`32 MiB` arena), TTL index, `CHECK` guards, incremental materialized views (`HotPostsSum`), foreign-key joins (`PostCatJoin`), and atomic/snapshot transactions directly to native x86-64.
- **16-Shard `mmap` + Seqlock Engine (`src/server/lats_server.lat`):**
  - 16 independent `mmap`-backed index shards (`<data>.s0.idx`..`s15.idx`) with transparent 2× dynamic auto-grow and pre-allocated `<data>.sN.wal` logs.
  - Lock-free x86-TSO Seqlock `OP_GET` read path with zero lock contention.
  - Pipelined TCP framing, `AF_UNIX` (`--unix`), and zero-dependency Linux `io_uring` (`--uring`, 16 `SO_REUSEPORT` rings with `IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS`).
- **PostgreSQL-Style Shared Multi-Database Isolation:**
  - `OP_CREATE_DB` (`0x0B`), `OP_USE_DB` (`0x0C`), `OP_LIST_DBS` (`0x0D`) persisted in `<data>.dbs`.
  - Multiple applications share a single `strata-lats-server` daemon with isolated keyspaces and per-DB sequences.
- **Full Feature Parity:** SSI MVCC write-skew detection (`409`), HMAC-SHA256 `AUTH`, TTL expiration, full-text search (`FTS_SEARCH`), views, constraints, RBAC, Raft log, PITR segments, `/healthz` + `/metrics`, deterministic simulation testing (`src/dst/main.lat`), CLI (`src/cli/main.lat`), and a 100% freestanding Ring-0 KVM unikernel (`src/kernel/kernel.lat`).

## Benchmarks

Measured on Linux x86-64 against PostgreSQL 19.0 (localhost):

| Workload | Strata (`.lats`) | PostgreSQL 19.0 | Speedup |
| :--- | ---: | ---: | ---: |
| Pipelined `GET` (`AF_UNIX`, native client) | **57.2M ops/s** | — | — |
| Pipelined `GET` (`AF_INET` TCP, native client) | **39.2M ops/s** | — | — |
| 16-client unpipelined `GET` | **274,507 ops/s** | 11,935 ops/s | **23.0×** |
| Async `MUTATE` | **25,610 ops/s** | 2,462 ops/s | **10.4×** |

## Building

Requires the [Lattice](https://github.com/PavelFlegr/lattice) compiler (`LATTICE=/path/to/lattice`):

```bash
# Build everything (freestanding core, tests, server, CLI, DST, Ring-0 kernel)
make LATTICE=../lattice/lattice

# Or build just the .lats multi-DB server
make lats-server LATTICE=../lattice/lattice
```

## Running

```bash
# Start shared multi-DB server with 16 io_uring rings
./build/strata-lats-server \
  --port 7430 \
  --metrics-port 9430 \
  --data /var/lib/strata-shared/data.img \
  --uring

# Optional: Unix domain socket mode
./build/strata-lats-server --unix /run/strata.sock --data /var/lib/strata-shared/data.img
```

Health & metrics:

```bash
curl http://127.0.0.1:9430/healthz
```

## Project Layout

- `strata.lats` — Declarative Semantic Graph defining relations, indexes, views, joins, transactions, and physical realizations.
- `src/server/lats_server.lat` — Full multi-DB server (16-shard `mmap`, Seqlock, WAL, blobs, MVCC, Auth, HTTP `/healthz`).
- `src/server/io_uring.lat` — Zero-dependency raw Linux `io_uring` reactor.
- `src/core/` — Freestanding core modules (`engine`, `btree`, `wal`, `mvcc`, `blob_store`, `query_engine`, `raft`, `crypto`, `wire`, `simd_scan`, `zset`).
- `src/cli/main.lat` — Lightweight native CLI (`18 KiB`).
- `src/dst/main.lat` — Deterministic simulation tester (crash/recovery fuzzing).
- `src/kernel/kernel.lat` — Freestanding Ring-0 KVM unikernel (`37 KiB` Multiboot ELF).
- `bench/` & `src/bench/` — Go and native Lattice throughput benchmarks.
- `scripts/` — End-to-end and crash-recovery test suites.
