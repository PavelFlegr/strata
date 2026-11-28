# Strata

A high-performance, multi-database relational & key-value storage engine written **100% in [Lattice](https://github.com/PavelFlegr/lattice) Unified `.lats` S-Expressions** — declarative semantic storage graphs (`strata.lats`), 16 `mmap`-backed shards, lock-free x86-TSO Seqlock reads, zero-dependency Linux `io_uring`, and a 37 KiB freestanding Ring-0 KVM unikernel target.

## Architecture

- **100% Unified `.lats` Codebase (0 `.lat` files):** Every module — from the declarative Semantic Graph (`strata.lats`) to the freestanding core, `io_uring` reactor, CLI, DST fuzzer, and Ring-0 KVM kernel — is authored in Lattice's canonical `.lats` S-expression frontend.
- **Declarative `.lats` Storage Core (`strata.lats`):** Synthesizes Robin-Hood hash indexes with hardware SSE4.2 CRC-32C WAL + crash recovery, branchless B-Tree range scans, variable-length blob storage (`32 MiB` arena), TTL index, `CHECK` guards, incremental materialized views (`HotPostsSum`), foreign-key joins (`PostCatJoin`), and atomic/snapshot transactions directly to native x86-64.
- **16-Shard `mmap` + Seqlock Engine (`src/server/lats_server.lats`):**
  - 16 independent `mmap`-backed index shards (`<data>.s0.idx`..`s15.idx`) with transparent 2× dynamic auto-grow and pre-allocated `<data>.sN.wal` logs.
  - Lock-free x86-TSO Seqlock `OP_GET` read path with zero lock contention.
  - Pipelined TCP framing, `AF_UNIX` (`--unix`), and zero-dependency Linux `io_uring` (`--uring`, 16 `SO_REUSEPORT` rings with `IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS`).
- **PostgreSQL-Style Shared Multi-Database Isolation:**
  - `OP_CREATE_DB` (`0x0B`), `OP_USE_DB` (`0x0C`), `OP_LIST_DBS` (`0x0D`) persisted in `<data>.dbs`.
  - Multiple applications share a single `strata-lats-server` daemon with isolated keyspaces and per-DB sequences.
- **Full Feature Parity:** SSI MVCC write-skew detection (`409`), HMAC-SHA256 `AUTH`, TTL expiration, full-text search (`FTS_SEARCH`), views, constraints, RBAC, Raft log, PITR segments, `/healthz` + `/metrics`, deterministic simulation testing (`src/dst/main.lat`), CLI (`src/cli/main.lat`), and a 100% freestanding Ring-0 KVM unikernel (`src/kernel/kernel.lat`).

## Benchmarks

Measured on the same Linux x86-64 host (localhost, 30,000-row table, 16 clients, varying keys across all 30,000 rows, validating every response; PostgreSQL 17.11 with `shared_buffers=256MB`, `synchronous_commit=off`, prepared statements; reproducible via `bench/pg_pipe_bench.go`, `bench/pipe_bench.go`, and `src/bench/fast_client.lats`):

| Workload (16 clients, matched depth=64) | Strata (`.lats`) | PostgreSQL 17.11 | Speedup |
| :--- | ---: | ---: | ---: |
| Pipelined `GET` (`AF_UNIX`, depth=64) | **18,852,903 ops/s** *(native client)* | 836,841 ops/s *(pgx batch=64)* | **22.5×** |
| Pipelined `GET` (`AF_INET` TCP, depth=64) | **11,732,165 ops/s** *(native client)* | 831,648 ops/s *(pgx batch=64)* | **14.1×** |
| Unpipelined `GET` (`AF_INET` TCP) | **274,507 ops/s** *(Go client)* | 109,969 ops/s *(pgx prepared)* | **2.5×** |
| Async `MUTATE` (`--no-fsync` / `sync_commit=off`) | **25,610 ops/s** *(Go client)* | 13,798 ops/s *(pgx prepared)* | **1.9×** |

*Note: PostgreSQL is a full SQL RDBMS while Strata is a specialized binary-protocol point-lookup/KV/relational engine; the unpipelined (2.5×) and async write (1.9×) figures are more representative of typical single-request application workloads. Non-default multi-DB namespaces (`OP_USE_DB`) scope keys into the upper 16 bits and enforce a 48-bit key domain (`0..2^48-1`, returning `400` otherwise).*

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
- `src/server/lats_server.lats` — Full multi-DB server (16-shard `mmap`, Seqlock, WAL, blobs, MVCC, Auth, HTTP `/healthz`).
- `src/server/io_uring.lats` — Zero-dependency raw Linux `io_uring` reactor.
- `src/core/` — Freestanding `.lats` core modules (`lats_core`, `hal`, `wire`, `catalog`, `crypto`, `mvcc`, `raft`, `query_engine`).
- `src/cli/main.lats` — Lightweight native CLI (`18 KiB`).
- `src/dst/main.lats` — Deterministic simulation tester (crash/recovery fuzzing).
- `src/kernel/kernel.lats` — Freestanding Ring-0 KVM unikernel (`37 KiB` Multiboot ELF).
- `src/test/core_test.lats` — Self-test suite verifying `.lats` hash/WAL/B-Tree/blobs/views/joins, SSI MVCC, and crypto.
- `bench/` & `src/bench/fast_client.lats` — Go and native `.lats` throughput benchmarks.
- `scripts/` — End-to-end and crash-recovery test suites.
