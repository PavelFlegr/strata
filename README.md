# Strata

A fast, multi-database key-value & relational storage server written in [Lattice](https://github.com/PavelFlegr/lattice) (`.lats`) — featuring 16 `mmap`-backed shards, lock-free x86-TSO Seqlock reads, Linux `io_uring`, CRC-32 WAL crash recovery with automatic rotation, and PostgreSQL-style multi-database isolation.

## Architecture

- **Pure `.lats` Source:** Every database module — storage indexes, CRC-32 WAL, blob arena, `io_uring` reactor, multi-DB server, CLI, and DST fuzzer — is written directly in `.lats` and compiled with `lattice` (user-space binaries link against glibc; the optional Ring-0 self-test ELF links against `boot.S`/`linker.ld`).
- **Native Storage Core (`src/core/storage.lats`):** Open-addressed hash index with CRC-32 WAL (covering op + key + val + aux) + crash recovery, variable-length blob arena (`32 MiB`), TTL index, and sorted binary-search range scan.
- **16-Shard `mmap` + Seqlock Engine (`src/server/lats_server.lats`):**
  - 16 independent `mmap`-backed shards (`<data>.s0.idx`..`s15.idx`) with transparent 2× dynamic auto-grow, automatic WAL checkpoint/rotation, and pre-allocated `<data>.sN.wal` logs.
  - Lock-free x86-TSO Seqlock `OP_GET` read path with local `LgIndexState` snapshot validation.
  - Pipelined TCP framing, `AF_UNIX` (`--unix`), opt-in UDP (`--udp`), and Linux `io_uring` (`--uring`, 16 `SO_REUSEPORT` rings).
- **PostgreSQL-Style Shared Multi-Database Isolation:**
  - `OP_CREATE_DB` (`0x0B`), `OP_USE_DB` (`0x0C`), `OP_LIST_DBS` (`0x0D`) persisted in `<data>.dbs`.
  - All databases (including `default`) enforce a strict 48-bit non-negative key domain (`0..2^48-1`, returning `400` otherwise) so namespaces are strictly disjoint.
- **Features:** SSI MVCC write-skew detection (`409`) with slot/version GC, HMAC-SHA256 `AUTH` with one-time challenge nonces, RBAC role checks, TTL expiration, full-text search (`FTS_SEARCH`), views, constraints, Raft log, PITR segments, `/healthz`, deterministic simulation testing (`src/dst/main.lats`), and CLI (`src/cli/main.lats`).

## Benchmarks

Measured on the same Linux x86-64 host (localhost, 30,000-row table; PostgreSQL 17.11 with `shared_buffers=256MB`, `synchronous_commit=off`, prepared statements; reproducible via `bench/pg_pipe_bench.go`, `bench/pipe_bench.go`, and `src/bench/fast_client.lats`):

| Workload | Strata (`.lats`) | PostgreSQL 17.11 | Speedup |
| :--- | ---: | ---: | ---: |
| Pipelined `GET` (`AF_UNIX`, 16 clients, depth=64) | **15,418,488 ops/s** *(native client, opcode check)* | 836,841 ops/s *(Go pgx, full row decode)* | **18.4×** |
| Pipelined `GET` (`AF_INET` TCP, 16 clients, depth=64) | **6,747,572 ops/s** *(native client, opcode check)* | 831,648 ops/s *(Go pgx, full row decode)* | **8.1×** |
| Unpipelined `GET` (`AF_INET` TCP, 16 clients) | **274,507 ops/s** *(Go client)* | 109,969 ops/s *(Go pgx prepared)* | **2.5×** |
| Single-client async `MUTATE` (`--no-fsync` vs `sync_commit=off`) | **25,610 ops/s** *(Go client)* | 13,798 ops/s *(Go pgx prepared)* | **1.9×** |

*Caveats: PostgreSQL is a full SQL RDBMS while Strata is a specialized binary-protocol point-lookup/KV engine. The pipelined rows compare a native `.lats` client (checking each reply's opcode byte) against Go `pgx` (decoding full rows); `--no-fsync` skips fsync while PostgreSQL's `synchronous_commit=off` still flushes WAL periodically. The unpipelined (2.5×) and single-client write (1.9×) figures are more representative of typical application workloads. Upgrading from pre-`8325f96` data directories (which used the old WAL layout or unrestricted default-DB keys) requires `.stbk` export/import.*

## Building

Requires only the [Lattice](https://github.com/PavelFlegr/lattice) compiler (`LATTICE=/path/to/lattice`):

```bash
# Build everything (freestanding core, tests, server, CLI, DST, Ring-0 kernel)
make LATTICE=../lattice/lattice

# Or build just the server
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

- `src/core/storage.lats` — Native hash index, CRC-32 WAL + recovery, blob arena, TTL, and ordered range scan.
- `src/core/` — Freestanding core modules (`lats_core`, `hal`, `wire`, `catalog`, `crypto`, `mvcc`, `raft`, `query_engine`).
- `src/server/lats_server.lats` — Multi-DB server (16-shard `mmap`, Seqlock, WAL, blobs, MVCC, Auth, HTTP `/healthz`).
- `src/server/io_uring.lats` — Zero-dependency raw Linux `io_uring` reactor.
- `src/cli/main.lats` — Lightweight native CLI (`18 KiB`).
- `src/dst/main.lats` — Deterministic simulation tester (crash/recovery fuzzing).
- `src/kernel/kernel.lats` — Freestanding Ring-0 KVM unikernel target.
- `src/test/core_test.lats` — Self-test suite verifying storage, WAL recovery, range scans, blobs, SSI MVCC, and crypto.
- `bench/` & `src/bench/fast_client.lats` — Go and native `.lats` throughput benchmarks.
- `scripts/` — End-to-end and crash-recovery test suites.
