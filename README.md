# Strata

A fast, multi-database key-value & relational storage server written in [Lattice](https://github.com/PavelFlegr/lattice) (`.lats`) — featuring 16 `mmap`-backed shards, lock-free x86-TSO Seqlock reads, Linux `io_uring`, CRC-32 WAL crash recovery with automatic rotation, and PostgreSQL-style multi-database isolation.

## Architecture

- **Pure `.lats` Source:** Every database module — storage indexes, CRC-32 WAL, blob arena, `io_uring` reactor, multi-DB server, CLI, and DST fuzzer — is written directly in `.lats` and compiled with `lattice` (user-space binaries link against glibc; the optional Ring-0 self-test ELF links against `boot.S`/`linker.ld`).
- **Native Storage Core (`src/core/storage.lats`):** Open-addressed hash index with CRC-32 WAL (covering op + key + val + aux) + crash recovery, variable-length blob arena (`32 MiB`), TTL index, and sorted binary-search range scan.
- **16-Shard `mmap` + Seqlock Engine (`src/server/lats_server.lats`):**
  - 16 independent in-memory shards with transparent 2× dynamic auto-grow, automatic WAL checkpoint/rotation, and pre-allocated `<data>.sN.wal` logs. `<data>.s0.idx`..`s15.idx` are checkpoints, written only at WAL rotation (to a temp file, synced, then atomically renamed) and never modified in place, so after a crash recovery is always checkpoint + durable WAL.
  - Lock-free x86-TSO Seqlock `OP_GET` read path with local `LgIndexState` snapshot validation.
  - Pipelined TCP framing, `AF_UNIX` (`--unix`), opt-in UDP (`--udp`, read-only: `PING`/`GET` only, replies capped at 1400 bytes because datagram sources are spoofable), and Linux `io_uring` (`--uring`, 16 `SO_REUSEPORT` rings).
  - Shard deletes write a tombstone (`-1`) so only the deleted key's slot changes in the crash-exposed `mmap` index; tombstones count toward the 75% load factor, so delete churn triggers a same-size rehash that drops them. The in-memory TTL and blob tables use tombstone-free backward-shift deletes.
- **PostgreSQL-Style Shared Multi-Database Isolation:**
  - `OP_CREATE_DB` (`0x0B`), `OP_USE_DB` (`0x0C`), `OP_LIST_DBS` (`0x0D`) persisted in `<data>.dbs`.
  - All databases (including `default`) enforce a strict 48-bit non-negative key domain (`0..2^48-1`, returning `400` otherwise) so namespaces are strictly disjoint.
- **Features:** SSI MVCC write-skew detection (`409`) with slot/version GC, HMAC-SHA256 `AUTH` with one-time challenge nonces, RBAC users (`--user`), TTL expiration, full-text search (`FTS_SEARCH`), per-DB views and `CHECK` constraints, Raft log (term/vote persisted in `<data>.raft`), PITR segments, per-shard replication (`REPL_PULL`), `/healthz`, deterministic simulation testing (`src/dst/main.lats`), and CLI (`src/cli/main.lats`).
- **Transactions:**
  - `TX_READ` records the shard value it saw; `TX_COMMIT` returns `409` if a plain `MUTATE`/`PUT_BATCH` changed it since, so transactions never silently overwrite newer non-transactional writes.
  - Commits are atomic across shards: a CRC-protected intent record (`<data>.txlog`) is made durable before any row is applied and replayed at startup if a crash interrupts the commit.
  - Transactions idle for 30 s are aborted so an abandoned client can't pin version GC.
- **Batches:**
  - `PUT_BATCH` reserves WAL room and index capacity on every touched shard and writes a `.txlog` intent record before applying any row, so it is all-or-nothing across crashes too (a live intent record is replayed at startup).
  - `TX_BATCH` validates every sub-frame, reserves shard and blob space, and logs the raw batch as a durable intent record, so it is all-or-nothing even across a crash.
- **Recovery:**
  - A torn WAL tail is truncated. A corrupt record followed by valid ones (mid-log corruption) stops startup with an error instead of silently discarding the later records.
  - Blob and TTL log records written as part of a row write carry that row's WAL position and post-write values. They are made durable no later than the row's WAL record. At startup, a record whose row write never happened is undone and cancelled in place, so a crash can't pair a row with the wrong blob or TTL.
  - Blob/TTL entries left without a row are purged at startup, and the FTS index is rebuilt from the stored blobs.
  - Blob/TTL logs from older versions are migrated automatically on first start.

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

Requires the [Lattice](https://github.com/PavelFlegr/lattice) compiler (`LATTICE=/path/to/lattice`). Linking the optional Ring-0 ELF also needs `boot.S`/`linker.ld` from a sibling checkout of the Odin `strata` repo (`STRATA_KERNEL_DIR`, default `../strata/src/kernel`); without it `make kernel` only builds and checks `build/kernel.o`.

```bash
# Build everything (freestanding core, tests, server, CLI, DST, Ring-0 kernel)
make LATTICE=../lattice/lattice

# Or build just the server
make lats-server LATTICE=../lattice/lattice

# End-to-end regression suites against a live server (slower than `make test`)
make regress LATTICE=../lattice/lattice

# Benchmark binaries: pipelined GET client and storage microbenchmarks
make bench-client microbench LATTICE=../lattice/lattice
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

Users for `OP_USER_AUTH` (role `reader`, `writer` or `admin`; repeatable). Passwords are stored as HMAC-SHA256 keyed by the user name:

```bash
./build/strata-lats-server --auth-secret "$SECRET" --user alice:pw1:writer --user bob:pw2:reader
```

`--user` requires `--auth-secret` (the server refuses to start otherwise, since without a secret authentication isn't enforced). The CLI authenticates with the shared secret via the `OP_AUTH` HMAC challenge:

```bash
./build/strata-lats-cli --port 7430 --auth-secret "$SECRET" stats
```

Replication: `OP_REPL_PULL` takes `[from i64][shard u32]` and returns that shard's raw 32-byte WAL records starting at absolute record number `from`. It returns `410` if the records were already rotated away and `416` if `from` is ahead of the shard. Positions survive WAL rotation and restarts (`<data>.replbase`), so a replica pulls each of the 16 shards.

Health & metrics (`GET /healthz` returns `200`, or `503` while shutting down; other paths return `404`):

```bash
curl http://127.0.0.1:9430/healthz
```

## Project Layout

- `src/core/storage.lats` — Native hash index, CRC-32 WAL + recovery, blob arena, TTL, and ordered range scan.
- `src/core/` — Freestanding core modules (`lats_core`, `hal`, `wire`, `catalog`, `crypto`, `mvcc`, `raft`, `query_engine`).
- `src/server/lats_server.lats` — Multi-DB server (16-shard `mmap`, Seqlock, WAL, blobs, MVCC, Auth, HTTP `/healthz`).
- `src/server/io_uring.lats` — Zero-dependency raw Linux `io_uring` reactor.
- `src/cli/main.lats` — Lightweight native CLI (`--auth-secret` for HMAC challenge auth).
- `src/dst/main.lats` — Deterministic simulation tester (crash/recovery fuzzing).
- `src/kernel/kernel.lats` — Freestanding Ring-0 KVM unikernel target.
- `src/test/core_test.lats` — Self-test suite verifying storage, WAL recovery, range scans, blobs, SSI MVCC, and crypto.
- `bench/` & `src/bench/fast_client.lats` — Go and native `.lats` throughput benchmarks.
- `scripts/` — End-to-end and crash-recovery test suites.
