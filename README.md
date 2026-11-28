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
- **Features:** SSI MVCC write-skew detection (`409`) with slot/version GC, HMAC-SHA256 `AUTH` with one-time challenge nonces, RBAC users (`--user`), TTL expiration, full-text search (`FTS_SEARCH`), per-DB views and `CHECK` constraints, opt-in Raft cluster mode (see [Cluster mode](#cluster-mode-raft)), PITR segments, per-shard replication (`REPL_PULL`), `/healthz`, deterministic simulation testing (`src/dst/main.lats`), and CLI (`src/cli/main.lats`).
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

Requires the [Lattice](https://github.com/PavelFlegr/lattice) compiler (`LATTICE=/path/to/lattice`). `LATTICE` defaults to `lattice/lattice` in a checkout next to this repo (next to the main checkout when run from a git worktree). Linking the optional Ring-0 ELF also needs `boot.S`/`linker.ld` from a sibling checkout of the Odin `strata` repo (`STRATA_KERNEL_DIR`, default `../strata/src/kernel`); without it `make kernel` only builds and checks `build/kernel.o`.

```bash
# Build everything (freestanding core, tests, server, CLI, DST, Ring-0 kernel)
make LATTICE=../lattice/lattice

# Or build just the server
make lats-server LATTICE=../lattice/lattice

# Benchmark binaries: pipelined GET client and storage microbenchmarks
make bench-client microbench LATTICE=../lattice/lattice
```

## Testing

```bash
make check                          # build all targets and run every test
make check LATTICE=/path/to/lattice # with a compiler elsewhere
make test                           # only core_test
make dst                            # only the deterministic simulation tester
make regress                        # only the scripts/*_test.py suites
```

`make check` runs `core_test`, DST and then every `scripts/*_test.py`, so a new script with that suffix needs no registration. The scripts listen on fixed ports, so they run one at a time, and two runs on one host (e.g. from two worktrees) will collide. It prints a pass/fail summary and exits non-zero if anything fails; each test is killed after `STRATA_TEST_TIMEOUT` seconds (default 600).

What is not run is listed in the summary as `[SKIP]`:

- Benchmarks in `e2e_test.py` and `full_lats_test.py` are opt-in: `STRATA_BENCH=1`.
- Interop and comparison with the Odin implementation need its binaries (`STRATA_ODIN_CLI`, `STRATA_ODIN_BIN`; default `../strata/build/` relative to this checkout).
- `--uring` cases are skipped where the kernel refuses io_uring (e.g. most containers).
- The Ring-0 ELF is linked only if `STRATA_KERNEL_DIR` has `boot.S`. No test boots it, so QEMU is not needed.

GitHub Actions (`.github/workflows/test.yml`) runs `make check` on every push, building the current `main` of the Lattice compiler.

On Ubuntu and other toolchains that enable `_FORTIFY_SOURCE` by default, the compiler currently aborts with `buffer overflow detected`; build it with `make CC="gcc -U_FORTIFY_SOURCE"`.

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

`/healthz` reports `"role":"standalone"`, or in cluster mode `"role"` (`leader`/`follower`/`candidate`), `"term"`, `"leader"` (node id, `-1` if unknown), `"commit"` and `"applied"`. `OP_STATS` carries the same as i64s at payload bytes 24..63 (`[role][term][leader][commit][applied]`, role 0 standalone, 1 follower, 2 candidate, 3 leader; all zero standalone), and `strata-lats-cli stats` prints them.

## Cluster mode (Raft)

Opt-in: without `--raft-id`/`--raft-peers` the server is standalone and behaves exactly as before (no extra fsyncs or latency). With them, 1 to 5 nodes form a Raft cluster that replicates every client write with linearizable commit:

```bash
PEERS=10.0.0.1:7430,10.0.0.2:7430,10.0.0.3:7430   # every member, including this node
./build/strata-lats-server --port 7430 --data /var/lib/strata/data.img \
  --raft-id 0 --raft-peers $PEERS --auth-secret "$SECRET" [--raft-snapshot-every 10000]
```

- `--raft-peers` lists every member as `IPv4:port` (or `localhost:port`; host names are not resolved); the cluster size is the list length. `--raft-id` is this node's 0-based index into it, and that entry must be the address its `--port` is reachable at: nodes talk to each other over the normal client port and wire protocol, and the address is what followers hand out as the leader hint.
- With `--auth-secret`, nodes authenticate to each other with the `OP_AUTH` challenge, so every member needs the same secret. Without it any client can send Raft RPCs.
- `--raft-snapshot-every N` (default 10000): applied entries between snapshots / log compactions.
- `--no-fsync` applies to the Raft files too.

**Writes.** The write ops are `MUTATE` (including deletes, `MUTATE` kind 3), `PUT_BATCH`, `TX_BATCH`, `SET_TTL`, `CREATE_DB`, `RESERVE_IDS` and `REGISTER_RELATION`. Sent to the leader, a write is appended to the log as `[db_id][leader clock ms][request frame]`, replicated, and once committed applied on every node, in log order, through the same handler as in standalone mode; the client gets that handler's reply. Request payloads are limited to 130944 bytes (so an entry fits one `APPEND` frame; larger gets `413`). `CHECKPOINT`, `SHUTDOWN`, `VERIFY` and `REPL_PULL` stay local to the node (`REPL_PULL` WAL shipping keeps working on every node).

Error codes (in the `OP_ERR` payload's first u32, as for every error):

| Code | Meaning |
| :--- | :--- |
| `421` | Not the leader. The payload continues with `[leader id i32][addr len u16][leader "host:port"]`; id `-1` / empty address while no leader is known. Also returned when a different entry committed at the index of a deposed leader's write: the write did **not** happen and can be retried. |
| `501` | Not supported in cluster mode: `TX_BEGIN`/`TX_READ`/`TX_WRITE`/`TX_COMMIT`/`TX_ABORT`, `ADD_CONSTRAINT`, `DEFINE_VIEW`/`DROP_VIEW`. Also any Raft RPC sent to a standalone server. |
| `504` | No answer within 5 s (no quorum, or leadership lost while waiting). For a write the outcome is unknown: it may still commit. For a read, retry. |

**Interactive transactions are rejected** rather than replicated. A transaction's snapshot, read set and SSI conflict state live only in the leader's MVCC memory, and commit validation depends on them; replaying `TX_COMMIT` deterministically on followers would mean replicating all of that state (and a leader change would lose it mid-transaction anyway). `TX_BATCH` gives atomic multi-key writes through the log instead. Views and `CHECK` constraints are kept in memory only (also standalone), so a restarted node, or one that loaded a snapshot, would lack them and could accept writes the others refuse; they are refused too.

**Reads.** Reads are served by whichever node receives them:
- On the leader, reads (`GET`, `EVAL_PLAN`, `READ_VIEW`, `LIST_VIEWS`, `DESCRIBE_RELATION`, `FTS_SEARCH`, `LIST_DBS`, `USE_DB`) are **linearizable**: the leader uses read-index (Raft §6.4), waiting until an entry of its term has committed, a heartbeat round sent after the read arrived has been acked by a quorum, and it has applied up to that commit index. A leader cut off by a partition therefore answers `421`/`504` instead of stale data. The pipelined `GET` fast path is disabled in cluster mode for this reason.
- Followers and candidates answer from their local state, which can be **stale** by however far their apply lags (unbounded while partitioned).
- Expired TTL keys read as absent everywhere, but are not deleted on read in cluster mode (that would be a local write outside the log); they are removed when overwritten or deleted. `SET_TTL` computes the expiry from the leader's clock at proposal time, so every node stores the same value.

**Durability and apply.**
- `<data>.raftlog` holds the log: a header naming the snapshot it starts after, then CRC-protected records. A follower fsyncs appended entries before acking them and the leader fsyncs its own before counting them toward commit (group commit); conflicting suffixes are truncated durably. At startup a torn tail is truncated, and a damaged record followed by valid ones (mid-log corruption) refuses to start, as for the shard WALs. `<data>.raft` holds the term and vote.
- Every node applies committed entries in order exactly once. `<data>.raftapply` records the last applied index, fsynced after each entry; every handler has made its effects durable and atomic (WAL with coupled blob/TTL records, `.txlog` intents) before returning, so after a crash the state reflects entries up to that index or one more, and only that one is re-applied. Re-applying is a no-op for every write op (absolute upserts and deletes, TTLs from the entry's clock, create-if-absent databases and relations) except `RESERVE_IDS`, an increment: before running one, the counter it moves and its value are recorded in `.raftapply`, and on restart the entry counts as applied if the counter changed. This avoids making the applied index atomic with each of the many state files.

**Snapshots and compaction.** After `--raft-snapshot-every` applied entries a node copies its durable state (shard `.idx` checkpoints and flushed WALs, `.replbase`, blob and TTL logs, `.catalog`, `.dbs`, `.seqs`) to `<data>.snap.*` at that index (`<data>.snap.meta` records index/term and is written last) and compacts the log through it. A follower whose next entry was compacted away receives the snapshot via `OP_RAFT_SNAPSHOT` (64 KiB chunks into `<data>.snapin.*`, fsynced, then an install marker), and re-executes itself (same binary, arguments and pid): startup installs the files before loading state, keeps any log entries after the snapshot that match it, and continues from there.

**Raft RPCs** (all big-endian; admin role required with `--auth-secret`):

| Op | Request | Reply |
| :--- | :--- | :--- |
| `RAFT_VOTE` `0x30` | `[term i64][candidate u32][last_log_index i64][last_log_term i64]` | `0x8D` `[term i64][voter u32][granted u8]` |
| `RAFT_APPEND` `0x31` | `[term i64][leader u32][prev_idx i64][prev_term i64][leader_commit i64][count u32]` + count × `[term i64][len u32][entry]` | `0x8E` `[term i64][follower u32][match_idx i64][success u8][last_index i64]` |
| `RAFT_SNAPSHOT` `0x32` | `[term i64][leader u32][snap_index i64][snap_term i64][file u32][offset i64][flags u8][data]` (flags: 1 last chunk of file, 2 transfer done) | `0x92` `[term i64][follower u32][ok u8][installed u8]` |

**Limitations.**
- Membership is static: changing `--raft-peers` needs all nodes restarted with the new list (no joint consensus), and peers must be IPv4 literals.
- No pre-vote: a node cut off from the others keeps starting elections with ever higher terms and disrupts the cluster once it reconnects. A leader that loses contact with a quorum steps down (check-quorum).
- Client writes block their connection until committed (with `--uring`, the ring thread), so throughput comes from many concurrent connections; each write costs fsyncs of the Raft log, the shard WAL and `.raftapply`.
- Snapshots copy the whole state (and a follower re-executes to load one), so very large data sets make them expensive; there is no incremental snapshot.
- A write that fails on one node for a local resource reason (disk full, out of memory) while it succeeds elsewhere leaves that node diverged; I/O failures are fatal, as in standalone mode.

## Project Layout

- `src/core/storage.lats` — Native hash index, CRC-32 WAL + recovery, blob arena, TTL, and ordered range scan.
- `src/core/` — Freestanding core modules (`lats_core`, `hal`, `wire`, `catalog`, `crypto`, `mvcc`, `raft` (freestanding consensus rules), `query_engine`).
- `src/server/lats_server.lats` — Multi-DB server (16-shard `mmap`, Seqlock, WAL, blobs, MVCC, Auth, HTTP `/healthz`).
- `src/server/raft_cluster.lats` — Cluster mode: Raft log file, peer replication threads, elections, apply, snapshots, read-index.
- `src/server/io_uring.lats` — Zero-dependency raw Linux `io_uring` reactor.
- `src/cli/main.lats` — Lightweight native CLI (`--auth-secret` for HMAC challenge auth).
- `src/dst/main.lats` — Deterministic simulation tester (crash/recovery fuzzing).
- `src/kernel/kernel.lats` — Freestanding Ring-0 KVM unikernel target.
- `src/test/core_test.lats` — Self-test suite verifying storage, WAL recovery, range scans, blobs, SSI MVCC, and crypto.
- `bench/` & `src/bench/fast_client.lats` — Go and native `.lats` throughput benchmarks.
- `scripts/` — End-to-end and crash-recovery test suites (`raft_cluster_test.py`: 3-node cluster, failover, snapshot catch-up; `fault_injection_test.py`: disk errors, short writes, crashes and power loss at every disk call, using the `LD_PRELOAD` shim in `scripts/faultinject/`, needs gcc; `raft_partition_test.py`: 3- and 5-node clusters under partitions, delays, resets and crashes, linearizability checked, `--seed N` to replay a fault schedule).
