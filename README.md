# Strata

A fast, multi-database key-value & relational storage server written in [Lattice](https://github.com/PavelFlegr/lattice) (`.lats`) — featuring 16 `mmap`-backed shards, lock-free x86-TSO Seqlock reads, Linux `io_uring`, CRC-32 WAL crash recovery with automatic rotation, and PostgreSQL-style multi-database isolation.

## Architecture

- **Pure `.lats` Source:** Every database module — storage indexes, CRC-32 WAL, blob arena, `io_uring` reactor, multi-DB server, CLI, and DST fuzzer — is written directly in `.lats` and compiled with `lattice` (user-space binaries link against glibc; the optional Ring-0 self-test ELF links against `boot.S`/`linker.ld`).
- **Native Storage Core (`src/core/storage.lats`):** Open-addressed hash index with CRC-32 WAL (covering op + key + val + aux) + crash recovery, variable-length blob arena (`32 MiB`), and TTL index. The module also has a sorted binary-search range scan that the server does not use (only the self-test, kernel and microbenchmark do); server queries scan the shards and sort the matching rows.
- **16-Shard `mmap` + Seqlock Engine (`src/server/lats_server.lats`):**
  - 16 independent in-memory shards with transparent 2× dynamic auto-grow, automatic WAL checkpoint/rotation, and 1 MiB `<data>.sN.wal` logs (sparse files: disk blocks are allocated as records are written, so a full disk can fail a WAL write, which stops the server like any write error). `<data>.s0.idx`..`s15.idx` are checkpoints, written only at WAL rotation (to a temp file, synced, then atomically renamed) and never modified in place, so after a crash recovery is always checkpoint + durable WAL.
  - PITR archive: every WAL rotation (a full 1 MiB WAL or `CHECKPOINT`) first copies the shard's records not yet archived to `<data>.pitr.<seq>.seg` (fsynced; `<data>.pitr.seq` holds the last number): a 64-byte header `[magic u64][shard i64][first record i64][count i64][created unix ms i64][0 ×16][crc32 u64]` (little-endian, the CRC-32 covering the first 56 bytes), then the raw 32-byte WAL records, numbered as `REPL_PULL` counts them. By default all segments are kept, so they grow with the total volume written (ship or prune them yourself, like a PostgreSQL WAL archive); with `--pitr-keep N` only the newest `N` are kept (older ones are deleted after each new segment and at startup).
  - PITR restore: `strata-lats-server --data NEW --pitr-restore OLD [--pitr-upto SEQ] [--pitr-until UNIX_MS]` builds a new data directory from `OLD`'s segments and exits: the rows as of segment `SEQ` (default: the newest), or of the last segment created at or before `UNIX_MS`, replayed in order onto an empty store. `NEW` must hold no data yet; `OLD` may be in use (a segment still being written is left out). Each shard's records must be complete from its first record on, so after `--pitr-keep` pruned (or something deleted) an early segment the restore stops with an error instead of producing rows with writes missing. What it restores:
    - Rows only, each shard as of its own last segment wanted: records still in the live WALs were never archived, and a shard rotates when its own WAL fills, so the shards' cut-off points differ (a `CHECKPOINT` rotates every shard at once, a consistent point to restore to). A batch spanning shards can be cut in two the same way.
    - Blobs and TTLs are not archived: restored rows have neither.
    - The database list, catalog, sequences and rules (`.dbs`, `.catalog`, `.seqs`, `.cons`) are copied from `OLD` as they are now.
    - A cluster node that installed a snapshot took over the leader's WAL positions without its earlier records, so its own archive can't be restored from the start; restore from the archive of a node that has all of it.
  - Lock-free x86-TSO Seqlock `OP_GET` read path with local `LgIndexState` snapshot validation. It applies until the server has seen its first blob; from then on (until restart) `GET` reads row and blob under the shard read lock.
  - Pipelined TCP framing, `AF_UNIX` (`--unix`), opt-in UDP (`--udp`, read-only: only `PING`/`GET` are answered, every other datagram is dropped silently, so two servers can't be made to bounce errors at each other; replies capped at 1400 bytes because datagram sources are spoofable; a `GET` of an expired key answers `404` without removing the row, so a datagram never makes the server write), and Linux `io_uring` (`--uring`, 16 `SO_REUSEPORT` rings).
  - Shard deletes write a tombstone (`-1`) so only the deleted key's slot changes in the crash-exposed `mmap` index; tombstones count toward the 75% load factor, so delete churn triggers a same-size rehash that drops them. The in-memory TTL and blob tables use tombstone-free backward-shift deletes, and hold at most 65536 TTLs and 32768 blobs in twice as many slots, so they are never more than half full.
- **PostgreSQL-Style Shared Multi-Database Isolation:**
  - `OP_CREATE_DB` (`0x0B`), `OP_USE_DB` (`0x0C`), `OP_LIST_DBS` (`0x0D`) persisted in `<data>.dbs`. A name is 1 to 32 bytes (`400` otherwise); at most 64 databases exist, `default` included (`4` beyond that).
  - All databases (including `default`) enforce a strict 48-bit non-negative key domain (`0..2^48-1`, returning `400` otherwise) so namespaces are strictly disjoint.
- **Features:** SSI MVCC write-skew detection (`409`) with slot/version GC, HMAC-SHA256 `AUTH` with one-time challenge nonces, RBAC users (`--user`), TTL expiration, full-text search (`FTS_SEARCH`), per-DB views and `CHECK` constraints, opt-in Raft cluster mode (see [Cluster mode](#cluster-mode-raft)), PITR segments, per-shard replication (`REPL_PULL`), `/healthz`, deterministic simulation testing (`src/dst/main.lats`), and CLI (`src/cli/main.lats`).
- **`MUTATE`** (`[kind u8][rel_id u32][key i64][col_count u16]` + `col_count` × `[col u16][op u8][value i64]`, then optionally `[blob_len u16][blob]`):
  - Kind `1` upserts the row (columns 1 and 2; an absent one becomes 0), kind `3` deletes it.
  - Kind `2` patches an existing row: only the listed columns (1 or 2) change, in frame order, with op `0` = set or `1` = add. A missing or expired row gives `404`; an `ADD` that overflows, or a merged row with negative `k1` or violating a `CHECK` constraint, gives `409`. A non-empty blob replaces the row's blob, otherwise it is kept. As with every write, the row's TTL is cleared. The merge happens under the shard write lock, so concurrent `ADD`s are not lost.
  - `400`: truncated frame, unknown kind or column op, out-of-domain key, `ADD` outside a patch, or a patch of another column. `409`: negative `k1` or `CHECK` violation.
  - Inside `TX_BATCH`, a patch sees the batch's earlier frames, and any failure rejects the whole batch. The batch is logged with patches resolved to absolute values, so replaying it never adds twice. Each patch is logged as the whole resulting row, in a log-only form with 32-bit frame lengths, so a patch carrying a blob near the 65535-byte limit fits as well.
- **Constraints** (`ADD_CONSTRAINT`, `[kind u8][rel_id u32 = 0][col u8][op u32][value i64]`, per database, at most 32 rules per database (`4` beyond that), no way to drop one; `.cons` files from before the limit was per database are rewritten at the new size on first start, and older servers can't read the new size):
  - Kind `3`, CHECK: columns 0..2 compared with `value` by `op`. It applies to later writes only.
  - Kind `1`, UNIQUE on column 1 or 2. Kind `2`, FOREIGN KEY from column 1 or 2 to a key of the same database (`op` `0`; `value` `0` = RESTRICT, otherwise ON DELETE CASCADE). A column value of `0` means no reference. Adding either over rows that already break it gets `409`.
  - UNIQUE and FOREIGN KEY hold on every write path (`MUTATE` including patches and deletes, `PUT_BATCH`, `TX_BATCH`, `TX_COMMIT`; not checked at `TX_WRITE`). A batch is judged on the state it leaves behind, so it may swap unique values or delete a parent together with its children.
  - A cascade follows references to any depth, is refused if any row it reaches is referenced under RESTRICT, and is logged in the same `.txlog` intent record as the delete. A write that would change more than 4096 rows with its cascades gets `413` and changes nothing.
  - Referenced rows can't expire (a reference a row makes to itself doesn't count: it goes away with the row): `SET_TTL` on a referenced row and referencing a row that has a TTL both get `409`. Expired rows don't count for UNIQUE.
  - Cost: in a database with UNIQUE or FOREIGN KEY rules every write locks all shards and is logged as a batch (an extra fsync), except a single-row `TX_COMMIT` while no row has a TTL (its one WAL record is atomic on its own); deletes, `SET_TTL` and UNIQUE checks on a column without a secondary index scan the database.
  - Rules are persisted in `<data>.cons`; a damaged file, an empty one included, stops startup (an empty one left by an older release in a data dir that never had rules can be deleted).
- **Queries:**
  - `EVAL_PLAN` and `READ_VIEW` return a snapshot: all shard read locks are held together while the rows are copied (writers wait meanwhile). Rows are ordered by key unless an `EVAL_PLAN` plan has `ORDER_BY` (that column, ties by key) or `GROUP_BY` (by group value). `EVAL_PLAN` returns at most 4096 rows per reply.
  - An `EVAL_PLAN` plan is `[stage count u8]` followed by stages: `SCAN` (table id `0`: a plan reads the connection's database), `FILTER` (comparisons combined with `AND`/`OR`/`NOT`), `GROUP_BY` (rows become value, count, sum), `ORDER_BY`, `LIMIT` (`0` means no limit) and `DISTINCT` (no effect: rows have distinct keys).
  - Stages run in that order, so a plan must list them in it: `SCAN`?, `FILTER`\*, `GROUP_BY`?, `ORDER_BY`?, `LIMIT`?, with `DISTINCT` anywhere. Several `FILTER`s are combined with `AND` and all see the stored rows, before grouping. A plan out of this order (for example `LIMIT` before `ORDER_BY`, or `FILTER` after `GROUP_BY`), repeating `SCAN`/`GROUP_BY`/`ORDER_BY`/`LIMIT`, with a non-zero table id, `TRAVERSE`, unknown stages or trailing bytes gets error `3`. A `GROUP_BY` whose sum overflows i64 gets `409`. `EXPLAIN` reports whether a plan would use an index.
  - Indexes on columns 1 and 2 are built automatically from the filters of queries that had to scan (up to 8 server-wide, in memory only). A filter on the key column is always a scan (there is no key-range scan), so in `key >= a AND k1 == b` the `k1` comparison is what an index serves. An index that 2000 writes pass without any query using it is dropped.
  - `DEFINE_VIEW` takes `[name][col u8][op u8][value i64]`, the filter part being optional; a column above 2, an unknown op or a partial filter gives `400`. Views and relations are per database: each database may define 15 views and register 16 relations (`4` beyond that), whatever the others use. A `.catalog` from before the limit was per database is rewritten at the new size on first start. `LIST_VIEWS` reports, for each view, the database's stored row count (rows whose TTL has expired included until they are removed), not how many rows the view's filter matches.
  - `FTS_SEARCH` returns rows whose blob contains every word of the query (words are alphanumeric runs of 2+ characters; queries over 1024 bytes get `400`), at most 64 per reply, ordered by key; expired rows don't count towards the cap. The index matches words by a 64-bit hash, and each hit is confirmed against the stored blob, so two words with the same hash never match each other. Every stored blob is searchable: the in-memory index is sized for a full blob store, and uses memory in proportion to what is stored (it reserves about 430 MiB of address space).
  - Truncation: a `READ_VIEW` (1000 rows), `FTS_SEARCH` (64 hits) or `EVAL_PLAN` (4096 rows) reply that left results out ends with one extra byte `1` after the `count` entries; complete replies carry no extra byte. To fetch the next page, append `[last key i64]` to the request (for `EVAL_PLAN`, after the plan; `LIMIT` then counts rows after that key). Pages are separate requests, so they are not one snapshot. `EVAL_PLAN` results with `ORDER_BY` or `GROUP_BY` can't be paged: they are capped at 4096 rows (flagged as above), and such a plan with a cursor gets error `3`.
  - `VERIFY` replies `checked` = WAL records whose CRC was verified (rows already checkpointed have none) and `corrupted`. Records already flushed are read back from the `.wal` files, so damage on disk is reported (each must pass its CRC and match the server's copy); `.idx` checkpoints and other state files are not checked. `strata-lats-cli verify` exits non-zero if `corrupted` > 0.
- **Transactions:**
  - `TX_READ` records whether the row existed and its change counter; `TX_COMMIT` returns `409` if the row was changed since (also if it was changed back) or has expired, so transactions never silently overwrite newer non-transactional writes. Reading a key again after it changed returns `409`, so reads are repeatable.
  - `CHECK` constraints are checked at `TX_WRITE` and again at `TX_COMMIT`. A refused `TX_WRITE` (`409`, `503`), or a `TX_READ` refused for a limit (`503`), changes nothing and leaves the transaction open: committing it applies only the writes that were accepted, so a client that wants all or nothing aborts after a refusal.
  - Limits: 64 transaction slots and 512 uncommitted or still-needed versions server-wide; one connection may have 8 transactions open, occupy 32 slots and hold 256 versions, and one transaction may read 256 and write 256 distinct keys (`503` beyond any of these; the transaction stays open and can still commit what it did before). Rewriting a key within a transaction reuses its version. A committed transaction that read or wrote something keeps its slot and versions while an older transaction is open, and they count against its connection's limits until then (a client using several connections can still fill the server-wide tables until the older transaction ends).
  - Commits are atomic across shards: a CRC-protected intent record (`<data>.txlog`) is made durable before any row is applied and replayed at startup if a crash interrupts the commit.
  - Transactions idle for 30 s, or open for 60 s, are aborted so one client can't pin version GC (checked when another `TX_BEGIN` or `TX_WRITE` arrives).
- **Batches:**
  - `PUT_BATCH` reserves WAL room and index capacity on every touched shard and writes a `.txlog` intent record before applying any row, so it is all-or-nothing across crashes too (a live intent record is replayed at startup). It is judged on the rows it stores: a row that a later row of the same batch rewrites only needs a valid key, and is never applied (no subscriber or replica sees it). Bytes after the `count` rows get `400`.
  - `TX_BATCH` validates every sub-frame, reserves shard and blob space, and logs the raw batch as a durable intent record, so it is all-or-nothing even across a crash.
  - No `GET` sees a `PUT_BATCH`, `TX_BATCH` or `TX_COMMIT` half applied, the lock-free path included.
- **Recovery:**
  - A torn WAL tail is truncated. A corrupt record followed by valid ones (mid-log corruption) stops startup with an error instead of silently discarding the later records.
  - Shard WAL records are written whole within a sector, so power loss in the middle of a group commit leaves zeroed records (pages written out of order) before later ones that reached the disk; none of them was acknowledged, so a zeroed record is truncated like a tail. With syncing on, every record also carries how many records of its WAL were durable when it was appended (the high 16 bits of its op field, no extra write): a zeroed record that a later record shows had been synced is damage to acknowledged data, and startup stops. Damage to the last records synced, with nothing written after them, still looks like a torn tail.
  - Blob and TTL log records written as part of a row write carry that row's WAL position and post-write values. They are made durable no later than the row's WAL record. At startup, a record whose row write never happened is undone and cancelled in place, so a crash can't pair a row with the wrong blob or TTL.
  - Blob/TTL entries left without a row are purged at startup, and the FTS index is rebuilt from the stored blobs.
  - Every blob/TTL record carries a CRC, and with syncing on, how far its log was durable when it was written. A zero-filled or torn tail is truncated. So is a zeroed or damaged record (or length) followed by intact records, which is the torn end of an interrupted sync (pages reach the disk out of order, and records straddle them), unless a later record shows it had been synced: then it is damage to acknowledged data and startup stops, leaving the file as it is. A damaged file header in front of intact records stops startup too. (Bytes inside a stored blob that happen to form such a record can likewise make an interrupted sync look like damage, as with the torn-append limitation below.) Room freed by a delete or replacement is not reused until that row write is durable, so everything a crash can leave behind fits again at startup; if a replayed blob or TTL ever doesn't fit, the server refuses to start instead of dropping it.
  - Limitation: when a blob record's data runs past the end of the log, startup can't tell a torn append from a damaged length field, so it looks for intact records from the start of that record's data. A blob whose bytes happen to contain a well-formed log record (for example a copy of a `.blobs` file) therefore makes a crash in the middle of its append look like mid-log corruption, and the server refuses to start although nothing acknowledged is lost. Truncating instead would silently drop acknowledged records after a damaged length.
  - Blob/TTL logs from older versions are migrated automatically on first start (older servers cannot read the new format).
  - `<data>.replbase` (each shard's WAL position) keeps two checksummed records per shard, written alternately, so a torn write leaves the previous one. The old format is converted on first start (older servers cannot read the new one).
  - State files and the data directory are fsynced at startup, so nothing recovered from the page cache is served before it is on disk.
- **Data directory lock:** a server holds an exclusive `flock` on `<data>.lock` for its whole life; a second server on the same `--data` exits immediately.
- **Log compaction:** `<data>.blobs` and `<data>.ttls` are rewritten from the live entries (new file, fsync, atomic rename) once a log is larger than 8 MiB (blobs) / 1 MiB (TTLs) and more than twice its live size, at startup or after a request. Writes wait while it runs; reads don't.

## Benchmarks

Measured on the same Linux x86-64 host (localhost, 30,000-row table, PostgreSQL 17.10 with `shared_buffers=256MB` and prepared statements via `pgx/v5`; reproducible via `bench/main.go`, `bench/pipe_bench.go`, `bench/pg_pipe_bench.go`, `src/bench/fast_client.lats`, and `src/test/lats_strata_bench.lats`):

### Head-to-Head Latency & Throughput (`bench/main.go`, Go client, `AF_INET` TCP)

| Workload | Strata (thread/conn) | Strata (`--uring`) | PostgreSQL 17.10 | Speedup |
| :--- | ---: | ---: | ---: | ---: |
| Bulk load (30k rows: `PUT_BATCH` 500 vs `COPY`) | **1,670,094 rows/s** | 1,609,478 rows/s | 747,955 rows/s | **2.2×** |
| 1-client `GET` (50k ops, unpipelined) | **37,869 ops/s** *(p50 24.6 µs, p99 48.1 µs)* | 35,250 ops/s *(p50 26.0 µs, p99 52.1 µs)* | 19,768 ops/s *(p50 47.8 µs, p99 87.8 µs)* | **1.9×** |
| 16-client `GET` (160k ops, unpipelined) | **211,375 ops/s** *(p50 63.0 µs, p99 270.4 µs)* | 211,111 ops/s *(p50 65.4 µs, p99 219.8 µs)* | 129,965 ops/s *(p50 107.5 µs, p99 357.1 µs)* | **1.6×** |
| 1-client async `MUTATE` (`--no-sync` vs `sync_commit=off`) | **26,122 ops/s** *(p50 28.6 µs, p99 55.8 µs)* | 26,035 ops/s *(p50 29.6 µs, p99 61.8 µs)* | 17,087 ops/s *(p50 55.2 µs, p99 104.2 µs)* | **1.5×** |
| 1-client durable `MUTATE` (`fdatasync` vs `sync_commit=on`)¹ | 153 ops/s *(p50 6,368 µs, p99 12,001 µs)* | 156 ops/s *(p50 6,271 µs, p99 10,508 µs)* | **182 ops/s** *(p50 5,650 µs, p99 9,018 µs)* | 0.8× |

¹ Re-measured 2026-11-30 on the same host, under other load. The earlier figure (24,504 ops/s, p50 31 µs) came from a server that was not syncing; `bench/main.go` now prints a `DURABLE_CHECK` line that compares the durable p50 with the `fdatasync` time of the directory in `STRATA_BENCH_FSYNC_DIR` and flags such a run as `NOT-DURABLE`. One unpipelined client waits for one `fdatasync` per write, so neither system can beat the disk here; group commit pays off with concurrent clients (below).

### Pipelined & Concurrent Throughput (`pipe_bench.go`, `pg_pipe_bench.go`, `fast_client.lats`)

| Workload | Strata (thread/conn) | Strata (`--uring`) | PostgreSQL 17.10 | Speedup |
| :--- | ---: | ---: | ---: | ---: |
| 16-client unpipelined `GET` (`AF_INET` TCP, Go client) | **290,350 ops/s** | 243,452 ops/s | 139,807 ops/s | **2.1×** |
| 16-client pipelined `GET` (depth 64, `AF_INET` TCP, Go client) | **13,820,818 ops/s** | 13,607,490 ops/s | 993,818 ops/s | **13.9×** |
| 16-client pipelined `GET` (depth 64, `AF_INET` TCP, native client) | **16,907,786 ops/s** | 16,413,150 ops/s | 993,818 ops/s | **17.0×** |
| 16-client pipelined `GET` (depth 64, `AF_UNIX`, native client) | **33,353,826 ops/s** | 33,241,513 ops/s | 1,027,907 ops/s | **32.4×** |
| 16-client durable NVMe `MUTATE` (`fdatasync` on, group commit) | 179,992 ops/s | **206,067 ops/s** | 184 ops/s *(1-conn)* | — |

In-process storage microbenchmarks (`build/lats_strata_bench`): **208 Mops/s** open-addressed hash index, **67 Mops/s** point lookups in the ordered (sorted-array) index.

### Embedded Library Mode vs SQLite 3.51.2 (`bench/sqlite_bench.c`, in-process C, `-O2`, NVMe `btrfs`)

SQLite configured for peak speed: `journal_mode=WAL`, `cache_size=64MB`, `mmap_size=256MB`, `WITHOUT ROWID`, reused prepared statements (`sqlite3_prepare_v2`), 30,000-row table:

| Workload | `libstrata.a` | SQLite 3.51.2 | Speedup |
| :--- | ---: | ---: | ---: |
| Bulk load (30k rows: `strata_put_batch` + checkpoint vs 1 `TX`) | **1,714,379 ops/s** | 1,503,838 ops/s | **1.1×** |
| 1-thread random `GET` (1M ops) | **11,808,350 ops/s** | 364,172 ops/s | **32.4×** |
| 8-thread concurrent `GET` (8M ops) | **61,313,470 ops/s** | 3,094,199 ops/s | **19.8×** |
| 1-thread async `PUT` (100k ops, `sync=OFF`) | **241,678 ops/s** | 47,998 ops/s | **5.0×** |
| 8-thread concurrent async `PUT` (200k ops, disjoint keys) | **886,060 ops/s** | 47,734 ops/s | **18.6×** |
| 1-thread durable `PUT` (`fdatasync` vs WAL `synchronous=FULL`) | **191 ops/s** | 184 ops/s | **1.0×** |
| 1-thread durable `SERIALIZABLE` TX (read-modify-write, `FULL`) | **183 ops/s** | 183 ops/s | **1.0×** |

*Caveats: PostgreSQL is a full SQL RDBMS while Strata is a specialized binary-protocol point-lookup/KV engine. All `fast_client` figures verify every field of every reply; the Go-vs-Go pipelined TCP row (13.9×) compares the same client language on both sides. The `GET` benchmarks exercise Strata's lock-free Seqlock fast path (no `--auth-secret`, no cluster mode, and no TTL or blob on the server); once blobs exist on the server, `GET` takes the shard read lock to read row and blob as a consistent pair. `--no-sync` skips fsync while PostgreSQL's `synchronous_commit=off` still flushes WAL periodically; the durable `MUTATE` rows enable `fdatasync` / `synchronous_commit=on` on both sides. Upgrading from pre-`8325f96` data directories (which used the old WAL layout or unrestricted default-DB keys) requires exporting from the old server and importing into the new one through `.stbk` files with `strata-cli export`/`import` from the separate Odin `strata` repo: `strata-lats-cli` has neither command, and no test here covers the import.*

## Building

Requires the [Lattice](https://github.com/PavelFlegr/lattice) compiler (`LATTICE=/path/to/lattice`). `LATTICE` defaults to `lattice/lattice` in a checkout next to this repo (next to the main checkout when run from a git worktree). Linking the optional Ring-0 ELF also needs `boot.S`/`linker.ld`, e.g. from a checkout of the Odin `strata` repo: set `STRATA_KERNEL_DIR` to that directory (there is no default). Without it `make kernel` only builds and checks `build/kernel.o` and deletes any ELF left from an earlier build.

```bash
# Build everything (freestanding core, tests, server, CLI, DST, Ring-0 kernel)
make LATTICE=../lattice/lattice

# Or build just the server
make lats-server LATTICE=../lattice/lattice

# Or build the embedded SQLite-style static library (build/libstrata.a + include/strata.h)
make lib lib-test LATTICE=../lattice/lattice

# Benchmark binaries: pipelined GET client and storage microbenchmarks
make bench-client microbench LATTICE=../lattice/lattice
```

## Embedded Library Mode (`libstrata.a`)

Strata can be embedded directly in-process (like SQLite) with zero sockets or network serialization, sharing the exact same 16-shard engine and on-disk format as `strata-lats-server`:

```bash
make lib          # builds build/libstrata.a (header: include/strata.h)
make lib-test     # builds and runs the embedded tests in examples/ (also part of make check)
```

```c
#include "strata.h"

strata_open("/var/lib/app/data.img", /*sync_io=*/1);
int64_t db = strata_create_db("notes");
strata_put(db, 1, 100, 200, "hello embedded strata", 21);

int64_t k1, k2, blen;
char buf[64];
strata_get(db, 1, &k1, &k2, buf, sizeof(buf), &blen);
strata_close();
```

Link your C/C++/FFI binary with `build/libstrata.a -lpthread`. Full C API (multi-DB, `strata_put_batch`, `strata_get_many`, `strata_patch_add`, `strata_set_ttl`, `strata_fts_search`, SSI MVCC `strata_tx_*`, `strata_add_constraint` for `CHECK`/`UNIQUE`/`FOREIGN KEY`, `strata_define_view`/`strata_read_view`/`strata_drop_view`, `strata_query`, `strata_group_by`, `strata_eval_plan`, `strata_auto_index_count`, `strata_checkpoint`) is declared in [`include/strata.h`](include/strata.h). The archive exports only these `strata_*` functions; the engine's internal symbols are local, so they can't clash with the host program's.

Behaviour worth knowing (details in `strata.h`):

- Calls that have a server counterpart (PUT_BATCH, SET_TTL, TX_READ, ...) run the server's code and return its status codes. A `db_id` that was never created is refused (404).
- `strata_put_batch` is all-or-nothing per chunk of 2,500 rows (the size of one `.txlog` intent record), with UNIQUE/FOREIGN KEY rules judged on the chunk's end state. A larger batch is **not** atomic as a whole: if a later chunk fails or the process dies, earlier chunks stay applied.
- Open failures (missing directory, database locked by another process, path longer than 479 bytes) are returned as negative codes. I/O failures the server treats as fatal (WAL, `.txlog` or blob/TTL log write or fdatasync failing, corrupt data files at open) terminate the process with `exit(1)`, as they do the server; the next open recovers.
- `strata_close` waits for calls already in progress; calls started after it return 503. Calls mark themselves in flight in a per-thread slot with plain stores, and close pays for the ordering with one `membarrier` call (locked adds are the fallback if the kernel lacks it), so concurrent calls share no counter.
- `strata_get_many` reads any number of keys in one call, prefetching each round of 16 rows before reading them: on tables larger than the CPU caches it reads about 1.8x as many rows per second as separate `strata_get` calls.

From **Lattice (`.lats`)**, you don't even need `libstrata.a` — just import [`src/lib/libstrata.lats`](src/lib/libstrata.lats) directly (see [`examples/embedded_lats_test.lats`](examples/embedded_lats_test.lats)):

```lisp
(import "../strata-lattice/src/lib/libstrata.lats")

(strata_open "/var/lib/app/data.img" 1)
(let db (strata_create_db "notes"))
(strata_put db 1 100 200 "hello from lattice" 18)
(strata_close)
```

## Testing

```bash
make check                          # build all targets and run every test
make check LATTICE=/path/to/lattice # with a compiler elsewhere
make test                           # only core_test
make dst                            # only the deterministic simulation tester
make regress                        # only the scripts/*_test.py suites
```

`make check` runs the embedded library tests (`make lib-test`), then `core_test`, DST and every `scripts/*_test.py` (including short smoke runs of the benchmark programs, for their asserts), so a new script with that suffix needs no registration. It prints a pass/fail summary and exits non-zero if anything fails; each test is killed after `STRATA_TEST_TIMEOUT` seconds (default 600). The scripts listen on fixed ports, so they run one at a time, and two runs on one host (e.g. from two worktrees) will collide: a suite refuses to start a server on a port that is already in use (`scripts/strata_proc.py`), so a collision or a server left over from a failed run shows up as an error instead of being tested in place of the new server. Server output goes to log files in the test's data directory.

What is not run is listed in the summary as `[SKIP]`:

- Benchmarks in `e2e_test.py` and `full_lats_test.py` are opt-in: `STRATA_BENCH=1`.
- `--uring` cases are skipped where the kernel refuses io_uring (e.g. most containers).
- The Ring-0 ELF is linked only if `STRATA_KERNEL_DIR` has `boot.S`. `kernel_boot_test.py` boots it when it was linked and `qemu-system-x86_64` is installed.

No test runs the Odin implementation: `odin_parity_test.py` checks this server's versions of features ported from it.

GitHub Actions (`.github/workflows/test.yml`) runs `make check` on every push and pull request, building the current `main` of the Lattice compiler.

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

The command line is strict: an unknown argument, a flag without its value, an invalid limit (a whole number up to 99999) or port (`1`..`65535`) or an empty `--auth-secret` makes the server exit with status 2 instead of starting (possibly without authentication).

Connections:

- `--port` listens on every IPv4 and IPv6 address (one dual-stack socket per listener; IPv4 only on a kernel without IPv6). `--udp` and `--metrics-port` are IPv4 only.
- A port that another server is listening on is refused, also with `--uring` (whose `SO_REUSEPORT` sockets would otherwise share it).
- A `--udp`, `--unix` or `--metrics-port` listener that can't be set up stops the server. An existing `--unix` path is replaced only if it is a socket nobody is listening on (as a killed server leaves it); paths over 107 bytes are refused.
- `--max-connections N` (default 512) bounds open TCP, Unix socket and io_uring client connections; further ones are closed right after being accepted. In cluster mode, connections from a `--raft-peers` address may exceed it by 16, so clients can't keep a node's peers out.
- `--pitr-keep N` (default 0 = keep all): keep only the newest `N` PITR segments (see the PITR archive above).
- `--pitr-restore OLD` (with `--pitr-upto SEQ`, `--pitr-until UNIX_MS`): build `--data` from `OLD`'s PITR segments and exit (see PITR restore above); not with `--raft-*`.
- `--unauth-timeout SECONDS` (default 10, `0` disables): with `--auth-secret`, a connection that has not authenticated that many seconds after it was accepted is closed (threaded and `--uring` modes alike). It is a deadline from accept, not an idle timeout, so a client can't hold an unauthenticated slot by sending keep-alive `PING`s; once it authenticates the deadline no longer applies. Before login only `AUTH`, `USER_AUTH` and `PING` are answered (everything else gets `401`), and `PING` then carries zeros instead of the epoch and row count.

Subscriptions: `OP_SUBSCRIBE` streams the deltas of the connection's current database. Sending it again after `OP_USE_DB` moves the subscription: deltas before its reply belong to the old database, deltas after it to the new one. A subscriber that falls behind has its deltas queued (512 KiB, enough for the largest `PUT_BATCH`, plus what is in flight) and is disconnected when the queue overflows; writers never wait for it. With `--uring`, a connection moves to its own thread at its first `OP_SUBSCRIBE` (keeping its login, database and open transactions) and stays there.

Users for `OP_USER_AUTH` (role `reader`, `writer` or `admin`; repeatable). Passwords are stored as PBKDF2-HMAC-SHA256 verifiers (the user name as salt, 1000 iterations, 32 bytes). A name is 1-32 bytes and a password at most 1024 bytes: a longer `--user` value stops the server with status 2, and an `OP_USER_AUTH` with a longer name or password gets error `3` without being hashed. The hashing runs outside the server's metadata lock, so logins don't delay transactions or other metadata operations:

```bash
./build/strata-lats-server --auth-secret "$SECRET" --user alice:pw1:writer --user bob:pw2:reader
```

`--user` requires `--auth-secret` (the server refuses to start otherwise, since without a secret authentication isn't enforced). The CLI authenticates with the shared secret via the `OP_AUTH` HMAC challenge:

```bash
./build/strata-lats-cli --port 7430 --auth-secret "$SECRET" stats
```

Encrypted requests (`OP_ENCRYPTED`, `0x08`): available on a connection after `OP_AUTH` (a password login alone has no key). Request and reply payloads are both `[nonce 12][ciphertext][tag 32]`, the ciphertext being a whole wire frame:

- key = `HMAC-SHA256(secret, response)`, where `response` is the 32 bytes the client sent to answer the `OP_AUTH` challenge; a new `OP_AUTH` makes a new key and restarts the counter.
- nonce = `[direction u32][counter u64]`, big-endian. Requests use direction 0 and a counter that must be larger than any used before on this key; the reply uses direction 1 and the request's counter.
- ciphertext = ChaCha20 (RFC 8439, block counter 1); tag = `HMAC-SHA256(key, nonce || db_id u32 || ciphertext)`, `db_id` being the connection's database when the request was sent (as returned by `OP_USE_DB`; `default` is 0).

The inner request runs with the connection's role; `OP_AUTH` and nested envelopes get `400`, replies too large to wrap get `413`. A bad tag, counter or database gets a plain `401`. This protects what is inside envelopes, not the connection: unencrypted requests are still accepted on it, so use a secure network or tunnel if others can modify the traffic. The derivation differs from the Odin server's (no counter or database binding there).

Replication: `OP_REPL_PULL` takes `[from i64][shard u32]` and returns that shard's raw 32-byte WAL records starting at absolute record number `from`: `[crc u32][op u16][durable mark u16][key i64][k1 i64][k2 i64]`, little-endian, op `1` = upsert and `2` = delete, the CRC-32 covering bytes 4 to 32. It returns `410` if the records were already rotated away and `416` if `from` is ahead of the shard. Positions survive WAL rotation and restarts (`<data>.replbase`), so a replica pulls each of the 16 shards.

Health & metrics (`GET /healthz` returns `200`, or `503` while shutting down; other paths return `404`). Up to 64 clients are served concurrently, each given 1 s to send its request; beyond that the longest-waiting one is dropped:

```bash
curl http://127.0.0.1:9430/healthz
```

`/healthz` reports `"role":"standalone"`, or in cluster mode `"role"` (`leader`/`follower`/`candidate`), `"term"`, `"leader"` (node id, `-1` if unknown), `"commit"`, `"applied"` and `"members"` (bit `i` set for member id `i`). `OP_STATS` carries the same as i64s at payload bytes 24..63 (`[role][term][leader][commit][applied]`, role 0 standalone, 1 follower, 2 candidate, 3 leader; all zero standalone), and `strata-lats-cli stats` prints them.

## Cluster mode (Raft)

Opt-in: without `--raft-id`/`--raft-peers` the server is standalone and behaves exactly as before (no extra fsyncs or latency). With them, 1 to 5 nodes form a Raft cluster that replicates every client write with linearizable commit:

```bash
PEERS=10.0.0.1:7430,10.0.0.2:7430,10.0.0.3:7430   # every member, including this node
./build/strata-lats-server --port 7430 --data /var/lib/strata/data.img \
  --raft-id 0 --raft-peers $PEERS --auth-secret "$SECRET" [--raft-snapshot-every 10000]
```

- `--raft-peers` lists every member as `IPv4:port`, `[IPv6]:port` (RFC 4291 text, without a `%zone`) or `localhost:port` (host names are not resolved); the cluster size is the list length. `--raft-id` is this node's 0-based index into it, and that entry must be the address its `--port` is reachable at: nodes talk to each other over the normal client port and wire protocol, and the address is what followers hand out as the leader hint. A list naming one server twice (`localhost` is `127.0.0.1`, an IPv4-mapped `[::ffff:a.b.c.d]` is `a.b.c.d`, and every `127.x.x.x`, `0.0.0.0`, `[::1]` or `[::]` address, as well as the addresses of this machine's own network interfaces, is this machine), or naming this machine with its own `--port` in another slot (usually a wrong `--raft-id`), is refused at startup. At runtime a reply whose responder id isn't the member that was dialled is ignored, and so is any Raft RPC naming the receiver's own id as its candidate or leader (it is answered as refused, changing nothing); both are logged once.
- With `--auth-secret`, nodes authenticate to each other with the `OP_AUTH` challenge, so every member needs the same secret. Without it any client can send Raft RPCs.
- `--raft-snapshot-every N` (default 10000): applied entries between snapshots / log compactions.
- `--no-fsync` applies to the Raft files too.
- A data directory with data written standalone can't become a cluster member: that data is in no log entry, so followers would never receive it, and the server refuses to start (the directory stays usable standalone). Start the cluster on empty data directories and load the data into it as new writes. A directory counts as a member once it has `<data>.raft`.
- The reverse is refused too: a member's directory doesn't start standalone, because writes made then would be in no log entry and the node would rejoin with them. To leave the cluster for good, delete `<data>.raft`, `.raftlog`, `.raftapply` and `.raftredo`; the node then starts standalone and can't rejoin with that data, and committed writes it had not applied yet are lost.

**Membership.** Members are added and removed one at a time, while the cluster runs: `strata-lats-cli --port P members` lists them (on any node), and on the leader `add-member ADDR` and `remove-member ID` change them (an admin request, `OP_RAFT_MEMBERS` below). A change is a configuration entry in the log, holding the whole new member list; every node uses the newest one in its log from the moment it is appended, committed or not (Raft's single-server changes, so a majority of the old members always overlaps a majority of the new). The leader refuses a change (`409`) while the previous one is uncommitted, and until an entry of its own term has committed (`503`, retry). Applying a configuration entry records it in `<data>.raftconf`, which snapshots include, so it survives log compaction and restarts; from then on `--raft-peers` only matters for a node with no log or snapshot yet.
- Adding: start the new node first, with `--raft-id` set to the id it will get (the lowest one not in use) and `--raft-peers` listing the members after the change (`-` for an unused id, e.g. `10.0.0.1:7430,-,10.0.0.3:7430,10.0.0.4:7430`), then `add-member` its address on the leader. It counts toward the majority at once, while it receives the log (or a snapshot) from the leader: add one node at a time, to a healthy cluster. The reply lists the new members once the change is applied.
- Removing: `remove-member ID`. Votes and acks of a removed node no longer count. A leader that removes itself keeps leading until the change commits (without counting itself), then steps down; a removed node never campaigns again, and can be shut down.
- Up to 5 members (ids 0 to 4).

**Elections.** A node that hears from no leader for an election timeout (300 ms plus random jitter) first asks the others whether they would vote for it in the next term (pre-vote), changing no term or vote anywhere. Members refuse while they have heard from a leader within an election timeout, or lead themselves. Only after a quorum agrees does it raise its term and campaign. So a node cut off from the others never raises its term, and its return doesn't depose a working leader. A leader that loses contact with a quorum steps down (check-quorum).

**Writes.** The write ops are `MUTATE` (including patches and deletes, `MUTATE` kinds 2 and 3), `PUT_BATCH`, `TX_BATCH`, `SET_TTL`, `CREATE_DB`, `RESERVE_IDS` and `REGISTER_RELATION`. Sent to the leader, a write is appended to the log as `[db_id][leader clock ms][request frame]`, replicated, and once committed applied on every node, in log order, through the same handler as in standalone mode; the client gets that handler's reply. Request payloads are limited to 130944 bytes (so an entry fits one `APPEND` frame; larger gets `413`). `CHECKPOINT`, `SHUTDOWN`, `VERIFY` and `REPL_PULL` stay local to the node (`REPL_PULL` WAL shipping keeps working on every node).

Error codes (in the `OP_ERR` payload's first u32, as for every error):

| Code | Meaning |
| :--- | :--- |
| `421` | Not the leader. The payload continues with `[leader id i32][addr len u16][leader "host:port"]`; id `-1` / empty address while no leader is known. Also returned when a different entry committed at the index of a deposed leader's write: the write did **not** happen and can be retried. |
| `501` | Not supported in cluster mode: `TX_BEGIN`/`TX_READ`/`TX_WRITE`/`TX_COMMIT`/`TX_ABORT`, `ADD_CONSTRAINT`, `DEFINE_VIEW`/`DROP_VIEW`. Also any Raft RPC sent to a standalone server. |
| `504` | No answer within 5 s (no quorum, or leadership lost while waiting). For a write the outcome is unknown: it may still commit. For a read, retry. |

**Interactive transactions are rejected** rather than replicated. A transaction's snapshot, read set and SSI conflict state live only in the leader's MVCC memory, and commit validation depends on them; replaying `TX_COMMIT` deterministically on followers would mean replicating all of that state (and a leader change would lose it mid-transaction anyway). `TX_BATCH` gives atomic multi-key writes through the log instead. Views are kept in memory only (also standalone), and constraint rules are outside the log and snapshots, so a node lacking them could accept writes the others refuse; both are refused too, and a node does not start in cluster mode with rules in `<data>.cons`.

**Reads.** Reads are served by whichever node receives them:
- On the leader, reads (`GET`, `EVAL_PLAN`, `READ_VIEW`, `LIST_VIEWS`, `DESCRIBE_RELATION`, `FTS_SEARCH`, `LIST_DBS`, `USE_DB`) are **linearizable**: the leader uses read-index (Raft §6.4), waiting until an entry of its term has committed, a heartbeat round sent after the read arrived has been acked by a quorum, and it has applied up to that commit index and every entry it had proposed before the read arrived. Writes judge TTL expiry by the clock of their proposal, so the read is placed among them by clock too: it waits for those earlier writes (one may revive a row the read would otherwise see expired) and judges expiry by the clock it got on arrival, which no later write is stamped below. A read therefore also waits for writes still in flight when it arrived. A leader cut off by a partition therefore never answers with stale data while it still considers itself leader: such reads get `421`/`504`. This holds only until check-quorum makes it step down, a few hundred milliseconds into the partition; from then on it serves reads like any follower (next point), and a client can't ask for a read that only a leader may answer. The pipelined `GET` fast path is disabled in cluster mode for this reason.
- Followers and candidates answer from their local state, which can be **stale** by however far their apply lags (unbounded while partitioned).
- Expired TTL keys read as absent everywhere, but are not deleted on read in cluster mode (that would be a local write outside the log); they are removed when overwritten or deleted. `SET_TTL` computes the expiry from the leader's clock at proposal time, so every node stores the same value. Entries are stamped no earlier than any entry in the node's log, applied, or a leader read's clock, so that clock never runs backwards across a leader change; the newest applied stamp is also kept in `<data>.raftapply`, so a restart whose log was compacted keeps it too (snapshots don't carry stamps, so a leader appends a no-op with its newest stamp after each snapshot: a node that installs one receives it next, and can't be elected without it once it is committed); a leader whose wall clock jumped ahead therefore holds later stamps at that value until real time catches up. A leader read that finds a row expired by its own clock, newer than every applied entry, first commits a no-op stamped with that clock, so a later leader, even one whose wall clock lags, never judges a write earlier than a read it answered; reads that see no such expiry commit nothing. Reads a follower or deposed leader serves locally are not covered (they may be stale anyway).

**Durability and apply.**
- `<data>.raftlog` holds the log: a header naming the snapshot it starts after, then CRC-protected records. A follower fsyncs before every successful ack, and the leader fsyncs its own entries before counting them toward commit (group commit) and before applying them, even if a quorum of followers committed them first; conflicting suffixes are truncated durably, and entries recovered at startup are fsynced before they count as durable. Each record also carries the last index known durable when it was written. At startup a torn tail is truncated, and so is a damaged or zeroed record followed by valid ones whose marks show it was never synced (power lost during a sync of several entries). If a later record's mark shows it had been synced, startup stops instead (each record header has its own CRC, so record-shaped client data inside a torn entry doesn't count as a following record). The record format changed: a `.raftlog` written by an older version is refused. A replicated entry whose request frame doesn't match its length is refused (`400`) on receipt. `<data>.raft` holds the term and vote, in two checksummed slots written in turn (like `.raftapply`), so a write cut off by power loss leaves the previous record, which is then current; the single in-place record of older versions is still read, and kept until a new-format record is durable.
- Every node applies committed entries in order exactly once. `<data>.raftapply` records the last applied index, fsynced after each entry into two slots written in turn (so a half-written record leaves the previous one); every handler has made its effects durable and atomic (WAL with coupled blob/TTL records, `.txlog` intents) before returning, so after a crash the state reflects entries up to that index or one more, and only that one is re-applied. Re-applying is a no-op for every write op (absolute upserts and deletes, TTLs from the entry's clock, create-if-absent databases and relations) except `RESERVE_IDS`, an increment: before running one, the counter it moves and its value are recorded in `.raftapply`, and on restart the entry counts as applied if the counter changed. A `MUTATE` or `TX_BATCH` containing a patch is not idempotent either (`ADD`): before it changes anything, the request resolved to absolute values is made durable in `<data>.raftredo`, and a re-apply of that entry runs the recorded request instead. This avoids making the applied index atomic with each of the many state files.

**Snapshots and compaction.** After `--raft-snapshot-every` applied entries a node copies its durable state (shard `.idx` checkpoints and flushed WALs, `.replbase`, blob and TTL logs, `.catalog`, `.dbs`, `.seqs`, `.raftconf`) to `<data>.snap.*` at that index (`<data>.snap.meta` records index, term and each file's length and CRC-32, and is written last; only what changed since the node's previous snapshot is written: a shard checkpoint not rewritten since is kept, and a WAL or blob/TTL log that only grew gets just its new bytes appended) and compacts the log through it (the kept entries are copied to a new log file and synced without blocking appends, acks or heartbeats; only the last ≤ 1 MiB and the rename happen under the Raft lock); a leader keeps the entries a follower heard from in the last 600 ms still needs, up to `N` of them, so a slightly lagging follower doesn't need a whole snapshot. A follower whose next entry was compacted away receives the snapshot via `OP_RAFT_SNAPSHOT`: the leader first offers the manifest, the follower answers which files its own snapshot (often one it installed from this leader) already holds with the same length and CRC, and only the others are sent (64 KiB chunks into `<data>.snapin.*`, then the manifest again); the follower copies the rest from its own snapshot. It checks every file against the manifest and fsyncs them on a separate thread while the leader repeats the final message, writes an install marker, and re-executes itself (same binary, arguments and pid): startup verifies and installs the files before loading state, keeps any log entries after the snapshot that match it, and continues from there. While the leader has no snapshot to send (one is being written, or none exists since startup and the next one is due), it sends that follower heartbeats instead (a `RAFT_APPEND` with previous index 0 and no entries), so the follower doesn't campaign meanwhile. After a follower answers `installed` 1, the leader keeps repeating the final message until the follower restarts, so its acks keep counting toward check-quorum. A leader that can't open or fully read a snapshot file aborts the transfer and retries; only a state file that doesn't exist is snapshotted as empty. While a follower is receiving a snapshot and until it has caught up from the log, the leader takes no new snapshot (which would restart the transfer), so its log keeps growing meanwhile; after 10 s without progress it stops waiting.

**Raft RPCs** (all big-endian; admin role required with `--auth-secret`):

| Op | Request | Reply |
| :--- | :--- | :--- |
| `RAFT_VOTE` `0x30` | `[term i64][candidate u32][last_log_index i64][last_log_term i64]`, then `[pre u8]` = 1 for a pre-vote (`term` is the one the candidate would campaign in; the receiver changes nothing) | `0x8D` `[term i64][voter u32][granted u8]` |
| `RAFT_APPEND` `0x31` | `[term i64][leader u32][prev_idx i64][prev_term i64][leader_commit i64][count u32]` + count × `[term i64][len u32][entry]` | `0x8E` `[term i64][follower u32][match_idx i64][success u8][conflict_term i64][conflict_index i64]`; the conflict fields describe a rejection (the follower's term at `prev_idx` and the first index it holds of that term, or term 0 and its log end + 1), so the leader skips a term per round trip |
| `RAFT_SNAPSHOT` `0x32` | `[term i64][leader u32][snap_index i64][snap_term i64][file u32][offset i64][flags u8][data]` (flags: 1 last chunk of file, 2 transfer done, 4 offer: starts a transfer; the offer's and done message's data is 38 × `[length i64][crc32 i64]`, and the done message is repeated, answered `ok` and not `installed`, while the follower verifies) | `0x92` `[term i64][follower u32][ok u8][installed u8][have u64]` (have: in reply to an offer, bit `f` set for each file the follower already has, which is then not sent) (installed: 0 not yet, 1 verified and restarting to load it, 2 nothing to install as its log already covers the snapshot) |
| `RAFT_MEMBERS` `0x33` | `[kind u8]`: 0 list, 1 add + `[address]` (`IPv4:port` or `[IPv6]:port`), 2 remove + `[id u8]`; changes only on the leader (`421` with the leader hint elsewhere) | `0x93` `[config entry index i64][members u8]` + 5 × `[len u8][address]` (the members after the change, once it is applied; index 0: `--raft-peers`). Errors: `400` bad request or address, `404` not a member, `409` a change is pending, the address is taken, 5 members already, or the last member, `503` retry |

**Limitations.**
- `REPL_PULL` positions are per node. A node that installs a snapshot takes over the leader's positions, so a replica pulling from that node must resynchronise from a fresh copy rather than resume its old cursor, which may not get `410` or `416`.
- Client writes block their connection until committed (with `--uring`, the ring thread), so throughput comes from many concurrent connections; each write costs fsyncs of the Raft log, the shard WAL and `.raftapply`.
- With `--uring`, a connection moves to its own thread at its first Raft RPC, so blocked client writes don't delay heartbeats, appends or votes on it. A peer's *new* connection can still land on a blocked ring and wait (the peer retries until it reaches a free one).
- After power loss, a batch of not yet fsynced log records can reach the disk out of order, leaving a hole followed by a valid record. That looks exactly like damage to fsynced records, so the node refuses to start as for mid-log corruption, although nothing acked is in the hole. Telling the two apart would need an extra fsync per append to record how far the log was durable.
- All members must run the same version: the `RAFT_APPEND` reply, the snapshot messages and `.snap.meta` changed, and an older `.snap.meta` is ignored (a new snapshot is written when needed).
- A follower loads a snapshot by re-executing itself and copying every file into place, and a changed file (a shard checkpoint after a rotation, a compacted blob log) is written and sent whole.
- A write that fails on one node for a local resource reason (disk full, out of memory) while it succeeds elsewhere leaves that node diverged; I/O failures are fatal, as in standalone mode.

## Project Layout

- `src/core/storage.lats` — Native hash index, CRC-32 WAL + recovery, blob arena, TTL, and an ordered range scan (not used by the server).
- `src/core/` — Freestanding core modules (`lats_core`, `hal`, `wire`, `catalog`, `crypto`, `mvcc`, `raft` (freestanding consensus rules), `query_engine`, `plan_ir` (`EVAL_PLAN` decoding), `query_ops` (sort, grouping, joins, window functions, `LIKE`, JSON), `auto_index` (automatic secondary indexes), `datetime`). The server uses only sorting and grouping from `query_ops` and nothing from `datetime`; the rest is reached only by `core_test`.
- `src/server/lats_server.lats` — Multi-DB server (16-shard `mmap`, Seqlock, WAL, blobs, MVCC, Auth, HTTP `/healthz`).
- `src/server/raft_cluster.lats` — Cluster mode: Raft log file, peer replication threads, elections, apply, snapshots, read-index.
- `src/server/io_uring.lats` — Zero-dependency raw Linux `io_uring` reactor.
- `src/cli/main.lats` — Lightweight native CLI (`--auth-secret` for HMAC challenge auth).
- `src/dst/main.lats` — Deterministic simulation tester (crash/recovery fuzzing).
- `src/kernel/kernel.lats` — Freestanding Ring-0 KVM unikernel target.
- `src/test/core_test.lats` — Self-test suite verifying storage, WAL recovery, range scans, blobs, SSI MVCC, and crypto.
- `bench/` & `src/bench/fast_client.lats` — Go and native `.lats` throughput benchmarks.
- `scripts/` — End-to-end and crash-recovery test suites (`raft_cluster_test.py`: 3-node cluster, failover, snapshot catch-up; `fault_injection_test.py`: disk errors, short writes, crashes and power loss at every disk call, using the `LD_PRELOAD` shim in `scripts/faultinject/`, needs gcc; `raft_hardening_test.py`: damaged or slow snapshots, durability before apply, malformed entries, conversion between standalone and member, `--uring` peer connections; `raft_partition_test.py`: 3- and 5-node clusters under partitions, delays, resets and crashes, linearizability checked, `--seed N` to replay a fault schedule).
