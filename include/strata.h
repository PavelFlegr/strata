/*
 * Strata Embedded Library API (SQLite-style in-process C/C++/FFI interface).
 *
 * Link against build/libstrata.a -lpthread (built via `make lib`).
 * Uses the exact same on-disk format (.sN.idx, .sN.wal, .blobs, .ttls, .dbs,
 * .txlog, .replbase) as strata-lats-server — databases are 100% interchangeable.
 */
#ifndef STRATA_H
#define STRATA_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Error handling: calls return HTTP-style codes (0 = success). Every row call
 * returns 503 while no database is open, 400 for a db_id outside 0..63 or an
 * invalid key, and 404 for a db_id no strata_create_db has handed out.
 *
 * Fatal errors: like strata-lats-server, the engine terminates the process
 * (exit(1), after printing "[strata-lats] FATAL: ...") when it cannot keep its
 * files consistent: a failed WAL / .txlog / blob or TTL log write or fdatasync,
 * or data files found corrupt while strata_open loads them. The on-disk state is
 * then recovered by the next strata_open (or server start). Only the open
 * failures listed at strata_open are returned as error codes.
 *
 * Threads: all calls are thread-safe. strata_close waits for calls already in
 * progress to finish; calls that start after it return 503 (or 0/-1 where noted).
 */

/* Open (or create) a Strata database at `path` (e.g. "/var/lib/app/data.img";
 * at most 479 bytes, as the engine appends file suffixes to it). One database
 * may be open per process.
 * sync_io: 1 = durable fdatasync on every write, 0 = async page-cache writes.
 * Returns 0 on success, -1 if a database is already open or the path is NULL,
 * empty or too long, -2 if the data files can't be created (missing directory,
 * no permission), -3 if another process (e.g. a server) has the database open. */
int64_t strata_open(const char *path, int64_t sync_io);

/* Wait for in-flight calls, then flush all WALs and metadata logs, release the
 * data-dir lock, and close all fds. Open transactions are discarded. Returns 0. */
int64_t strata_close(void);

/* Multi-database isolation (db_id 0 is always "default"). Both return the db_id
 * (>= 0), or -1 (bad name: 1..32 bytes, registry full, not found, or not open). */
int64_t strata_create_db(const char *name);
int64_t strata_use_db(const char *name);

typedef struct {
    int64_t key;
    int64_t k1;
    int64_t k2;
} strata_row_t;

/* Row CRUD (48-bit non-negative key per DB, k1 >= 0, arbitrary i64 k2).
 * strata_put's optional blob is at most 65535 bytes (the wire protocol's limit);
 * a longer blob, or blen > 0 with blob == NULL, is 400.
 * Returns 0 on success, 404 if not found, 409 on constraint/conflict, 400 on invalid args. */
int64_t strata_put(int64_t db_id, int64_t key, int64_t k1, int64_t k2,
                   const void *blob, int64_t blen);
/* Upserts `count` rows (no blobs; a rewritten row loses its TTL) with the
 * same semantics as the server's PUT_BATCH: rows are applied in chunks of up to
 * 2500, and each chunk is all-or-nothing, crash-safe (one .txlog intent record,
 * whatever sync_io is) and judged against CHECK/UNIQUE/FOREIGN KEY rules on its
 * end state (so a batch may swap two unique values).
 * A batch of more than 2500 rows is NOT atomic as a whole: if a later chunk fails
 * (non-zero return) or the process dies, the earlier chunks stay applied. Callers
 * that need a larger batch to be atomic must split it themselves and be able to
 * redo or undo the chunks. Returns 0, 400 (bad key/args), 409 (rule violation or
 * k1 < 0), 413 (too many rows for the rule check), 500 (I/O) or 503. */
int64_t strata_put_batch(int64_t db_id, const strata_row_t *rows, int64_t count);
int64_t strata_patch_add(int64_t db_id, int64_t key, int64_t col, int64_t delta);
/* Copies at most blob_cap bytes of the blob into out_blob; *out_blen is always the
 * blob's full length, so out_blen > blob_cap means it was truncated. Any output
 * pointer may be NULL. */
int64_t strata_get(int64_t db_id, int64_t key, int64_t *out_k1, int64_t *out_k2,
                   void *out_blob, int64_t blob_cap, int64_t *out_blen);
int64_t strata_delete(int64_t db_id, int64_t key);

/* Set (ttl_ms > 0) or clear (ttl_ms <= 0) per-key expiration, as the server's
 * SET_TTL: 404 if the row is missing or already expired, 409 if other rows
 * reference it through a FOREIGN KEY, 500 if the TTL log write failed (nothing
 * changed), 503 if the TTL table is full. */
int64_t strata_set_ttl(int64_t db_id, int64_t key, int64_t ttl_ms);

/* Serializable Snapshot Isolation (SSI) MVCC transactions.
 * strata_tx_begin returns the new TX id (> 0), or 0 if no database is open or
 * too many transactions are active. A TX idle for over 30 s, or older than 60 s,
 * may be aborted by a later strata_tx_begin (its commit then returns 409). */
int64_t strata_tx_begin(void);
int64_t strata_tx_read(int64_t tx_id, int64_t db_id, int64_t key,
                       int64_t *out_k1, int64_t *out_k2);
int64_t strata_tx_write(int64_t tx_id, int64_t db_id, int64_t key,
                        int64_t k1, int64_t k2);
int64_t strata_tx_commit(int64_t tx_id);
int64_t strata_tx_abort(int64_t tx_id);

/* Multi-word full-text search across blobs in `db_id`. Returns hit count (>= 0). */
int64_t strata_fts_search(int64_t db_id, const char *query, int64_t qlen,
                          int64_t *out_keys, int64_t max_out);

/* Maintenance & stats. */
int64_t strata_checkpoint(void);
int64_t strata_count(void);
int64_t strata_epoch(void);

#ifdef __cplusplus
}
#endif

#endif /* STRATA_H */
