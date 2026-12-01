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
 * invalid key/argument, 404 for a db_id no strata_create_db has handed out (or
 * a missing/expired row), 409 on constraint/conflict/overflow, 500 on I/O or
 * internal errors, and 507 when storage/arena/FTS capacity is exhausted.
 *
 * Fatal errors: like strata-lats-server, the engine terminates the process
 * (exit(1), after printing "[strata-lats] FATAL: ...") when it cannot keep its
 * files consistent: a failed WAL / .txlog / blob or TTL log write or fdatasync,
 * or data files found corrupt while strata_open loads them. The on-disk state is
 * then recovered by the next strata_open (or server start). Only the open
 * failures listed at strata_open are returned as error codes.
 *
 * Threads: all calls are thread-safe. strata_close waits for calls already in
 * progress to finish; calls that start after it return 503 (or -503/0/-1 where
 * noted).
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
 * Returns 0 on success, 400 on invalid args, 404 if DB/row not found, 409 on
 * constraint/conflict/overflow, 413 (see below), 500 on I/O error, 503 if
 * closed, or 507 if storage/blob/FTS capacity is full.
 *
 * 413 in a database with UNIQUE or FOREIGN KEY rules (from the .cons file the
 * server writes): those writes are applied as an atomic batch, as the server's
 * TX_BATCH, and nothing is changed when a strata_delete's ON DELETE CASCADE rules
 * reach so many rows that the deleted row plus every cascaded row exceeds 4096. */
int64_t strata_put(int64_t db_id, int64_t key, int64_t k1, int64_t k2,
                   const void *blob, int64_t blen);
/* Upserts `count` rows (no blobs; a rewritten row loses its TTL) with the
 * same semantics as the server's PUT_BATCH: rows are applied in chunks of up to
 * 2500, and each chunk is all-or-nothing, crash-safe (one .txlog intent record,
 * whatever sync_io is) and judged against CHECK/UNIQUE/FOREIGN KEY rules on its
 * end state (so a batch may swap two unique values).
 * Passing count == 0 (including strata_put_batch(db, NULL, 0)) is a no-op that
 * validates db_id and returns 0.
 * A batch of more than 2500 rows is NOT atomic as a whole: if a later chunk fails
 * (non-zero return) or the process dies, the earlier chunks stay applied. Callers
 * that need a larger batch to be atomic must split it themselves and be able to
 * redo or undo the chunks. Returns 0, 400 (bad key/args), 404 (uncreated db_id),
 * 409 (rule violation or k1 < 0), 413 (too many rows for the rule check),
 * 500 (I/O), 503 (closed/OOM), or 507 (capacity). */
int64_t strata_put_batch(int64_t db_id, const strata_row_t *rows, int64_t count);
int64_t strata_patch_add(int64_t db_id, int64_t key, int64_t col, int64_t delta);
/* Copies at most blob_cap raw binary bytes of the blob into out_blob (NOT
 * NUL-terminated; callers treating blobs as C strings must supply their own
 * terminator or check *out_blen). *out_blen is always set to the blob's full
 * length, so *out_blen > blob_cap means it was truncated. Any output pointer
 * may be NULL. Returns 0, 400, 404, 500, or 503. */
int64_t strata_get(int64_t db_id, int64_t key, int64_t *out_k1, int64_t *out_k2,
                   void *out_blob, int64_t blob_cap, int64_t *out_blen);
/* Reads n rows at once: for keys[i], out_rc[i] is 0 (found), 404 (missing/expired) or
 * 400 (bad key), and out_k1[i]/out_k2[i] are set when found (out_k1/out_k2 may be NULL).
 * Blobs are not returned. Each row is read as strata_get reads it; a batch is faster
 * than separate calls when the rows aren't in cache, as their memory accesses overlap.
 * Returns 0 (see out_rc), 400 (n < 0, or keys/out_rc NULL), 404 (db_id never created)
 * or 503 (closed). */
int64_t strata_get_many(int64_t db_id, const int64_t *keys, int64_t n,
                        int64_t *out_k1, int64_t *out_k2, int64_t *out_rc);
int64_t strata_delete(int64_t db_id, int64_t key);

/* Set (ttl_ms > 0) or clear (ttl_ms <= 0) per-key expiration, as the server's
 * SET_TTL: 400 on bad args, 404 if the row/DB is missing or already expired,
 * 409 if other rows reference it through a FOREIGN KEY, 500 if the TTL log
 * write failed (nothing changed), 503 if closed or the TTL table is full. */
int64_t strata_set_ttl(int64_t db_id, int64_t key, int64_t ttl_ms);

/* Serializable Snapshot Isolation (SSI) MVCC transactions.
 * strata_tx_begin returns the new TX id (> 0), or 0 if no database is open or
 * too many transactions are active. A TX idle for over 30 s, or older than 60 s,
 * may be aborted by a later strata_tx_begin (its commit then returns 409).
 * strata_tx_read/write/commit/abort return 503 when no database is open (and
 * 0/400/404/409/500/503/507 as applicable). An unknown tx_id - never issued,
 * already committed/aborted, reaped, or discarded by strata_close - is 409 for
 * read/write/commit and a no-op (0) for abort. Ids are not reused within a
 * process, even across strata_close/strata_open, so a stale id never names a
 * newer transaction. A transaction may read 256 and write 256 distinct keys; one
 * more gets 503 and the transaction stays open (it can still commit or abort). */
int64_t strata_tx_begin(void);
int64_t strata_tx_read(int64_t tx_id, int64_t db_id, int64_t key,
                       int64_t *out_k1, int64_t *out_k2);
int64_t strata_tx_write(int64_t tx_id, int64_t db_id, int64_t key,
                        int64_t k1, int64_t k2);
int64_t strata_tx_commit(int64_t tx_id);
int64_t strata_tx_abort(int64_t tx_id);

/* Multi-word full-text search across blobs in `db_id`. Writes up to max_out
 * matching keys into out_keys and returns the hit count (>= 0), or a negative
 * error code: -400 (invalid args/db_id/qlen), -404 (uncreated db_id), -500
 * (out of memory), -503 (no database open). */
int64_t strata_fts_search(int64_t db_id, const char *query, int64_t qlen,
                          int64_t *out_keys, int64_t max_out);

/* Maintenance & stats.
 * strata_checkpoint returns 0 on success, 500 on I/O error, or 503 if closed.
 * strata_count and strata_epoch return the non-negative count/epoch, or -503
 * when no database is open. */
int64_t strata_checkpoint(void);
int64_t strata_count(void);
int64_t strata_epoch(void);

/* --- Relational API: Constraints, Views, Queries & Secondary Auto-Indexes --- */

/* Filter / CHECK comparison operators */
#define STRATA_FLT_NONE 0
#define STRATA_FLT_EQ   1
#define STRATA_FLT_NE   2
#define STRATA_FLT_GT   3
#define STRATA_FLT_GE   4
#define STRATA_FLT_LT   5
#define STRATA_FLT_LE   6

/* Constraint kinds */
#define STRATA_CONS_UNIQUE 1
#define STRATA_CONS_FK     2
#define STRATA_CONS_CHECK  3

/* Foreign-key delete actions (pass as `val` when kind == STRATA_CONS_FK) */
#define STRATA_FK_RESTRICT 0
#define STRATA_FK_CASCADE  1

/* Add a persistent CHECK, UNIQUE, or FOREIGN KEY constraint on `db_id`.
 * col: 0 (key), 1 (k1), or 2 (k2). Returns 0 on success, 4 if the rule table is full
 * (32 rules per database, never freed), or 400/404/409/500/503 on error. */
int64_t strata_add_constraint(int64_t db_id, int64_t kind, int64_t col,
                              int64_t op, int64_t val);

/* Named filtered views (pass op=STRATA_FLT_NONE for unfiltered).
 * strata_define_view returns view id (> 0) or negative error (-400/-404/-503, or -4 when the
 * database already has 15 views; redefining a name updates it).
 * strata_drop_view returns 0 on success, 404 if not found, 400/503 on error.
 * strata_read_view writes up to max_out rows with a key > after_key, ordered by key, and
 * returns count (>= 0) or negative error; fewer than max_out rows means the view is
 * exhausted, otherwise pass the last key as after_key for the next page. */
int64_t strata_define_view(int64_t db_id, const char *name,
                           int64_t col, int64_t op, int64_t val);
int64_t strata_drop_view(int64_t db_id, const char *name);
int64_t strata_read_view(int64_t db_id, const char *name, int64_t after_key,
                         strata_row_t *out_rows, int64_t max_out);

/* Structured relational query: FILTER + ORDER BY + LIMIT + cursor pagination.
 * filter_op == STRATA_FLT_NONE scans all rows; otherwise filters on filter_col.
 * order_col < 0 sorts by primary key; 0..2 sorts by that column (order_desc != 0 for DESC).
 * after_key (>= 0) returns only rows with a larger key, so it pages key-ordered results:
 * with order_col >= 0 it gets -400 (use after_key = -1 and a larger max_out instead).
 * Automatically builds and uses adaptive secondary auto-indexes on k1/k2.
 * Returns row count written (>= 0), or negative error (-400/-404/-503). */
int64_t strata_query(int64_t db_id, int64_t filter_col, int64_t filter_op,
                     int64_t filter_val, int64_t order_col, int64_t order_desc,
                     int64_t limit, int64_t after_key,
                     strata_row_t *out_rows, int64_t max_out);

/* Grouped aggregation: optional FILTER + GROUP BY group_col, SUM(sum_col).
 * Writes each group as { key = group_val, k1 = count, k2 = sum }.
 * Returns group count written (>= 0), or negative error (-400/-404/-409/-503). */
int64_t strata_group_by(int64_t db_id, int64_t filter_col, int64_t filter_op,
                        int64_t filter_val, int64_t group_col, int64_t sum_col,
                        strata_row_t *out_rows, int64_t max_out);

/* Execute a raw binary Plan IR payload (compound AND/OR/NOT FILTER, GROUP_BY, ORDER_BY, LIMIT). */
int64_t strata_eval_plan(int64_t db_id, const void *plan_bytes, int64_t plan_len,
                         strata_row_t *out_rows, int64_t max_out);

/* Number of active adaptive secondary auto-indexes on `db_id` (>= 0), or negative error. */
int64_t strata_auto_index_count(int64_t db_id);

#ifdef __cplusplus
}
#endif

#endif /* STRATA_H */
