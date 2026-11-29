/*
 * Head-to-head embedded benchmark: libstrata.a vs SQLite 3.51.2 (C, in-process)
 *
 * Build & run:
 *   gcc -O2 -Iinclude bench/sqlite_bench.c build/libstrata.a -lsqlite3 -lpthread -o build/sqlite_bench
 *   ./build/sqlite_bench
 */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <sqlite3.h>
#include "strata.h"

/* Every checked call does real work, so it must run even under -DNDEBUG (which
 * would compile an assert() away and leave nothing to benchmark). */
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

#define NROWS       30000
#define GET_OPS_1T  1000000
#define GET_OPS_MT  1000000
#define PUT_ASYNC_N 100000
#define PUT_SYNC_N  500
#define TX_SYNC_N   300
#define NTHREADS    8
#define PUT_MT_N    25000

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static inline uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static void sql_exec(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "SQLite error (%s): %s\n", sql, err ? err : sqlite3_errmsg(db));
        exit(1);
    }
}

static sqlite3 *open_sqlite(const char *path, const char *sync_mode) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK);
    sql_exec(db, "PRAGMA journal_mode = WAL;");
    sql_exec(db, "PRAGMA cache_size = -65536;");
    sql_exec(db, "PRAGMA mmap_size = 268435456;");
    sql_exec(db, "PRAGMA busy_timeout = 5000;");
    char buf[128];
    snprintf(buf, sizeof(buf), "PRAGMA synchronous = %s;", sync_mode);
    sql_exec(db, buf);
    return db;
}

/* --- Multi-thread workers --- */

typedef struct {
    int tid;
    sqlite3 *db;
    sqlite3_stmt *stmt;
    pthread_barrier_t *barrier;
    int64_t checksum;
} WorkerArg;

static void barrier_wait_checked(pthread_barrier_t *b) {
    int rc = pthread_barrier_wait(b);
    CHECK(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void *strata_get_worker(void *arg) {
    WorkerArg *w = (WorkerArg *)arg;
    uint64_t rng = 0x9e3779b97f4a7c15ULL ^ (uint64_t)(w->tid + 1) * 0xbf58476d1ce4e5b9ULL;
    int64_t k1 = 0, k2 = 0, sum = 0;
    barrier_wait_checked(w->barrier);
    for (int i = 0; i < GET_OPS_MT; i++) {
        int64_t key = (int64_t)(xorshift64(&rng) % NROWS) + 1;
        int64_t rc = strata_get(0, key, &k1, &k2, NULL, 0, NULL);
        CHECK(rc == 0);
        sum += k1 + k2;
    }
    w->checksum = sum;
    return NULL;
}

static void *sqlite_get_worker(void *arg) {
    WorkerArg *w = (WorkerArg *)arg;
    sqlite3_stmt *stmt = w->stmt;
    uint64_t rng = 0x9e3779b97f4a7c15ULL ^ (uint64_t)(w->tid + 1) * 0xbf58476d1ce4e5b9ULL;
    int64_t sum = 0;
    barrier_wait_checked(w->barrier);
    for (int i = 0; i < GET_OPS_MT; i++) {
        int64_t key = (int64_t)(xorshift64(&rng) % NROWS) + 1;
        CHECK(sqlite3_reset(stmt) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(stmt, 1, key) == SQLITE_OK);
        CHECK(sqlite3_step(stmt) == SQLITE_ROW);
        sum += sqlite3_column_int64(stmt, 0) + sqlite3_column_int64(stmt, 1);
    }
    w->checksum = sum;
    return NULL;
}

static void *strata_put_worker(void *arg) {
    WorkerArg *w = (WorkerArg *)arg;
    int64_t base = (int64_t)w->tid * (NROWS / NTHREADS) + 1;
    int64_t span = NROWS / NTHREADS;
    barrier_wait_checked(w->barrier);
    for (int i = 0; i < PUT_MT_N; i++) {
        int64_t key = base + (i % span);
        CHECK(strata_put(0, key, i + 1, i * 3, NULL, 0) == 0);
    }
    return NULL;
}

static void *sqlite_put_worker(void *arg) {
    WorkerArg *w = (WorkerArg *)arg;
    sqlite3_stmt *stmt = w->stmt;
    int64_t base = (int64_t)w->tid * (NROWS / NTHREADS) + 1;
    int64_t span = NROWS / NTHREADS;
    barrier_wait_checked(w->barrier);
    for (int i = 0; i < PUT_MT_N; i++) {
        int64_t key = base + (i % span);
        int rc;
        do {
            sqlite3_reset(stmt);
            CHECK(sqlite3_bind_int64(stmt, 1, key) == SQLITE_OK);
            CHECK(sqlite3_bind_int64(stmt, 2, i + 1) == SQLITE_OK);
            CHECK(sqlite3_bind_int64(stmt, 3, i * 3) == SQLITE_OK);
            rc = sqlite3_step(stmt);
        } while (rc == SQLITE_BUSY || rc == SQLITE_LOCKED);
        CHECK(rc == SQLITE_DONE);
    }
    return NULL;
}

static void print_row(const char *label, double st_ops, double sq_ops) {
    printf("%-46s | %12.0f ops/s | %12.0f ops/s | %6.1fx\n",
           label, st_ops, sq_ops, st_ops / sq_ops);
}

int main(void) {
    const char *dir = "build/bench_sqlite";
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s && mkdir -p %s", dir, dir);
    CHECK(system(cmd) == 0);

    const char *st_path = "build/bench_sqlite/strata.img";
    const char *sq_path = "build/bench_sqlite/sqlite.db";

    printf("libstrata.a vs SQLite %s (in-process C, -O2, NVMe btrfs, %d rows)\n",
           sqlite3_libversion(), NROWS);
    printf("SQLite config: WAL, cache_size=64MB, mmap_size=256MB, prepared statements\n\n");
    printf("%-46s | %18s | %18s | %7s\n", "Workload", "libstrata.a", "SQLite 3.51", "Speedup");
    printf("-----------------------------------------------+--------------------+--------------------+--------\n");

    /* 1. Bulk load 30,000 rows (matched durability: sync_io=0 vs PRAGMA synchronous=OFF) */
    strata_row_t *bulk = (strata_row_t *)malloc((size_t)NROWS * sizeof(strata_row_t));
    CHECK(bulk != NULL);
    for (int64_t i = 0; i < NROWS; i++) {
        bulk[i].key = i + 1;
        bulk[i].k1  = (i + 1) * 10;
        bulk[i].k2  = (i + 1) * 100;
    }
    CHECK(strata_open(st_path, 0) == 0);
    double t0 = now_sec();
    CHECK(strata_put_batch(0, bulk, NROWS) == 0);
    CHECK(strata_checkpoint() == 0);
    double st_load = NROWS / (now_sec() - t0);
    free(bulk);

    sqlite3 *sq = open_sqlite(sq_path, "OFF");
    sql_exec(sq, "CREATE TABLE rows (id INTEGER PRIMARY KEY, k1 INTEGER NOT NULL, k2 INTEGER NOT NULL) WITHOUT ROWID;");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(sq, "INSERT OR REPLACE INTO rows(id, k1, k2) VALUES(?, ?, ?);", -1, &ins, NULL) == SQLITE_OK);
    t0 = now_sec();
    sql_exec(sq, "BEGIN;");
    for (int64_t i = 1; i <= NROWS; i++) {
        CHECK(sqlite3_reset(ins) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 1, i) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 2, i * 10) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 3, i * 100) == SQLITE_OK);
        CHECK(sqlite3_step(ins) == SQLITE_DONE);
    }
    sql_exec(sq, "COMMIT;");
    double sq_load = NROWS / (now_sec() - t0);
    print_row("Bulk load (30k rows, WAL+ckpt / 1 TX, OFF)", st_load, sq_load);

    /* 2. 1-thread random point GET (1,000,000 ops) */
    uint64_t rng = 0x123456789abcdef0ULL;
    int64_t k1 = 0, k2 = 0, sum_st = 0, sum_sq = 0;
    t0 = now_sec();
    for (int i = 0; i < GET_OPS_1T; i++) {
        int64_t key = (int64_t)(xorshift64(&rng) % NROWS) + 1;
        CHECK(strata_get(0, key, &k1, &k2, NULL, 0, NULL) == 0);
        sum_st += k1 + k2;
    }
    double st_get1 = GET_OPS_1T / (now_sec() - t0);

    sqlite3_stmt *sel = NULL;
    CHECK(sqlite3_prepare_v2(sq, "SELECT k1, k2 FROM rows WHERE id = ?;", -1, &sel, NULL) == SQLITE_OK);
    rng = 0x123456789abcdef0ULL;
    t0 = now_sec();
    for (int i = 0; i < GET_OPS_1T; i++) {
        int64_t key = (int64_t)(xorshift64(&rng) % NROWS) + 1;
        CHECK(sqlite3_reset(sel) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(sel, 1, key) == SQLITE_OK);
        CHECK(sqlite3_step(sel) == SQLITE_ROW);
        sum_sq += sqlite3_column_int64(sel, 0) + sqlite3_column_int64(sel, 1);
    }
    double sq_get1 = GET_OPS_1T / (now_sec() - t0);
    CHECK(sqlite3_reset(sel) == SQLITE_OK);
    CHECK(sum_st == sum_sq);
    print_row("1-thread random GET (1M ops)", st_get1, sq_get1);

    /* 3. 8-thread concurrent random point GET (8M ops) */
    pthread_t th[NTHREADS];
    WorkerArg args[NTHREADS];
    pthread_barrier_t barrier;
    CHECK(pthread_barrier_init(&barrier, NULL, NTHREADS + 1) == 0);
    for (int t = 0; t < NTHREADS; t++) {
        args[t].tid = t;
        args[t].db = NULL;
        args[t].stmt = NULL;
        args[t].barrier = &barrier;
        args[t].checksum = 0;
        CHECK(pthread_create(&th[t], NULL, strata_get_worker, &args[t]) == 0);
    }
    barrier_wait_checked(&barrier);
    t0 = now_sec();
    int64_t mt_st = 0;
    for (int t = 0; t < NTHREADS; t++) {
        CHECK(pthread_join(th[t], NULL) == 0);
        mt_st += args[t].checksum;
    }
    double st_get8 = ((double)NTHREADS * GET_OPS_MT) / (now_sec() - t0);

    for (int t = 0; t < NTHREADS; t++) {
        args[t].tid = t;
        args[t].db = open_sqlite(sq_path, "OFF");
        args[t].stmt = NULL;
        CHECK(sqlite3_prepare_v2(args[t].db, "SELECT k1, k2 FROM rows WHERE id = ?;", -1, &args[t].stmt, NULL) == SQLITE_OK);
        args[t].barrier = &barrier;
        args[t].checksum = 0;
        CHECK(pthread_create(&th[t], NULL, sqlite_get_worker, &args[t]) == 0);
    }
    barrier_wait_checked(&barrier);
    t0 = now_sec();
    int64_t mt_sq = 0;
    for (int t = 0; t < NTHREADS; t++) {
        CHECK(pthread_join(th[t], NULL) == 0);
        mt_sq += args[t].checksum;
        CHECK(sqlite3_finalize(args[t].stmt) == SQLITE_OK);
        CHECK(sqlite3_close(args[t].db) == SQLITE_OK);
    }
    double sq_get8 = ((double)NTHREADS * GET_OPS_MT) / (now_sec() - t0);
    CHECK(mt_st == mt_sq);
    print_row("8-thread concurrent GET (8M ops)", st_get8, sq_get8);

    /* 4. 1-thread async PUT (100,000 updates, no fsync) */
    rng = 0xfedcba9876543210ULL;
    t0 = now_sec();
    for (int i = 0; i < PUT_ASYNC_N; i++) {
        int64_t key = (int64_t)(xorshift64(&rng) % NROWS) + 1;
        CHECK(strata_put(0, key, i + 1, i * 2, NULL, 0) == 0);
    }
    double st_put_async = PUT_ASYNC_N / (now_sec() - t0);

    sql_exec(sq, "PRAGMA synchronous = OFF;");
    rng = 0xfedcba9876543210ULL;
    t0 = now_sec();
    for (int i = 0; i < PUT_ASYNC_N; i++) {
        int64_t key = (int64_t)(xorshift64(&rng) % NROWS) + 1;
        CHECK(sqlite3_reset(ins) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 1, key) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 2, i + 1) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 3, i * 2) == SQLITE_OK);
        CHECK(sqlite3_step(ins) == SQLITE_DONE);
    }
    double sq_put_async = PUT_ASYNC_N / (now_sec() - t0);
    print_row("1-thread async PUT (100k ops, sync=OFF)", st_put_async, sq_put_async);

    /* 5. 8-thread concurrent async PUT (200,000 updates, disjoint keys) */
    for (int t = 0; t < NTHREADS; t++) {
        args[t].tid = t;
        args[t].db = NULL;
        args[t].stmt = NULL;
        args[t].barrier = &barrier;
        CHECK(pthread_create(&th[t], NULL, strata_put_worker, &args[t]) == 0);
    }
    barrier_wait_checked(&barrier);
    t0 = now_sec();
    for (int t = 0; t < NTHREADS; t++) CHECK(pthread_join(th[t], NULL) == 0);
    double st_put8 = ((double)NTHREADS * PUT_MT_N) / (now_sec() - t0);

    for (int t = 0; t < NTHREADS; t++) {
        args[t].tid = t;
        args[t].db = open_sqlite(sq_path, "OFF");
        args[t].stmt = NULL;
        CHECK(sqlite3_prepare_v2(args[t].db, "INSERT OR REPLACE INTO rows(id, k1, k2) VALUES(?, ?, ?);", -1, &args[t].stmt, NULL) == SQLITE_OK);
        args[t].barrier = &barrier;
        CHECK(pthread_create(&th[t], NULL, sqlite_put_worker, &args[t]) == 0);
    }
    barrier_wait_checked(&barrier);
    t0 = now_sec();
    for (int t = 0; t < NTHREADS; t++) {
        CHECK(pthread_join(th[t], NULL) == 0);
        CHECK(sqlite3_finalize(args[t].stmt) == SQLITE_OK);
        CHECK(sqlite3_close(args[t].db) == SQLITE_OK);
    }
    double sq_put8 = ((double)NTHREADS * PUT_MT_N) / (now_sec() - t0);
    CHECK(pthread_barrier_destroy(&barrier) == 0);
    print_row("8-thread async PUT (200k ops, disjoint keys)", st_put8, sq_put8);

    /* Reopen Strata with sync_io = 1 (durable fdatasync per write) */
    CHECK(strata_close() == 0);
    CHECK(strata_open(st_path, 1) == 0);

    /* 6a. 1-thread durable PUT (every op fsynced: sync_io=1 vs WAL synchronous=FULL) */
    rng = 0x1111222233334444ULL;
    t0 = now_sec();
    for (int i = 0; i < PUT_SYNC_N; i++) {
        int64_t key = (int64_t)(xorshift64(&rng) % NROWS) + 1;
        CHECK(strata_put(0, key, i + 10, i * 5, NULL, 0) == 0);
    }
    double st_put_sync = PUT_SYNC_N / (now_sec() - t0);

    sql_exec(sq, "PRAGMA synchronous = FULL;");
    rng = 0x1111222233334444ULL;
    t0 = now_sec();
    for (int i = 0; i < PUT_SYNC_N; i++) {
        int64_t key = (int64_t)(xorshift64(&rng) % NROWS) + 1;
        CHECK(sqlite3_reset(ins) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 1, key) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 2, i + 10) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 3, i * 5) == SQLITE_OK);
        CHECK(sqlite3_step(ins) == SQLITE_DONE);
    }
    double sq_put_full = PUT_SYNC_N / (now_sec() - t0);
    print_row("1-thread durable PUT (500 ops, fdatasync/FULL)", st_put_sync, sq_put_full);

    /* 6b. Compare Strata durable (fdatasync) vs SQLite WAL synchronous=NORMAL (relaxed) */
    sql_exec(sq, "PRAGMA synchronous = NORMAL;");
    rng = 0x1111222233334444ULL;
    t0 = now_sec();
    for (int i = 0; i < PUT_SYNC_N; i++) {
        int64_t key = (int64_t)(xorshift64(&rng) % NROWS) + 1;
        CHECK(sqlite3_reset(ins) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 1, key) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 2, i + 10) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 3, i * 5) == SQLITE_OK);
        CHECK(sqlite3_step(ins) == SQLITE_DONE);
    }
    double sq_put_norm = PUT_SYNC_N / (now_sec() - t0);
    print_row("1-thread PUT (Strata fdatasync vs WAL NORMAL)", st_put_sync, sq_put_norm);

    /* 7. 1-thread durable SERIALIZABLE read-modify-write TX (300 txns) */
    rng = 0x5555666677778888ULL;
    t0 = now_sec();
    for (int i = 0; i < TX_SYNC_N; i++) {
        int64_t key = (int64_t)(xorshift64(&rng) % NROWS) + 1;
        int64_t tx = strata_tx_begin();
        CHECK(tx > 0);
        CHECK(strata_tx_read(tx, 0, key, &k1, &k2) == 0);
        CHECK(strata_tx_write(tx, 0, key, k1 + 1, k2 + 1) == 0);
        CHECK(strata_tx_commit(tx) == 0);
    }
    double st_tx_sync = TX_SYNC_N / (now_sec() - t0);

    sql_exec(sq, "PRAGMA synchronous = FULL;");
    sqlite3_stmt *begin_stmt = NULL, *commit_stmt = NULL;
    CHECK(sqlite3_prepare_v2(sq, "BEGIN IMMEDIATE;", -1, &begin_stmt, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(sq, "COMMIT;", -1, &commit_stmt, NULL) == SQLITE_OK);
    rng = 0x5555666677778888ULL;
    t0 = now_sec();
    for (int i = 0; i < TX_SYNC_N; i++) {
        int64_t key = (int64_t)(xorshift64(&rng) % NROWS) + 1;
        CHECK(sqlite3_reset(begin_stmt) == SQLITE_OK);
        CHECK(sqlite3_step(begin_stmt) == SQLITE_DONE);
        CHECK(sqlite3_reset(sel) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(sel, 1, key) == SQLITE_OK);
        CHECK(sqlite3_step(sel) == SQLITE_ROW);
        int64_t v1 = sqlite3_column_int64(sel, 0);
        int64_t v2 = sqlite3_column_int64(sel, 1);
        CHECK(sqlite3_reset(sel) == SQLITE_OK);
        CHECK(sqlite3_reset(ins) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 1, key) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 2, v1 + 1) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(ins, 3, v2 + 1) == SQLITE_OK);
        CHECK(sqlite3_step(ins) == SQLITE_DONE);
        CHECK(sqlite3_reset(commit_stmt) == SQLITE_OK);
        CHECK(sqlite3_step(commit_stmt) == SQLITE_DONE);
    }
    double sq_tx_sync = TX_SYNC_N / (now_sec() - t0);
    print_row("1-thread durable SERIALIZABLE TX (300 txns)", st_tx_sync, sq_tx_sync);

    CHECK(sqlite3_finalize(begin_stmt) == SQLITE_OK);
    CHECK(sqlite3_finalize(commit_stmt) == SQLITE_OK);
    CHECK(sqlite3_finalize(sel) == SQLITE_OK);
    CHECK(sqlite3_finalize(ins) == SQLITE_OK);
    CHECK(sqlite3_close(sq) == SQLITE_OK);
    CHECK(strata_close() == 0);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    CHECK(system(cmd) == 0);
    return 0;
}
