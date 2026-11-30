/*
 * Adversarial Breaker Test Suite for Strata (libstrata.a)
 *
 * Explicitly tries to BREAK the database on edge cases, interactions between
 * subsystems, fuzz inputs, lock ordering, and close/reopen races:
 *   1. Auto-index + UNIQUE + expired-but-uncollected TTL rows
 *   2. Auto-index + ON DELETE CASCADE (does cascade purge child entries from auto-index?)
 *   3. Auto-index + INT64_MIN / INT64_MAX boundary predicates (GT MAX, LT MIN, EQ MIN/MAX)
 *   4. Auto-index + key == 0 (lowest valid key) with after_key = -1 vs 0
 *   5. GROUP BY i64 overflow detection (-409, no silent wrap)
 *   6. Plan IR fuzzer: 5,000 mutated / truncated / deeply-nested binary plans (no crash/OOB)
 *   7. Multi-threaded close() race: 8 threads hammering CRUD + queries while main closes/reopens
 *   8. Auto-index + SSI MVCC commit updating a row that has a blob & FTS entry
 *   9. Auto-index + PATCH_ADD overflow (409) must NOT corrupt the auto-index
 *  10. Reopen different DB path in same process: no stale auto-indexes / views / constraints leak
 */
#include <assert.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "strata.h"

static int g_failures = 0;

#define BUG(fmt, ...) do { \
    fprintf(stderr, "  [BUG FOUND!] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    g_failures++; \
} while (0)

#define EXPECT_OK(cond, fmt, ...) do { \
    if (!(cond)) BUG(fmt, ##__VA_ARGS__); \
} while (0)

static inline uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    *s = x;
    return x;
}

/* Attack 1: Auto-index + UNIQUE + expired (uncollected) TTL row */
static void attack1_auto_idx_unique_ttl(void) {
    printf("[Attack 1] Auto-index + UNIQUE + expired-but-uncollected TTL...\n");
    int64_t db = strata_create_db("atk1");
    EXPECT_OK(db > 0, "create_db failed");
    EXPECT_OK(strata_add_constraint(db, STRATA_CONS_UNIQUE, 1, 0, 0) == 0, "add UNIQUE failed");

    /* Seed 10 rows and build auto-index on k1 */
    for (int64_t i = 1; i <= 10; i++) {
        EXPECT_OK(strata_put(db, i, i * 10, i, NULL, 0) == 0, "seed put failed");
    }
    strata_row_t out[32];
    for (int r = 0; r < 5; r++) {
        EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, 10, -1, 0, 0, -1, out, 32) == 1, "seed query failed");
    }
    EXPECT_OK(strata_auto_index_count(db) == 1, "expected auto-index on k1");

    /* Put key 100 with k1=999 and 40ms TTL, wait 80ms WITHOUT calling strata_get(100) */
    EXPECT_OK(strata_put(db, 100, 999, 1, NULL, 0) == 0, "put ttl row failed");
    EXPECT_OK(strata_set_ttl(db, 100, 40) == 0, "set_ttl failed");
    usleep(80000);

    /* Now insert key 101 with k1=999: expired row 100 must NOT block UNIQUE! */
    int64_t rc = strata_put(db, 101, 999, 2, NULL, 0);
    EXPECT_OK(rc == 0, "expired TTL row in auto-index falsely blocked UNIQUE insert (rc=%lld)", (long long)rc);

    /* Query k1=999 via auto-index: must return ONLY key 101! */
    int64_t n = strata_query(db, 1, STRATA_FLT_EQ, 999, -1, 0, 0, -1, out, 32);
    EXPECT_OK(n == 1 && out[0].key == 101, "query k1=999 returned n=%lld (key0=%lld), expected only key 101",
              (long long)n, n > 0 ? (long long)out[0].key : -1LL);
}

/* Attack 2: Auto-index + ON DELETE CASCADE */
static void attack2_auto_idx_fk_cascade(void) {
    printf("[Attack 2] Auto-index + ON DELETE CASCADE coherency...\n");
    int64_t db = strata_create_db("atk2");
    EXPECT_OK(db > 0, "create_db failed");
    EXPECT_OK(strata_add_constraint(db, STRATA_CONS_FK, 2, 0, STRATA_FK_CASCADE) == 0, "add FK failed");

    /* Parent 1 -> children 2, 3 -> grandchildren 4, 5 (all with k1 = 777) */
    EXPECT_OK(strata_put(db, 1, 777, 0, NULL, 0) == 0, "put parent");
    EXPECT_OK(strata_put(db, 2, 777, 1, NULL, 0) == 0, "put child 2");
    EXPECT_OK(strata_put(db, 3, 777, 1, NULL, 0) == 0, "put child 3");
    EXPECT_OK(strata_put(db, 4, 777, 2, NULL, 0) == 0, "put grandchild 4");
    EXPECT_OK(strata_put(db, 5, 777, 3, NULL, 0) == 0, "put grandchild 5");

    /* Build auto-index on k1 and k2 */
    strata_row_t out[16];
    for (int r = 0; r < 5; r++) {
        EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, 777, -1, 0, 0, -1, out, 16) == 5, "pre-cascade k1");
        EXPECT_OK(strata_query(db, 2, STRATA_FLT_EQ, 1, -1, 0, 0, -1, out, 16) == 2, "pre-cascade k2");
    }
    EXPECT_OK(strata_auto_index_count(db) == 2, "expected 2 auto-indexes");

    /* Delete parent 1 -> must cascade-delete 2, 3, 4, 5 AND purge ALL from both auto-indexes! */
    EXPECT_OK(strata_delete(db, 1) == 0, "delete parent failed");
    int64_t n1 = strata_query(db, 1, STRATA_FLT_EQ, 777, -1, 0, 0, -1, out, 16);
    int64_t n2 = strata_query(db, 2, STRATA_FLT_GE, 0, -1, 0, 0, -1, out, 16);
    EXPECT_OK(n1 == 0, "CASCADE left %lld ghost rows in k1 auto-index!", (long long)n1);
    EXPECT_OK(n2 == 0, "CASCADE left %lld ghost rows in k2 auto-index!", (long long)n2);
}

/* Attack 3: INT64_MIN / INT64_MAX boundary predicates with active auto-index */
static void attack3_int64_boundaries(void) {
    printf("[Attack 3] Auto-index + INT64_MIN / INT64_MAX boundary predicates...\n");
    int64_t db = strata_create_db("atk3");
    EXPECT_OK(db > 0, "create_db failed");

    EXPECT_OK(strata_put(db, 1, 0,         INT64_MIN, NULL, 0) == 0, "put MIN");
    EXPECT_OK(strata_put(db, 2, 1,         INT64_MIN + 1, NULL, 0) == 0, "put MIN+1");
    EXPECT_OK(strata_put(db, 3, INT64_MAX, INT64_MAX, NULL, 0) == 0, "put MAX");
    EXPECT_OK(strata_put(db, 4, INT64_MAX - 1, INT64_MAX - 1, NULL, 0) == 0, "put MAX-1");

    strata_row_t out[16];
    for (int r = 0; r < 5; r++) {
        EXPECT_OK(strata_query(db, 2, STRATA_FLT_EQ, INT64_MIN, -1, 0, 0, -1, out, 16) == 1, "EQ INT64_MIN");
        EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, INT64_MAX, -1, 0, 0, -1, out, 16) == 1, "EQ INT64_MAX");
    }
    EXPECT_OK(strata_auto_index_count(db) == 2, "expected 2 auto-indexes");

    EXPECT_OK(strata_query(db, 2, STRATA_FLT_LT, INT64_MIN, -1, 0, 0, -1, out, 16) == 0, "LT INT64_MIN must be 0");
    EXPECT_OK(strata_query(db, 2, STRATA_FLT_GT, INT64_MAX, -1, 0, 0, -1, out, 16) == 0, "GT INT64_MAX must be 0");
    EXPECT_OK(strata_query(db, 2, STRATA_FLT_LE, INT64_MIN, -1, 0, 0, -1, out, 16) == 1 && out[0].key == 1, "LE INT64_MIN");
    EXPECT_OK(strata_query(db, 2, STRATA_FLT_GE, INT64_MAX, -1, 0, 0, -1, out, 16) == 1 && out[0].key == 3, "GE INT64_MAX");
    EXPECT_OK(strata_query(db, 2, STRATA_FLT_GT, INT64_MIN, -1, 0, 0, -1, out, 16) == 3, "GT INT64_MIN must be 3");
    EXPECT_OK(strata_query(db, 2, STRATA_FLT_LT, INT64_MAX, -1, 0, 0, -1, out, 16) == 3, "LT INT64_MAX must be 3");
}

/* Attack 4: key == 0 with after_key == -1 vs 0 */
static void attack4_key_zero_cursor(void) {
    printf("[Attack 4] key == 0 cursor pagination (after_key=-1 vs 0) + auto-index...\n");
    int64_t db = strata_create_db("atk4");
    EXPECT_OK(db > 0, "create_db failed");

    EXPECT_OK(strata_put(db, 0, 55, 100, NULL, 0) == 0, "put key 0");
    EXPECT_OK(strata_put(db, 1, 55, 200, NULL, 0) == 0, "put key 1");
    EXPECT_OK(strata_put(db, 2, 55, 300, NULL, 0) == 0, "put key 2");

    strata_row_t out[8];
    for (int r = 0; r < 5; r++) {
        int64_t n = strata_query(db, 1, STRATA_FLT_EQ, 55, -1, 0, 0, -1, out, 8);
        EXPECT_OK(n == 3 && out[0].key == 0 && out[1].key == 1 && out[2].key == 2,
                  "after_key=-1 missed key 0 (n=%lld, first=%lld)", (long long)n, n > 0 ? (long long)out[0].key : -1LL);
    }
    EXPECT_OK(strata_auto_index_count(db) == 1, "expected auto-index");
    int64_t n_after0 = strata_query(db, 1, STRATA_FLT_EQ, 55, -1, 0, 0, 0, out, 8);
    EXPECT_OK(n_after0 == 2 && out[0].key == 1 && out[1].key == 2,
              "after_key=0 wrong (n=%lld)", (long long)n_after0);
}

/* Attack 5: GROUP BY i64 overflow detection */
static void attack5_group_by_overflow(void) {
    printf("[Attack 5] GROUP BY SUM(k2) signed 64-bit overflow detection...\n");
    int64_t db = strata_create_db("atk5");
    EXPECT_OK(db > 0, "create_db failed");
    EXPECT_OK(strata_put(db, 1, 1, INT64_MAX - 10, NULL, 0) == 0, "put 1");
    EXPECT_OK(strata_put(db, 2, 1, 100,            NULL, 0) == 0, "put 2");
    strata_row_t out[8];
    int64_t rc = strata_group_by(db, 0, STRATA_FLT_NONE, 0, 1, 2, out, 8);
    EXPECT_OK(rc == -409, "GROUP BY overflow returned %lld instead of -409", (long long)rc);
}

/* Attack 6: Plan IR binary fuzzer (5,000 random/mutated plans) */
static void attack6_plan_ir_fuzzer(void) {
    printf("[Attack 6] Plan IR binary fuzzer (5,000 random/mutated plans)...\n");
    int64_t db = strata_create_db("atk6");
    EXPECT_OK(db > 0, "create_db failed");
    for (int64_t i = 1; i <= 20; i++) {
        EXPECT_OK(strata_put(db, i, i % 5, i * 3, NULL, 0) == 0, "seed");
    }
    uint64_t rng = 0xf00dbabe12349999ULL;
    uint8_t buf[256];
    strata_row_t out[64];
    int valid_cnt = 0, err_cnt = 0;
    for (int it = 0; it < 5000; it++) {
        int len = (int)(xorshift64(&rng) % 128);
        for (int b = 0; b < len; b++) buf[b] = (uint8_t)(xorshift64(&rng) & 0xFF);
        /* Bias some inputs toward plausible stage/expr bytes */
        if ((it % 3) == 0 && len > 2) {
            buf[0] = (uint8_t)((xorshift64(&rng) % 6) + 1);
            buf[1] = (uint8_t)((xorshift64(&rng) % 8) + 1);
        }
        int64_t rc = strata_eval_plan(db, buf, len, out, 64);
        if (rc >= 0) valid_cnt++;
        else {
            EXPECT_OK(rc == -400 || rc == -409 || rc == -503,
                      "unexpected fuzz return code %lld", (long long)rc);
            err_cnt++;
        }
    }
    printf("  (fuzz: %d valid, %d cleanly rejected, 0 crashes)\n", valid_cnt, err_cnt);
}

/* Attack 7: PATCH_ADD overflow (409) must NOT corrupt active auto-index */
static void attack7_patch_overflow_index(void) {
    printf("[Attack 7] PATCH_ADD overflow (409) must leave auto-index intact...\n");
    int64_t db = strata_create_db("atk7");
    EXPECT_OK(db > 0, "create_db failed");
    EXPECT_OK(strata_put(db, 1, INT64_MAX - 5, INT64_MIN + 5, NULL, 0) == 0, "put");
    strata_row_t out[8];
    for (int r = 0; r < 5; r++) {
        EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, INT64_MAX - 5, -1, 0, 0, -1, out, 8) == 1, "build k1");
        EXPECT_OK(strata_query(db, 2, STRATA_FLT_EQ, INT64_MIN + 5, -1, 0, 0, -1, out, 8) == 1, "build k2");
    }
    EXPECT_OK(strata_auto_index_count(db) == 2, "expected 2 auto-indexes");
    EXPECT_OK(strata_patch_add(db, 1, 1, 100) == 409, "k1 +overflow must be 409");
    EXPECT_OK(strata_patch_add(db, 1, 2, -100) == 409, "k2 -overflow must be 409");
    EXPECT_OK(strata_patch_add(db, 1, 1, -(INT64_MAX)) == 409, "k1 negative result must be 409");
    EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, INT64_MAX - 5, -1, 0, 0, -1, out, 8) == 1, "k1 index corrupted!");
    EXPECT_OK(strata_query(db, 2, STRATA_FLT_EQ, INT64_MIN + 5, -1, 0, 0, -1, out, 8) == 1, "k2 index corrupted!");
}

/* Attack 8: SSI MVCC commit updating a row that has a blob + FTS entry */
static void attack8_mvcc_preserves_blob_fts(void) {
    printf("[Attack 8] SSI MVCC update on row with blob + FTS + auto-index...\n");
    int64_t db = strata_create_db("atk8");
    EXPECT_OK(db > 0, "create_db failed");
    const char *txt = "quantum entanglement photon";
    EXPECT_OK(strata_put(db, 10, 1, 2, txt, (int64_t)strlen(txt)) == 0, "put blob");

    int64_t tx = strata_tx_begin();
    EXPECT_OK(tx > 0, "tx_begin");
    int64_t k1 = 0, k2 = 0;
    EXPECT_OK(strata_tx_read(tx, db, 10, &k1, &k2) == 0 && k1 == 1 && k2 == 2, "tx_read");
    EXPECT_OK(strata_tx_write(tx, db, 10, 99, 88) == 0, "tx_write");
    EXPECT_OK(strata_tx_commit(tx) == 0, "tx_commit");

    char buf[64] = {0};
    int64_t blen = 0;
    EXPECT_OK(strata_get(db, 10, &k1, &k2, buf, sizeof(buf) - 1, &blen) == 0, "get after tx");
    EXPECT_OK(k1 == 99 && k2 == 88, "tx values wrong: (%lld,%lld)", (long long)k1, (long long)k2);
    EXPECT_OK(blen == (int64_t)strlen(txt) && strcmp(buf, txt) == 0,
              "MVCC commit clobbered row blob! blen=%lld", (long long)blen);
    int64_t hits[8];
    EXPECT_OK(strata_fts_search(db, "quantum photon", 14, hits, 8) == 1 && hits[0] == 10,
              "MVCC commit broke FTS for row 10!");
}

/* Attack 9: Concurrent strata_close() race with 8 active threads */
static _Atomic int race_stop = 0;
static int64_t g_race_db = 0;

static void *close_race_worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    uint64_t rng = 0x42424242ULL ^ ((uint64_t)(tid + 1) * 0x9e3779b97f4a7c15ULL);
    strata_row_t out[64];
    while (!atomic_load(&race_stop)) {
        int64_t k = (int64_t)(xorshift64(&rng) % 200) + 1;
        int64_t rc;
        if (tid & 1) {
            rc = strata_put(g_race_db, k, k % 10, k, NULL, 0);
            if (rc != 0 && rc != 503 && rc != 404) BUG("close-race put rc=%lld", (long long)rc);
        } else {
            rc = strata_query(g_race_db, 1, STRATA_FLT_EQ, k % 10, -1, 0, 10, -1, out, 64);
            if (rc < 0 && rc != -503 && rc != -404) BUG("close-race query rc=%lld", (long long)rc);
        }
    }
    return NULL;
}

static void attack9_close_reopen_race(const char *path1, const char *path2) {
    printf("[Attack 9 & 10] Multi-thread close() race + different-DB reopen isolation...\n");
    g_race_db = strata_create_db("race_db");
    EXPECT_OK(g_race_db > 0, "create race_db");
    for (int64_t i = 1; i <= 50; i++) strata_put(g_race_db, i, i % 10, i, NULL, 0);
    EXPECT_OK(strata_define_view(g_race_db, "leak_view", 1, STRATA_FLT_EQ, 3) > 0, "define leak_view");

    pthread_t th[8];
    atomic_store(&race_stop, 0);
    for (int i = 0; i < 8; i++) pthread_create(&th[i], NULL, close_race_worker, (void *)(intptr_t)i);
    usleep(150000);
    /* Close while all 8 threads are actively hammering puts & indexed queries! */
    EXPECT_OK(strata_close() == 0, "concurrent strata_close failed");
    usleep(50000);
    /* Open a COMPLETELY DIFFERENT database file in the same process! */
    EXPECT_OK(strata_open(path2, 0) == 0, "open path2 failed");
    usleep(50000);
    atomic_store(&race_stop, 1);
    for (int i = 0; i < 8; i++) pthread_join(th[i], NULL);

    /* Verify path2 has ZERO leaked DBs, views, constraints, or auto-indexes from path1! */
    EXPECT_OK(strata_use_db("race_db") == -1, "DB 'race_db' leaked from path1 into path2!");
    EXPECT_OK(strata_use_db("atk1") == -1, "DB 'atk1' leaked from path1 into path2!");
    EXPECT_OK(strata_auto_index_count(0) == 0, "auto-index leaked into path2!");
    strata_row_t out[16];
    EXPECT_OK(strata_read_view(0, "leak_view", -1, out, 16) == -404, "view leaked from path1 into path2!");
    EXPECT_OK(strata_count() == 0, "rows leaked into fresh path2 (count=%lld)!", (long long)strata_count());

    (void)path1;
}

/* Attack 11: View defined on DB 0 + auto-index scan stats must NOT leak across close/reopen */
static void attack11_db0_view_and_stats_leak(const char *path_a, const char *path_b) {
    printf("[Attack 11] DB 0 view & auto-index scan-stats leak across close -> open(other DB)...\n");
    EXPECT_OK(strata_close() == 0, "close before atk11");
    EXPECT_OK(strata_open(path_a, 0) == 0, "open path_a");
    EXPECT_OK(strata_put(0, 1, 10, 20, NULL, 0) == 0, "put db0");
    EXPECT_OK(strata_define_view(0, "db0_ghost_view", 1, STRATA_FLT_EQ, 10) > 0, "define db0 view");
    strata_row_t out[8];
    /* Do 2 scans on (db=0, col=1) — 1 shy of threshold 3 */
    EXPECT_OK(strata_query(0, 1, STRATA_FLT_EQ, 10, -1, 0, 0, -1, out, 8) == 1, "scan 1");
    EXPECT_OK(strata_query(0, 1, STRATA_FLT_EQ, 10, -1, 0, 0, -1, out, 8) == 1, "scan 2");
    EXPECT_OK(strata_auto_index_count(0) == 0, "should not have built yet after 2 scans");

    EXPECT_OK(strata_close() == 0, "close path_a");
    EXPECT_OK(strata_open(path_b, 0) == 0, "open path_b");

    /* 1. db0_ghost_view must NOT exist in path_b! */
    int64_t vr = strata_read_view(0, "db0_ghost_view", -1, out, 8);
    EXPECT_OK(vr == -404, "DB 0 view 'db0_ghost_view' LEAKED across close/open (rc=%lld)!", (long long)vr);

    /* 2. A single scan in fresh path_b must NOT trigger auto-index from path_a's 2 scans! */
    EXPECT_OK(strata_put(0, 1, 10, 20, NULL, 0) == 0, "put db0 in path_b");
    EXPECT_OK(strata_query(0, 1, STRATA_FLT_EQ, 10, -1, 0, 0, -1, out, 8) == 1, "scan 1 in path_b");
    EXPECT_OK(strata_auto_index_count(0) == 0,
              "auto-index scan stats LEAKED across close/open (built on 1st scan in fresh DB!)");
}

/* Attack 12: Duplicate keys in the SAME strata_put_batch with active auto-index */
static void attack12_batch_dup_keys_auto_idx(void) {
    printf("[Attack 12] Duplicate keys inside same strata_put_batch with active auto-index...\n");
    int64_t db = strata_create_db("atk12");
    EXPECT_OK(db > 0, "create atk12");
    EXPECT_OK(strata_put(db, 1, 10, 100, NULL, 0) == 0, "seed");
    strata_row_t out[16];
    for (int r = 0; r < 5; r++) {
        EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, 10, -1, 0, 0, -1, out, 16) == 1, "build k1");
    }
    EXPECT_OK(strata_auto_index_count(db) == 1, "expected auto-index");

    /* Batch writes key 1 THREE times with different k1 values (10 -> 20 -> 30 -> 40) */
    strata_row_t batch[4] = {
        {1, 20, 200},
        {1, 30, 300},
        {1, 40, 400},
        {2, 40, 500},
    };
    EXPECT_OK(strata_put_batch(db, batch, 4) == 0, "put_batch dup keys");
    EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, 10, -1, 0, 0, -1, out, 16) == 0, "stale k1=10 in index!");
    EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, 20, -1, 0, 0, -1, out, 16) == 0, "stale k1=20 in index!");
    EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, 30, -1, 0, 0, -1, out, 16) == 0, "stale k1=30 in index!");
    int64_t n40 = strata_query(db, 1, STRATA_FLT_EQ, 40, -1, 0, 0, -1, out, 16);
    EXPECT_OK(n40 == 2 && out[0].key == 1 && out[0].k2 == 400 && out[1].key == 2,
              "batch dup key auto-index wrong (n40=%lld)", (long long)n40);
}

/* Attack 13: Massive duplicate bucket (10,000 rows with IDENTICAL k1=42) + delete half */
static void attack13_huge_duplicate_bucket(void) {
    printf("[Attack 13] Massive duplicate bucket (10,000 rows with k1=42) + delete half...\n");
    int64_t db = strata_create_db("atk13");
    EXPECT_OK(db > 0, "create atk13");
    const int M = 10000;
    strata_row_t *rows = (strata_row_t *)malloc((size_t)M * sizeof(strata_row_t));
    strata_row_t *out  = (strata_row_t *)malloc((size_t)M * sizeof(strata_row_t));
    assert(rows && out);
    for (int i = 0; i < M; i++) rows[i] = (strata_row_t){i + 1, 42, i};
    EXPECT_OK(strata_put_batch(db, rows, M) == 0, "bulk put 10k");

    for (int r = 0; r < 4; r++) {
        EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, 42, -1, 0, 0, -1, out, M) == M, "build huge bucket");
    }
    EXPECT_OK(strata_auto_index_count(db) == 1, "expected auto-index on k1");

    /* Delete all even keys (5,000 deletes while auto-index is live — also tests eviction >2000!) */
    for (int i = 2; i <= M; i += 2) {
        EXPECT_OK(strata_delete(db, i) == 0, "delete even");
        /* Keep index hot every 500 deletes so it doesn't evict */
        if ((i % 1000) == 0) {
            int64_t cur = strata_query(db, 1, STRATA_FLT_EQ, 42, -1, 0, 10, -1, out, M);
            EXPECT_OK(cur == 10, "keep-hot query failed");
        }
    }
    EXPECT_OK(strata_auto_index_count(db) == 1, "index unexpectedly evicted despite keep-hot!");
    int64_t rem = strata_query(db, 1, STRATA_FLT_EQ, 42, -1, 0, 0, -1, out, M);
    EXPECT_OK(rem == M / 2, "huge bucket delete left %lld rows instead of %d", (long long)rem, M / 2);
    for (int i = 0; i < rem; i++) {
        if (out[i].key != (int64_t)(2 * i + 1)) {
            BUG("huge bucket row[%d] key=%lld expected=%d", i, (long long)out[i].key, 2 * i + 1);
            break;
        }
    }
    free(rows);
    free(out);
}

/* Attack 14: 65,535-byte blob + ADD UNIQUE + PATCH_ADD (413 frame limit edge case) */
static void attack14_max_blob_ruled_patch(void) {
    printf("[Attack 14] 65,535-byte blob + UNIQUE constraint + PATCH_ADD...\n");
    int64_t db = strata_create_db("atk14");
    EXPECT_OK(db > 0, "create atk14");
    char *big = (char *)malloc(65535);
    memset(big, 'A', 65535);
    EXPECT_OK(strata_put(db, 1, 10, 20, big, 65535) == 0, "put 65535-byte blob before UNIQUE");
    EXPECT_OK(strata_add_constraint(db, STRATA_CONS_UNIQUE, 1, 0, 0) == 0, "add UNIQUE over max blob");
    /* Now PATCH_ADD on key 1 (blob is NOT sent in the patch frame, only kept in place!) */
    int64_t rc = strata_patch_add(db, 1, 1, 5);
    EXPECT_OK(rc == 0, "PATCH_ADD on existing 65535-byte blob in UNIQUE DB failed with rc=%lld!", (long long)rc);
    int64_t k1 = 0, k2 = 0, blen = 0;
    EXPECT_OK(strata_get(db, 1, &k1, &k2, NULL, 0, &blen) == 0 && k1 == 15 && blen == 65535,
              "row/blob corrupted after ruled patch: k1=%lld blen=%lld", (long long)k1, (long long)blen);
    free(big);
}

/* Attack 15: Multi-key swap inside strata_put_batch under UNIQUE + active auto-index */
static void attack15_unique_swap_auto_idx(void) {
    printf("[Attack 15] UNIQUE value swap in strata_put_batch with active auto-index...\n");
    int64_t db = strata_create_db("atk15");
    EXPECT_OK(db > 0, "create atk15");
    EXPECT_OK(strata_add_constraint(db, STRATA_CONS_UNIQUE, 1, 0, 0) == 0, "add UNIQUE");
    EXPECT_OK(strata_put(db, 1, 100, 1, NULL, 0) == 0, "put 1");
    EXPECT_OK(strata_put(db, 2, 200, 2, NULL, 0) == 0, "put 2");

    strata_row_t out[8];
    for (int r = 0; r < 5; r++) {
        EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, 100, -1, 0, 0, -1, out, 8) == 1, "build k1");
    }
    EXPECT_OK(strata_auto_index_count(db) == 1, "expected auto-index");

    /* Swap k1 values of key 1 and key 2 in one batch! */
    strata_row_t swap[2] = { {1, 200, 1}, {2, 100, 2} };
    int64_t rc = strata_put_batch(db, swap, 2);
    EXPECT_OK(rc == 0, "UNIQUE swap batch failed with rc=%lld!", (long long)rc);
    EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, 200, -1, 0, 0, -1, out, 8) == 1 && out[0].key == 1,
              "swap broke k1=200 in auto-index!");
    EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, 100, -1, 0, 0, -1, out, 8) == 1 && out[0].key == 2,
              "swap broke k1=100 in auto-index!");
}

/* Attack 16: Cyclic FOREIGN KEY ON DELETE CASCADE (1 -> 2 -> 1 and self-ref 3 -> 3) */
static void attack16_cyclic_fk_cascade(void) {
    printf("[Attack 16] Cyclic FOREIGN KEY ON DELETE CASCADE (1 <-> 2, self-ref 3 -> 3)...\n");
    int64_t db = strata_create_db("atk16");
    EXPECT_OK(db > 0, "create atk16");
    EXPECT_OK(strata_add_constraint(db, STRATA_CONS_FK, 2, 0, STRATA_FK_CASCADE) == 0, "add FK CASCADE");

    /* Create 1 -> 0, then 2 -> 1, then update 1 -> 2 (cycle 1 <-> 2!) */
    EXPECT_OK(strata_put(db, 1, 10, 0, NULL, 0) == 0, "put 1");
    EXPECT_OK(strata_put(db, 2, 20, 1, NULL, 0) == 0, "put 2 -> 1");
    EXPECT_OK(strata_put(db, 1, 10, 2, NULL, 0) == 0, "update 1 -> 2 (cycle!)");

    /* Self-reference 3 -> 3 */
    int64_t self_rc = strata_put(db, 3, 30, 3, NULL, 0);
    printf("  (self-ref insert 3->3 returned %lld)\n", (long long)self_rc);

    /* Delete 1: must NOT infinite-loop or return 413; must delete both 1 and 2 cleanly! */
    int64_t del_rc = strata_delete(db, 1);
    EXPECT_OK(del_rc == 0, "cyclic FK CASCADE delete failed with rc=%lld!", (long long)del_rc);
    int64_t k1, k2;
    EXPECT_OK(strata_get(db, 1, &k1, &k2, NULL, 0, NULL) == 404, "key 1 survived cyclic cascade!");
    EXPECT_OK(strata_get(db, 2, &k1, &k2, NULL, 0, NULL) == 404, "key 2 survived cyclic cascade!");
}

/* Attack 17: 16 concurrent SSI TXs in embedded mode (tests per-owner TX cap of 8!) */
static void attack17_concurrent_tx_limit(void) {
    printf("[Attack 17] 16 simultaneous open SSI TXs in embedded mode...\n");
    int64_t txs[16];
    int opened = 0;
    for (int i = 0; i < 16; i++) {
        txs[i] = strata_tx_begin();
        if (txs[i] > 0) opened++;
    }
    for (int i = 0; i < 16; i++) {
        if (txs[i] > 0) strata_tx_abort(txs[i]);
    }
    EXPECT_OK(opened == 16,
              "embedded strata_tx_begin() capped at %d/16 concurrent TXs (all threads share owner=0, hitting 8-TX per-connection limit!)",
              opened);
}

/* Attack 18: 40-byte view name (> MAX_VIEW_NAME=32) error code consistency */
static void attack18_long_view_name(void) {
    printf("[Attack 18] 40-byte view name (> MAX_VIEW_NAME=32)...\n");
    const char *long_name = "this_view_name_is_forty_characters_long!";
    int64_t rc = strata_define_view(0, long_name, 1, STRATA_FLT_EQ, 1);
    EXPECT_OK(rc == -400, "40-byte view name returned %lld instead of -400 (limit mismatch 64 vs 32)", (long long)rc);
    EXPECT_OK(strata_drop_view(0, long_name) == 400, "drop_view 40-byte name must be 400");
    strata_row_t out[4];
    EXPECT_OK(strata_read_view(0, long_name, -1, out, 4) == -400, "read_view 40-byte name must be -400");
}

/* Attack 19: 5-cycle SIGKILL mid-write crash recovery + UNIQUE/FK/auto-index integrity */
static void attack19_sigkill_crash_recovery(const char *crash_path) {
    printf("[Attack 19] 5x SIGKILL mid-write crash-recovery loop (sync_io=1, batches, SSI, blobs, UNIQUE/FK)...\n");
    /* Close parent handle so child can lock the data dir */
    EXPECT_OK(strata_close() == 0, "close before sigkill");

    /* Seed initial schema + constraints */
    EXPECT_OK(strata_open(crash_path, 1) == 0, "open crash_path seed");
    int64_t db_c = strata_create_db("crash_rel");
    EXPECT_OK(db_c > 0, "create crash_rel");
    EXPECT_OK(strata_add_constraint(db_c, STRATA_CONS_UNIQUE, 1, 0, 0) == 0, "add UNIQUE");
    EXPECT_OK(strata_add_constraint(db_c, STRATA_CONS_FK, 2, 0, STRATA_FK_CASCADE) == 0, "add FK CASCADE");
    EXPECT_OK(strata_close() == 0, "close seed");

    for (int cycle = 0; cycle < 5; cycle++) {
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            /* Child: hammer disk with sync_io=1 until SIGKILL arrives! */
            if (strata_open(crash_path, 1) != 0) _exit(2);
            int64_t db = strata_use_db("crash_rel");
            if (db <= 0) _exit(3);
            uint64_t rng = 0x9988776655443322ULL ^ (uint64_t)(cycle + 1) * 0x9e3779b97f4a7c15ULL;
            char blob[512];
            memset(blob, 'Z', sizeof(blob));
            for (int step = 0; step < 50000; step++) {
                int64_t pk = (int64_t)(xorshift64(&rng) % 40) + 1;
                int64_t uk = (int64_t)(xorshift64(&rng) % 200) + 100;
                int m = step % 5;
                if (m == 0) {
                    int n = snprintf(blob, sizeof(blob), "crash_doc_%lld token_%d", (long long)pk, cycle);
                    (void)strata_put(0, pk, uk, step, blob, n);
                } else if (m == 1) {
                    (void)strata_put(db, pk, uk, 0, NULL, 0);
                } else if (m == 2) {
                    int64_t ck = (int64_t)(xorshift64(&rng) % 80) + 101;
                    (void)strata_put(db, ck, uk + 500, pk, NULL, 0);
                } else if (m == 3) {
                    (void)strata_delete(db, pk);
                } else {
                    int64_t tx = strata_tx_begin();
                    if (tx > 0) {
                        (void)strata_tx_write(tx, 0, pk, uk, step);
                        (void)strata_tx_write(tx, 0, pk + 100, uk + 1, step);
                        (void)strata_tx_commit(tx);
                    }
                }
            }
            _exit(0);
        }
        /* Let child hammer disk for 70-110 ms, then SIGKILL it mid-write! */
        usleep((unsigned)(70000 + cycle * 10000));
        kill(pid, SIGKILL);
        int status = 0;
        waitpid(pid, &status, 0);

        /* Parent: reopen and verify ZERO corruption, ZERO UNIQUE/FK violations, exact auto-index! */
        int64_t orc = strata_open(crash_path, 1);
        EXPECT_OK(orc == 0, "SIGKILL cycle %d: strata_open FAILED to recover (rc=%lld)!", cycle, (long long)orc);
        if (orc != 0) break;

        int64_t db = strata_use_db("crash_rel");
        EXPECT_OK(db > 0, "SIGKILL cycle %d: crash_rel DB lost!", cycle);

        strata_row_t rows[512];
        int64_t rn = strata_query(db, 0, STRATA_FLT_NONE, 0, -1, 0, 0, -1, rows, 512);
        EXPECT_OK(rn >= 0, "SIGKILL cycle %d: full scan failed", cycle);
        for (int64_t i = 0; i < rn; i++) {
            for (int64_t j = i + 1; j < rn; j++) {
                if (rows[i].k1 == rows[j].k1) {
                    BUG("SIGKILL cycle %d: UNIQUE violation after crash (keys %lld & %lld share k1=%lld)",
                        cycle, (long long)rows[i].key, (long long)rows[j].key, (long long)rows[i].k1);
                }
            }
            if (rows[i].k2 != 0) {
                int found = 0;
                for (int64_t j = 0; j < rn; j++) if (rows[j].key == rows[i].k2) { found = 1; break; }
                if (!found) {
                    BUG("SIGKILL cycle %d: DANGLING FK after crash (key %lld -> missing parent %lld)",
                        cycle, (long long)rows[i].key, (long long)rows[i].k2);
                }
            }
        }
        /* Verify DB 0 row count matches full scan + auto-index rebuild */
        strata_row_t d0[512];
        int64_t n0 = strata_query(0, 0, STRATA_FLT_NONE, 0, -1, 0, 0, -1, d0, 512);
        EXPECT_OK(n0 + rn == strata_count(), "SIGKILL cycle %d: strata_count()=%lld != scan=%lld",
                  cycle, (long long)strata_count(), (long long)(n0 + rn));
        EXPECT_OK(strata_close() == 0, "close after recovery");
    }
    /* Reopen a fresh DB for remaining attacks */
    EXPECT_OK(strata_open(crash_path, 0) == 0, "reopen after sigkill");
}

/* Attack 20: 3-Way SSI Write-Skew Cycle (T1 -> T2 -> T3 -> T1) */
static void attack20_ssi_3way_cycle(void) {
    printf("[Attack 20] 3-way SSI write-skew cycle (T1 -> T2 -> T3 -> T1)...\n");
    int64_t db = strata_create_db("atk20");
    EXPECT_OK(db > 0, "create atk20");
    EXPECT_OK(strata_put(db, 1, 10, 0, NULL, 0) == 0, "put 1");
    EXPECT_OK(strata_put(db, 2, 10, 0, NULL, 0) == 0, "put 2");
    EXPECT_OK(strata_put(db, 3, 10, 0, NULL, 0) == 0, "put 3");

    int64_t t1 = strata_tx_begin();
    int64_t t2 = strata_tx_begin();
    int64_t t3 = strata_tx_begin();
    EXPECT_OK(t1 > 0 && t2 > 0 && t3 > 0, "begin 3 txs");
    int64_t k1, k2;
    /* T1 reads 1, writes 2 */
    EXPECT_OK(strata_tx_read(t1, db, 1, &k1, &k2) == 0, "t1 read 1");
    EXPECT_OK(strata_tx_write(t1, db, 2, 20, 0) == 0, "t1 write 2");
    /* T2 reads 2, writes 3 */
    EXPECT_OK(strata_tx_read(t2, db, 2, &k1, &k2) == 0, "t2 read 2");
    EXPECT_OK(strata_tx_write(t2, db, 3, 20, 0) == 0, "t2 write 3");
    /* T3 reads 3, writes 1 */
    EXPECT_OK(strata_tx_read(t3, db, 3, &k1, &k2) == 0, "t3 read 3");
    EXPECT_OK(strata_tx_write(t3, db, 1, 20, 0) == 0, "t3 write 1");

    int64_t c1 = strata_tx_commit(t1);
    int64_t c2 = strata_tx_commit(t2);
    int64_t c3 = strata_tx_commit(t3);
    printf("  (3-way cycle commit results: c1=%lld c2=%lld c3=%lld)\n",
           (long long)c1, (long long)c2, (long long)c3);
    EXPECT_OK(!(c1 == 0 && c2 == 0 && c3 == 0),
              "3-WAY SSI SERIALIZABILITY VIOLATION! All 3 cyclic transactions committed!");
}

/* Attack 21: SSI read-absent -> concurrent insert -> commit must abort (409) */
static void attack21_ssi_read_absent_conflict(void) {
    printf("[Attack 21] SSI read-absent (404) invalidated by concurrent insert...\n");
    int64_t db = strata_create_db("atk21");
    EXPECT_OK(db > 0, "create atk21");
    int64_t t1 = strata_tx_begin();
    int64_t k1, k2;
    /* T1 reads absent key 50 -> 404 */
    EXPECT_OK(strata_tx_read(t1, db, 50, &k1, &k2) == 404, "t1 read absent 50");
    /* Concurrent non-TX insert of key 50 */
    EXPECT_OK(strata_put(db, 50, 999, 0, NULL, 0) == 0, "concurrent insert 50");
    /* T1 now writes key 51 and tries to commit -> MUST abort (409) because key 50 appeared! */
    EXPECT_OK(strata_tx_write(t1, db, 51, 1, 0) == 0, "t1 write 51");
    int64_t crc = strata_tx_commit(t1);
    EXPECT_OK(crc == 409, "SSI failed to detect phantom insert on read-absent key 50 (rc=%lld)!", (long long)crc);
}

/* Attack 22: >8 MiB Blob + FTS Compaction Storm + Reopen */
static void attack22_blob_compaction_storm(const char *path) {
    printf("[Attack 22] >8 MiB blob & FTS compaction storm + reopen...\n");
    int64_t db = strata_create_db("atk22");
    EXPECT_OK(db > 0, "create atk22");
    const int BLOB_SZ = 40000;
    char *buf = (char *)malloc(BLOB_SZ);
    assert(buf != NULL);

    /* 3 rounds x 120 keys x 40 KB = ~14.4 MiB written, ~4.8 MiB live -> triggers compaction! */
    for (int round = 0; round < 3; round++) {
        for (int k = 1; k <= 120; k++) {
            memset(buf, 'a' + (k % 26), BLOB_SZ);
            int hdr = snprintf(buf, 128, "round%d key%d magicword%d ", round, k, k % 10);
            buf[hdr] = ' ';
            EXPECT_OK(strata_put(db, k, round, k, buf, BLOB_SZ) == 0, "blob put r=%d k=%d", round, k);
        }
    }
    /* Delete 80 of 120 keys -> triggers another compaction! */
    for (int k = 1; k <= 80; k++) {
        EXPECT_OK(strata_delete(db, k) == 0, "blob delete k=%d", k);
    }
    EXPECT_OK(strata_checkpoint() == 0, "checkpoint after blob storm");
    EXPECT_OK(strata_close() == 0, "close after blob storm");
    EXPECT_OK(strata_open(path, 0) == 0, "reopen after blob storm");

    db = strata_use_db("atk22");
    EXPECT_OK(db > 0, "use atk22 after reopen");
    char *verify = (char *)malloc(BLOB_SZ + 16);
    assert(verify != NULL);
    for (int k = 81; k <= 120; k++) {
        int64_t k1 = 0, k2 = 0, blen = 0;
        EXPECT_OK(strata_get(db, k, &k1, &k2, verify, BLOB_SZ, &blen) == 0, "get surviving blob k=%d", k);
        EXPECT_OK(k1 == 2 && k2 == k && blen == BLOB_SZ, "surviving blob meta mismatch k=%d (blen=%lld)", k, (long long)blen);
        char expected_hdr[128];
        snprintf(expected_hdr, sizeof(expected_hdr), "round2 key%d magicword%d ", k, k % 10);
        EXPECT_OK(memcmp(verify, expected_hdr, strlen(expected_hdr)) == 0, "surviving blob content corrupted k=%d!", k);
    }
    /* FTS must find ONLY surviving keys (81..120) matching round2 + magicword5 -> 85, 95, 105, 115 */
    int64_t hits[32];
    int64_t nh = strata_fts_search(db, "round2 magicword5", 17, hits, 32);
    EXPECT_OK(nh == 4 && hits[0] == 85 && hits[1] == 95 && hits[2] == 105 && hits[3] == 115,
              "FTS after blob compaction wrong (nh=%lld, first=%lld)", (long long)nh, nh > 0 ? (long long)hits[0] : -1LL);
    free(buf);
    free(verify);
}

/* Attack 23: 48-bit key boundaries across all APIs + auto-index */
static void attack23_48bit_key_boundaries(void) {
    printf("[Attack 23] 48-bit key boundaries (0, 2^48-1, 2^48, -1) across APIs + auto-index...\n");
    int64_t db = strata_create_db("atk23");
    EXPECT_OK(db > 0, "create atk23");
    const int64_t MAX_K = (1LL << 48) - 1;
    const int64_t BAD_K = (1LL << 48);

    EXPECT_OK(strata_put(db, 0,     77, 1, NULL, 0) == 0, "put key 0");
    EXPECT_OK(strata_put(db, MAX_K, 77, 2, NULL, 0) == 0, "put key 2^48-1");
    EXPECT_OK(strata_put(db, BAD_K, 77, 3, NULL, 0) == 400, "put key 2^48 must be 400");
    EXPECT_OK(strata_put(db, -1,    77, 4, NULL, 0) == 400, "put key -1 must be 400");
    EXPECT_OK(strata_delete(db, BAD_K) == 400, "delete 2^48 must be 400");
    EXPECT_OK(strata_patch_add(db, BAD_K, 1, 1) == 400, "patch 2^48 must be 400");
    EXPECT_OK(strata_set_ttl(db, BAD_K, 100) == 400, "ttl 2^48 must be 400");

    strata_row_t out[8];
    for (int r = 0; r < 5; r++) {
        int64_t n = strata_query(db, 1, STRATA_FLT_EQ, 77, -1, 0, 0, -1, out, 8);
        EXPECT_OK(n == 2 && out[0].key == 0 && out[1].key == MAX_K,
                  "auto-index mangled 48-bit max key (n=%lld, k1=%lld)", (long long)n, n > 1 ? (long long)out[1].key : -1LL);
    }
    EXPECT_OK(strata_auto_index_count(db) == 1, "expected auto-index on atk23");
}

/* Helper to append big-endian ints for Plan IR */
static void put_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)(v & 0xFF); v >>= 8; }
}

/* Attack 24: Compound Plan IR (contradictory range, NOT, OR, multi-col AND) with active auto-indexes */
static void attack24_compound_plan_ir(void) {
    printf("[Attack 24] Compound Plan IR (contradictory AND, NOT, OR, multi-col AND) + auto-indexes...\n");
    int64_t db = strata_create_db("atk24");
    EXPECT_OK(db > 0, "create atk24");
    for (int64_t i = 1; i <= 50; i++) {
        EXPECT_OK(strata_put(db, i, i % 10, i * 10, NULL, 0) == 0, "seed atk24");
    }
    /* Build auto-indexes on BOTH k1 and k2 */
    strata_row_t out[64];
    for (int r = 0; r < 5; r++) {
        EXPECT_OK(strata_query(db, 1, STRATA_FLT_EQ, 5, -1, 0, 0, -1, out, 64) == 5, "build k1");
        EXPECT_OK(strata_query(db, 2, STRATA_FLT_GE, 400, -1, 0, 0, -1, out, 64) == 11, "build k2");
    }

    /* Plan A: FILTER(AND(k1 >= 8, k1 <= 2)) -> contradictory empty range -> must be 0! */
    uint8_t pA[64]; int pos = 0;
    pA[pos++] = 1;    /* 1 stage */
    pA[pos++] = 0x02; /* STAGE_FILTER */
    pA[pos++] = 0x03; /* EXPR_AND */
    pA[pos++] = 0x02; put_be16(pA + pos, 1); pos += 2; pA[pos++] = 4; put_be64(pA + pos, 8); pos += 8; /* k1 >= 8 */
    pA[pos++] = 0x02; put_be16(pA + pos, 1); pos += 2; pA[pos++] = 6; put_be64(pA + pos, 2); pos += 8; /* k1 <= 2 */
    EXPECT_OK(strata_eval_plan(db, pA, pos, out, 64) == 0, "contradictory range must return 0!");

    /* Plan B: FILTER(NOT(k1 == 5)) -> must return 45 rows! */
    uint8_t pB[64]; pos = 0;
    pB[pos++] = 1;    /* 1 stage */
    pB[pos++] = 0x02; /* STAGE_FILTER */
    pB[pos++] = 0x05; /* EXPR_NOT */
    pB[pos++] = 0x02; put_be16(pB + pos, 1); pos += 2; pB[pos++] = 1; put_be64(pB + pos, 5); pos += 8; /* k1 == 5 */
    int64_t nB = strata_eval_plan(db, pB, pos, out, 64);
    EXPECT_OK(nB == 45, "NOT(k1 == 5) returned %lld instead of 45!", (long long)nB);

    /* Plan C: FILTER(OR(k1 == 5, k1 == 7)) -> must return 10 rows! */
    uint8_t pC[64]; pos = 0;
    pC[pos++] = 1;    /* 1 stage */
    pC[pos++] = 0x02; /* STAGE_FILTER */
    pC[pos++] = 0x04; /* EXPR_OR */
    pC[pos++] = 0x02; put_be16(pC + pos, 1); pos += 2; pC[pos++] = 1; put_be64(pC + pos, 5); pos += 8;
    pC[pos++] = 0x02; put_be16(pC + pos, 1); pos += 2; pC[pos++] = 1; put_be64(pC + pos, 7); pos += 8;
    int64_t nC = strata_eval_plan(db, pC, pos, out, 64);
    EXPECT_OK(nC == 10, "OR(k1==5, k1==7) returned %lld instead of 10!", (long long)nC);

    /* Plan D: FILTER(AND(k1 == 5, k2 >= 300)) -> keys 35, 45 -> 2 rows! */
    uint8_t pD[64]; pos = 0;
    pD[pos++] = 1;    /* 1 stage */
    pD[pos++] = 0x02; /* STAGE_FILTER */
    pD[pos++] = 0x03; /* EXPR_AND */
    pD[pos++] = 0x02; put_be16(pD + pos, 1); pos += 2; pD[pos++] = 1; put_be64(pD + pos, 5); pos += 8;
    pD[pos++] = 0x02; put_be16(pD + pos, 2); pos += 2; pD[pos++] = 4; put_be64(pD + pos, 300); pos += 8;
    int64_t nD = strata_eval_plan(db, pD, pos, out, 64);
    EXPECT_OK(nD == 2 && out[0].key == 35 && out[1].key == 45,
              "AND(k1==5, k2>=300) returned %lld instead of 2 (keys 35, 45)!", (long long)nD);
}

/* Attack 25: Self-referential FOREIGN KEY ON DELETE RESTRICT (key 1 -> k2 = 1) */
static void attack25_self_ref_fk_restrict(void) {
    printf("[Attack 25] Self-referential FOREIGN KEY ON DELETE RESTRICT (key 1 -> k2 = 1)...\n");
    int64_t db = strata_create_db("atk25");
    EXPECT_OK(db > 0, "create atk25");
    EXPECT_OK(strata_add_constraint(db, STRATA_CONS_FK, 2, 0, STRATA_FK_RESTRICT) == 0, "add FK RESTRICT");
    EXPECT_OK(strata_put(db, 1, 10, 1, NULL, 0) == 0, "put self-ref 1 -> 1");
    int64_t drc = strata_delete(db, 1);
    printf("  (delete of self-referencing row 1->1 under RESTRICT returned %lld)\n", (long long)drc);
    /* In SQL standard (PostgreSQL / SQLite), deleting a row that only references ITSELF
     * leaves 0 dangling references after the delete, so it MUST succeed (0)! */
    EXPECT_OK(drc == 0, "self-referencing row 1->1 is IMMORTAL under FK RESTRICT (returned %lld instead of 0)!",
              (long long)drc);
}

int main(void) {
    const char *dir = "build/breaker_tmp";
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s && mkdir -p %s/d1 %s/d2 %s/d3 %s/d4 %s/d5", dir, dir, dir, dir, dir, dir);
    assert(system(cmd) == 0);

    const char *p1 = "build/breaker_tmp/d1/strata.img";
    const char *p2 = "build/breaker_tmp/d2/strata.img";
    const char *p3 = "build/breaker_tmp/d3/strata.img";
    const char *p4 = "build/breaker_tmp/d4/strata.img";
    const char *p5 = "build/breaker_tmp/d5/strata.img";
    assert(strata_open(p1, 0) == 0);

    attack1_auto_idx_unique_ttl();
    attack2_auto_idx_fk_cascade();
    attack3_int64_boundaries();
    attack4_key_zero_cursor();
    attack5_group_by_overflow();
    attack6_plan_ir_fuzzer();
    attack7_patch_overflow_index();
    attack8_mvcc_preserves_blob_fts();
    attack9_close_reopen_race(p1, p2);
    attack11_db0_view_and_stats_leak(p3, p4);
    attack12_batch_dup_keys_auto_idx();
    attack13_huge_duplicate_bucket();
    attack14_max_blob_ruled_patch();
    attack15_unique_swap_auto_idx();
    attack16_cyclic_fk_cascade();
    attack17_concurrent_tx_limit();
    attack18_long_view_name();
    attack19_sigkill_crash_recovery(p5);
    attack20_ssi_3way_cycle();
    attack21_ssi_read_absent_conflict();
    attack22_blob_compaction_storm(p5);
    attack23_48bit_key_boundaries();
    attack24_compound_plan_ir();
    attack25_self_ref_fk_restrict();

    assert(strata_close() == 0);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    assert(system(cmd) == 0);

    if (g_failures > 0) {
        printf("\n[BREAKER FOUND %d BUG(S)!]\n", g_failures);
        return 1;
    }
    printf("\n[BREAKER: 0 BUGS FOUND ACROSS ALL 25 ATTACKS]\n");
    return 0;
}
