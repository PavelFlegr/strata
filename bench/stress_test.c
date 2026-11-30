/*
 * Intensive Multi-Threaded Stress Test for Strata (libstrata.a)
 *
 * Torture-tests:
 *   Phase 1: Deterministic auto-index oracle coherency across 10,000 mixed
 *            mutations (PUT, PATCH_ADD, DELETE, PUT_BATCH, SSI TX, TTL expiry)
 *   Phase 2: Auto-index cold eviction (>2,000 unused writes) & hot rebuild
 *   Phase 3: Multi-DB global slot pressure (12 (db,col) pairs competing for 8 slots)
 *   Phase 4: 12-thread concurrent chaos (writers, indexed queries, GROUP BY, views,
 *            FTS, SSI bank conservation, UNIQUE/FK CASCADE, live checkpoints)
 *   Phase 5: Close/reopen durability & post-recovery consistency verification
 *
 * Build & run:
 *   make lib && gcc -O2 -Wall -Iinclude bench/stress_test.c build/libstrata.a -lpthread -o build/stress_test
 *   ./build/stress_test
 */
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "strata.h"

#define FAIL(fmt, ...) do { \
    fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    exit(1); \
} while (0)

#define CHECK(cond) do { \
    if (!(cond)) FAIL("assertion failed: %s", #cond); \
} while (0)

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

/* --- Phase 1: Oracle Coherency Under Mutation Churn --- */

#define P1_KEYS 2000

typedef struct {
    int present;
    int64_t k1;
    int64_t k2;
} OracleRow;

static OracleRow p1_oracle[P1_KEYS + 1];

static int cmp_row_key(const void *a, const void *b) {
    const strata_row_t *ra = (const strata_row_t *)a;
    const strata_row_t *rb = (const strata_row_t *)b;
    return (ra->key > rb->key) - (ra->key < rb->key);
}

static int cmp_row_k2_desc(const void *a, const void *b) {
    const strata_row_t *ra = (const strata_row_t *)a;
    const strata_row_t *rb = (const strata_row_t *)b;
    if (ra->k2 != rb->k2) return (ra->k2 < rb->k2) ? 1 : -1;
    return (ra->key > rb->key) - (ra->key < rb->key);
}

static int eval_op(int64_t lhs, int64_t op, int64_t rhs) {
    switch (op) {
        case STRATA_FLT_EQ: return lhs == rhs;
        case STRATA_FLT_NE: return lhs != rhs;
        case STRATA_FLT_GT: return lhs >  rhs;
        case STRATA_FLT_GE: return lhs >= rhs;
        case STRATA_FLT_LT: return lhs <  rhs;
        case STRATA_FLT_LE: return lhs <= rhs;
        default: return 1;
    }
}

static void verify_oracle_query(int64_t db, int64_t fcol, int64_t fop, int64_t fval,
                                int64_t ocol, int64_t odesc, int64_t limit) {
    strata_row_t expected[P1_KEYS];
    int64_t en = 0;
    for (int64_t k = 1; k <= P1_KEYS; k++) {
        if (!p1_oracle[k].present) continue;
        int64_t v = (fcol == 1) ? p1_oracle[k].k1 : (fcol == 2 ? p1_oracle[k].k2 : k);
        if (fop == STRATA_FLT_NONE || eval_op(v, fop, fval)) {
            expected[en].key = k;
            expected[en].k1  = p1_oracle[k].k1;
            expected[en].k2  = p1_oracle[k].k2;
            en++;
        }
    }
    if (ocol == 2 && odesc) qsort(expected, (size_t)en, sizeof(strata_row_t), cmp_row_k2_desc);
    else qsort(expected, (size_t)en, sizeof(strata_row_t), cmp_row_key);
    if (limit > 0 && limit < en) en = limit;

    strata_row_t actual[P1_KEYS];
    int64_t an = strata_query(db, fcol, fop, fval, ocol, odesc, limit, -1, actual, P1_KEYS);
    if (an != en) {
        FAIL("oracle count mismatch (col=%lld op=%lld val=%lld): actual=%lld expected=%lld",
             (long long)fcol, (long long)fop, (long long)fval, (long long)an, (long long)en);
    }
    for (int64_t i = 0; i < en; i++) {
        if (actual[i].key != expected[i].key ||
            actual[i].k1  != expected[i].k1  ||
            actual[i].k2  != expected[i].k2) {
            FAIL("oracle row[%lld] mismatch (col=%lld op=%lld val=%lld): "
                 "actual=(%lld,%lld,%lld) expected=(%lld,%lld,%lld)",
                 (long long)i, (long long)fcol, (long long)fop, (long long)fval,
                 (long long)actual[i].key, (long long)actual[i].k1, (long long)actual[i].k2,
                 (long long)expected[i].key, (long long)expected[i].k1, (long long)expected[i].k2);
        }
    }
}

static void phase1_oracle_coherency(int64_t db) {
    printf("[Phase 1] Auto-index oracle coherency (10,000 mixed mutations + TTL)...\n");
    memset(p1_oracle, 0, sizeof(p1_oracle));
    uint64_t rng = 0xdeadbeef12345678ULL;

    /* Initial seed: 800 rows */
    for (int64_t k = 1; k <= 800; k++) {
        int64_t k1 = (int64_t)(xorshift64(&rng) % 50);
        int64_t k2 = (int64_t)(xorshift64(&rng) % 200) - 100;
        CHECK(strata_put(db, k, k1, k2, NULL, 0) == 0);
        p1_oracle[k] = (OracleRow){1, k1, k2};
    }

    /* Trigger auto-indexes on BOTH k1 and k2 */
    for (int r = 0; r < 5; r++) {
        verify_oracle_query(db, 1, STRATA_FLT_EQ, 7, -1, 0, 0);
        verify_oracle_query(db, 2, STRATA_FLT_GE, 50, -1, 0, 0);
    }
    CHECK(strata_auto_index_count(db) == 2);

    /* Define a named view on k1 */
    CHECK(strata_define_view(db, "hot_k1", 1, STRATA_FLT_EQ, 13) > 0);

    /* 10,000 mixed mutations while BOTH auto-indexes are live! */
    for (int step = 1; step <= 10000; step++) {
        uint64_t r = xorshift64(&rng);
        int op = (int)(r % 100);
        int64_t key = (int64_t)((xorshift64(&rng) % P1_KEYS) + 1);

        if (op < 40) {
            /* PUT (insert or overwrite) */
            int64_t k1 = (int64_t)(xorshift64(&rng) % 50);
            int64_t k2 = (int64_t)(xorshift64(&rng) % 200) - 100;
            if ((step % 500) == 0) k2 = INT64_MIN + 1;
            if ((step % 500) == 250) k2 = INT64_MAX - 1;
            CHECK(strata_put(db, key, k1, k2, NULL, 0) == 0);
            p1_oracle[key] = (OracleRow){1, k1, k2};
        } else if (op < 60) {
            /* PATCH_ADD on k1 or k2 */
            int64_t col = (r & 1) ? 1 : 2;
            int64_t delta = (col == 1) ? (int64_t)(xorshift64(&rng) % 5) : ((int64_t)(xorshift64(&rng) % 21) - 10);
            int64_t rc = strata_patch_add(db, key, col, delta);
            if (!p1_oracle[key].present) {
                CHECK(rc == 404);
            } else {
                CHECK(rc == 0);
                if (col == 1) p1_oracle[key].k1 += delta;
                else          p1_oracle[key].k2 += delta;
            }
        } else if (op < 75) {
            /* DELETE */
            CHECK(strata_delete(db, key) == 0);
            p1_oracle[key].present = 0;
        } else if (op < 90) {
            /* PUT_BATCH of 25 rows */
            strata_row_t batch[25];
            for (int b = 0; b < 25; b++) {
                int64_t bk = (int64_t)((xorshift64(&rng) % P1_KEYS) + 1);
                int64_t bk1 = (int64_t)(xorshift64(&rng) % 50);
                int64_t bk2 = (int64_t)(xorshift64(&rng) % 200) - 100;
                batch[b] = (strata_row_t){bk, bk1, bk2};
            }
            CHECK(strata_put_batch(db, batch, 25) == 0);
            for (int b = 0; b < 25; b++) {
                p1_oracle[batch[b].key] = (OracleRow){1, batch[b].k1, batch[b].k2};
            }
        } else {
            /* SSI MVCC TX writing 2 keys */
            int64_t key2 = (int64_t)((xorshift64(&rng) % P1_KEYS) + 1);
            int64_t tx = strata_tx_begin();
            CHECK(tx > 0);
            int64_t k1a = (int64_t)(xorshift64(&rng) % 50);
            int64_t k2a = (int64_t)(xorshift64(&rng) % 200) - 100;
            int64_t k1b = (int64_t)(xorshift64(&rng) % 50);
            int64_t k2b = (int64_t)(xorshift64(&rng) % 200) - 100;
            CHECK(strata_tx_write(tx, db, key, k1a, k2a) == 0);
            CHECK(strata_tx_write(tx, db, key2, k1b, k2b) == 0);
            CHECK(strata_tx_commit(tx) == 0);
            p1_oracle[key]  = (OracleRow){1, k1a, k2a};
            p1_oracle[key2] = (OracleRow){1, k1b, k2b};
        }

        if ((step % 200) == 0) {
            int64_t v1 = (int64_t)(xorshift64(&rng) % 50);
            int64_t v2 = (int64_t)(xorshift64(&rng) % 200) - 100;
            verify_oracle_query(db, 1, STRATA_FLT_EQ, v1, -1, 0, 0);
            verify_oracle_query(db, 1, STRATA_FLT_GE, v1,  2, 1, 20);
            verify_oracle_query(db, 2, STRATA_FLT_LE, v2, -1, 0, 0);
            verify_oracle_query(db, 2, STRATA_FLT_GT, v2,  2, 1, 15);

            /* Also verify named view matches oracle */
            strata_row_t vrows[P1_KEYS];
            int64_t vn = strata_read_view(db, "hot_k1", -1, vrows, P1_KEYS);
            int64_t en = 0;
            for (int64_t k = 1; k <= P1_KEYS; k++) {
                if (p1_oracle[k].present && p1_oracle[k].k1 == 13) {
                    CHECK(en < vn && vrows[en].key == k && vrows[en].k2 == p1_oracle[k].k2);
                    en++;
                }
            }
            CHECK(vn == en);
        }
    }

    /* TTL expiry must not leave ghost entries visible to indexed queries */
    CHECK(strata_put(db, 99999, 7777, 8888, NULL, 0) == 0);
    CHECK(strata_set_ttl(db, 99999, 40) == 0);
    strata_row_t ttl_rows[8];
    CHECK(strata_query(db, 1, STRATA_FLT_EQ, 7777, -1, 0, 0, -1, ttl_rows, 8) == 1);
    usleep(70000);
    CHECK(strata_query(db, 1, STRATA_FLT_EQ, 7777, -1, 0, 0, -1, ttl_rows, 8) == 0);
    CHECK(strata_query(db, 2, STRATA_FLT_EQ, 8888, -1, 0, 0, -1, ttl_rows, 8) == 0);

    CHECK(strata_drop_view(db, "hot_k1") == 0);
    printf("  [PASS] Phase 1: 10,000 mutations + 200 full oracle comparisons + TTL ghost check (active indexes=%lld)\n",
           (long long)strata_auto_index_count(db));
}

/* --- Phase 2: Auto-Index Cold Eviction (>2,000 writes) & Rebuild --- */

static void phase2_eviction_and_rebuild(int64_t db) {
    printf("[Phase 2] Auto-index cold eviction (>2,000 unused writes) & rebuild...\n");
    CHECK(strata_auto_index_count(db) == 2);

    strata_row_t qrows[P1_KEYS];
    /* Do 2,200 writes while keeping k1 hot (query k1 every 200 writes) and NEVER querying k2 */
    for (int i = 0; i < 2200; i++) {
        int64_t k = (i % P1_KEYS) + 1;
        int64_t k1 = (i * 7) % 50;
        int64_t k2 = (i * 13) % 200 - 100;
        CHECK(strata_put(db, k, k1, k2, NULL, 0) == 0);
        p1_oracle[k] = (OracleRow){1, k1, k2};
        if ((i % 200) == 199) {
            int64_t n = strata_query(db, 1, STRATA_FLT_EQ, 10, -1, 0, 0, -1, qrows, P1_KEYS);
            CHECK(n >= 0);
        }
    }
    /* k2 should have been auto-evicted (>2000 writes without a hit), k1 still active! */
    int64_t cnt_after_evict = strata_auto_index_count(db);
    CHECK(cnt_after_evict == 1);

    /* Now query k2 4 times -> must rebuild k2 index and match oracle exactly */
    for (int r = 0; r < 4; r++) {
        verify_oracle_query(db, 2, STRATA_FLT_EQ, r * 5, -1, 0, 0);
    }
    CHECK(strata_auto_index_count(db) == 2);
    verify_oracle_query(db, 1, STRATA_FLT_LE, 25, -1, 0, 0);
    verify_oracle_query(db, 2, STRATA_FLT_GE, 0, 2, 1, 30);
    printf("  [PASS] Phase 2: cold k2 evicted (active 2 -> 1), then rebuilt cleanly (1 -> 2) with 0 oracle drift\n");
}

/* --- Phase 3: Multi-DB Global Slot Pressure (12 pairs competing for 8 slots) --- */

static void phase3_slot_pressure(void) {
    printf("[Phase 3] Multi-DB auto-index slot pressure (12 (db,col) pairs -> 8 global slots)...\n");
    int64_t dbs[6];
    for (int d = 0; d < 6; d++) {
        char name[32];
        snprintf(name, sizeof(name), "slot_db_%d", d);
        dbs[d] = strata_create_db(name);
        CHECK(dbs[d] > 0);
        strata_row_t rows[300];
        for (int i = 0; i < 300; i++) {
            rows[i].key = i + 1;
            rows[i].k1  = (i % 10) + d * 100;
            rows[i].k2  = (i % 15) + d * 1000;
        }
        CHECK(strata_put_batch(dbs[d], rows, 300) == 0);
    }

    /* Hammer both k1 and k2 across all 6 DBs (12 competing index candidates) */
    strata_row_t out[400];
    for (int round = 0; round < 5; round++) {
        for (int d = 0; d < 6; d++) {
            int64_t n1 = strata_query(dbs[d], 1, STRATA_FLT_EQ, 3 + d * 100, -1, 0, 0, -1, out, 400);
            CHECK(n1 == 30);
            for (int i = 0; i < n1; i++) CHECK(out[i].k1 == 3 + d * 100);

            int64_t n2 = strata_query(dbs[d], 2, STRATA_FLT_EQ, 7 + d * 1000, -1, 0, 0, -1, out, 400);
            CHECK(n2 == 20);
            for (int i = 0; i < n2; i++) CHECK(out[i].k2 == 7 + d * 1000);
        }
    }

    int64_t total_active = 0;
    for (int d = 0; d < 6; d++) total_active += strata_auto_index_count(dbs[d]);
    CHECK(total_active <= 8 && total_active >= 1);
    printf("  [PASS] Phase 3: 12 competing (db,col) indexes capped cleanly at %lld/8 global slots, 0 cross-DB leaks\n",
           (long long)total_active);
}

/* --- Phase 4: 12-Thread Concurrent Chaos --- */

static _Atomic int chaos_stop = 0;
static _Atomic int64_t stat_writes = 0;
static _Atomic int64_t stat_queries = 0;
static _Atomic int64_t stat_tx_ok = 0;
static _Atomic int64_t stat_tx_conflict = 0;
static _Atomic int64_t stat_rel_ops = 0;
static _Atomic int64_t stat_checkpoints = 0;

static int64_t g_chaos_db = 0;
static int64_t g_bank_db  = 0;
static int64_t g_rel_db   = 0;

#define CHAOS_KEYS 4000
#define BANK_ACCTS 16
#define BANK_INIT  10000

static void *chaos_writer(void *arg) {
    int tid = (int)(intptr_t)arg;
    uint64_t rng = 0xabcdef0123456789ULL ^ ((uint64_t)(tid + 1) * 0x9e3779b97f4a7c15ULL);
    while (!atomic_load(&chaos_stop)) {
        uint64_t r = xorshift64(&rng);
        int64_t key = (int64_t)(r % CHAOS_KEYS) + 1;
        int mode = (int)((r >> 16) % 20);
        if (mode < 12) {
            int64_t k1 = (int64_t)(xorshift64(&rng) % 100);
            int64_t k2 = (int64_t)(xorshift64(&rng) % 1000) - 500;
            if (mode == 0) {
                char blob[64];
                int n = snprintf(blob, sizeof(blob), "worker_%d alpha beta_%lld", tid, (long long)(k1 % 5));
                CHECK(strata_put(g_chaos_db, key, k1, k2, blob, n) == 0);
            } else {
                CHECK(strata_put(g_chaos_db, key, k1, k2, NULL, 0) == 0);
            }
        } else if (mode < 16) {
            int64_t rc = strata_patch_add(g_chaos_db, key, 1, 1);
            CHECK(rc == 0 || rc == 404);
        } else if (mode < 19) {
            CHECK(strata_delete(g_chaos_db, key) == 0);
        } else {
            strata_row_t b[16];
            for (int i = 0; i < 16; i++) {
                b[i].key = (int64_t)(xorshift64(&rng) % CHAOS_KEYS) + 1;
                b[i].k1  = (int64_t)(xorshift64(&rng) % 100);
                b[i].k2  = (int64_t)(xorshift64(&rng) % 1000) - 500;
            }
            CHECK(strata_put_batch(g_chaos_db, b, 16) == 0);
        }
        atomic_fetch_add(&stat_writes, 1);
    }
    return NULL;
}

static void *chaos_reader(void *arg) {
    int tid = (int)(intptr_t)arg;
    uint64_t rng = 0x1122334455667788ULL ^ ((uint64_t)(tid + 1) * 0xbf58476d1ce4e5b9ULL);
    strata_row_t *out = (strata_row_t *)malloc(CHAOS_KEYS * sizeof(strata_row_t));
    CHECK(out != NULL);
    int64_t fts_hits[32];
    while (!atomic_load(&chaos_stop)) {
        uint64_t r = xorshift64(&rng);
        int mode = (int)(r % 10);
        if (mode < 4) {
            int64_t k1, k2;
            int64_t key = (int64_t)(xorshift64(&rng) % CHAOS_KEYS) + 1;
            int64_t rc = strata_get(g_chaos_db, key, &k1, &k2, NULL, 0, NULL);
            CHECK(rc == 0 || rc == 404);
        } else if (mode < 7) {
            int64_t col = (r & 1) ? 1 : 2;
            int64_t val = (col == 1) ? (int64_t)(xorshift64(&rng) % 100) : ((int64_t)(xorshift64(&rng) % 1000) - 500);
            int64_t n = strata_query(g_chaos_db, col, STRATA_FLT_EQ, val, -1, 0, 50, -1, out, CHAOS_KEYS);
            CHECK(n >= 0);
            for (int64_t i = 0; i < n; i++) {
                int64_t got = (col == 1) ? out[i].k1 : out[i].k2;
                if (got != val) FAIL("concurrent indexed query returned wrong value: got=%lld want=%lld",
                                     (long long)got, (long long)val);
            }
        } else if (mode == 7) {
            int64_t n = strata_group_by(g_chaos_db, 0, STRATA_FLT_NONE, 0, 1, 2, out, 256);
            CHECK(n >= 0);
        } else if (mode == 8) {
            int64_t n = strata_read_view(g_chaos_db, "chaos_v", -1, out, CHAOS_KEYS);
            CHECK(n >= 0);
        } else {
            int64_t n = strata_fts_search(g_chaos_db, "alpha beta_1", 12, fts_hits, 32);
            CHECK(n >= 0);
        }
        atomic_fetch_add(&stat_queries, 1);
    }
    free(out);
    return NULL;
}

static void *bank_ssi_worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    uint64_t rng = 0x5555aaaa5555aaaaULL ^ ((uint64_t)(tid + 1) * 0x94d049bb133111ebULL);
    while (!atomic_load(&chaos_stop)) {
        int64_t a = (int64_t)(xorshift64(&rng) % BANK_ACCTS) + 1;
        int64_t b = (int64_t)(xorshift64(&rng) % BANK_ACCTS) + 1;
        if (a == b) b = (b % BANK_ACCTS) + 1;
        int64_t amt = (int64_t)(xorshift64(&rng) % 50) + 1;

        int64_t tx = strata_tx_begin();
        if (tx <= 0) continue;
        int64_t ba = 0, bb = 0, dummy = 0;
        if (strata_tx_read(tx, g_bank_db, a, &ba, &dummy) != 0 ||
            strata_tx_read(tx, g_bank_db, b, &bb, &dummy) != 0) {
            strata_tx_abort(tx);
            atomic_fetch_add(&stat_tx_conflict, 1);
            continue;
        }
        if (ba < amt) {
            strata_tx_abort(tx);
            continue;
        }
        if (strata_tx_write(tx, g_bank_db, a, ba - amt, 0) != 0 ||
            strata_tx_write(tx, g_bank_db, b, bb + amt, 0) != 0) {
            strata_tx_abort(tx);
            atomic_fetch_add(&stat_tx_conflict, 1);
            continue;
        }
        int64_t crc = strata_tx_commit(tx);
        if (crc == 0) atomic_fetch_add(&stat_tx_ok, 1);
        else {
            CHECK(crc == 409);
            atomic_fetch_add(&stat_tx_conflict, 1);
        }
    }
    return NULL;
}

static void *rel_constraint_worker(void *arg) {
    (void)arg;
    uint64_t rng = 0x777788889999aaaaULL;
    while (!atomic_load(&chaos_stop)) {
        int64_t r = (int64_t)(xorshift64(&rng) % 100);
        if (r < 40) {
            /* Upsert parent key 1..50 with unique k1 in 100..200 */
            int64_t pk = (int64_t)(xorshift64(&rng) % 50) + 1;
            int64_t uk = (int64_t)(xorshift64(&rng) % 100) + 100;
            int64_t rc = strata_put(g_rel_db, pk, uk, 0, NULL, 0);
            CHECK(rc == 0 || rc == 409);
        } else if (r < 80) {
            /* Upsert child key 101..300 referencing parent 1..50 via k2 */
            int64_t ck = (int64_t)(xorshift64(&rng) % 200) + 101;
            int64_t pk = (int64_t)(xorshift64(&rng) % 50) + 1;
            int64_t uk = (int64_t)(xorshift64(&rng) % 400) + 500;
            int64_t rc = strata_put(g_rel_db, ck, uk, pk, NULL, 0);
            CHECK(rc == 0 || rc == 409);
        } else {
            /* Delete parent (triggers ON DELETE CASCADE on children) */
            int64_t pk = (int64_t)(xorshift64(&rng) % 50) + 1;
            CHECK(strata_delete(g_rel_db, pk) == 0);
        }
        atomic_fetch_add(&stat_rel_ops, 1);
    }
    return NULL;
}

static void *checkpoint_worker(void *arg) {
    (void)arg;
    while (!atomic_load(&chaos_stop)) {
        usleep(200000);
        CHECK(strata_checkpoint() == 0);
        atomic_fetch_add(&stat_checkpoints, 1);
    }
    return NULL;
}

static void verify_chaos_post_invariants(void) {
    /* 1. Bank SSI conservation invariant */
    int64_t total = 0;
    for (int64_t i = 1; i <= BANK_ACCTS; i++) {
        int64_t bal = 0, dummy = 0;
        CHECK(strata_get(g_bank_db, i, &bal, &dummy, NULL, 0, NULL) == 0);
        CHECK(bal >= 0);
        total += bal;
    }
    if (total != (int64_t)BANK_ACCTS * BANK_INIT) {
        FAIL("BANK CONSERVATION VIOLATED! total=%lld expected=%lld",
             (long long)total, (long long)BANK_ACCTS * BANK_INIT);
    }

    /* 2. Auto-index vs full-scan exact consistency on chaos_db */
    strata_row_t *full = (strata_row_t *)malloc(CHAOS_KEYS * sizeof(strata_row_t));
    strata_row_t *idxq = (strata_row_t *)malloc(CHAOS_KEYS * sizeof(strata_row_t));
    CHECK(full && idxq);
    int64_t fn = strata_query(g_chaos_db, 0, STRATA_FLT_NONE, 0, -1, 0, 0, -1, full, CHAOS_KEYS);
    CHECK(fn >= 0);

    for (int64_t target = 0; target < 100; target += 7) {
        int64_t expected = 0;
        for (int64_t i = 0; i < fn; i++) {
            if (full[i].k1 == target) expected++;
        }
        int64_t got = strata_query(g_chaos_db, 1, STRATA_FLT_EQ, target, -1, 0, 0, -1, idxq, CHAOS_KEYS);
        if (got != expected) {
            FAIL("post-chaos index drift on k1=%lld: indexed=%lld full_scan=%lld",
                 (long long)target, (long long)got, (long long)expected);
        }
    }
    free(full);
    free(idxq);

    /* 3. UNIQUE + FK integrity scan on rel_db */
    strata_row_t rrows[512];
    int64_t rn = strata_query(g_rel_db, 0, STRATA_FLT_NONE, 0, -1, 0, 0, -1, rrows, 512);
    CHECK(rn >= 0);
    for (int64_t i = 0; i < rn; i++) {
        CHECK(rrows[i].k1 >= 100);
        /* Verify UNIQUE k1 */
        for (int64_t j = i + 1; j < rn; j++) {
            if (rrows[i].k1 == rrows[j].k1) {
                FAIL("UNIQUE violation in rel_db: keys %lld and %lld share k1=%lld",
                     (long long)rrows[i].key, (long long)rrows[j].key, (long long)rrows[i].k1);
            }
        }
        /* Verify FK k2 (0 means NULL, else parent must exist) */
        if (rrows[i].k2 != 0) {
            int found = 0;
            for (int64_t j = 0; j < rn; j++) {
                if (rrows[j].key == rrows[i].k2) { found = 1; break; }
            }
            if (!found) {
                FAIL("DANGLING FK in rel_db: key %lld references missing parent %lld",
                     (long long)rrows[i].key, (long long)rrows[i].k2);
            }
        }
    }
}

int main(void) {
    const char *dir = "build/stress_tmp";
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s && mkdir -p %s", dir, dir);
    CHECK(system(cmd) == 0);

    const char *path = "build/stress_tmp/strata.img";
    double t_start = now_sec();
    CHECK(strata_open(path, 0) == 0);

    int64_t db_p1 = strata_create_db("oracle");
    CHECK(db_p1 > 0);

    phase1_oracle_coherency(db_p1);
    phase2_eviction_and_rebuild(db_p1);
    phase3_slot_pressure();

    /* Setup Phase 4 databases */
    printf("[Phase 4] 12-thread concurrent chaos (5 seconds: CRUD, auto-index, SSI, UNIQUE/FK, FTS, checkpoints)...\n");
    g_chaos_db = strata_create_db("chaos");
    g_bank_db  = strata_create_db("bank");
    g_rel_db   = strata_create_db("rel_stress");
    CHECK(g_chaos_db > 0 && g_bank_db > 0 && g_rel_db > 0);

    for (int64_t i = 1; i <= 1000; i++) {
        CHECK(strata_put(g_chaos_db, i, i % 100, (i % 1000) - 500, NULL, 0) == 0);
    }
    CHECK(strata_define_view(g_chaos_db, "chaos_v", 1, STRATA_FLT_EQ, 42) > 0);

    for (int64_t i = 1; i <= BANK_ACCTS; i++) {
        CHECK(strata_put(g_bank_db, i, BANK_INIT, 0, NULL, 0) == 0);
    }

    CHECK(strata_add_constraint(g_rel_db, STRATA_CONS_CHECK, 1, STRATA_FLT_GE, 100) == 0);
    CHECK(strata_add_constraint(g_rel_db, STRATA_CONS_UNIQUE, 1, 0, 0) == 0);
    CHECK(strata_add_constraint(g_rel_db, STRATA_CONS_FK, 2, 0, STRATA_FK_CASCADE) == 0);

    pthread_t th[12];
    for (int i = 0; i < 4; i++) CHECK(pthread_create(&th[i],     NULL, chaos_writer, (void *)(intptr_t)i) == 0);
    for (int i = 0; i < 4; i++) CHECK(pthread_create(&th[4 + i], NULL, chaos_reader, (void *)(intptr_t)i) == 0);
    for (int i = 0; i < 2; i++) CHECK(pthread_create(&th[8 + i], NULL, bank_ssi_worker, (void *)(intptr_t)i) == 0);
    CHECK(pthread_create(&th[10], NULL, rel_constraint_worker, NULL) == 0);
    CHECK(pthread_create(&th[11], NULL, checkpoint_worker, NULL) == 0);

    sleep(5);
    atomic_store(&chaos_stop, 1);
    for (int i = 0; i < 12; i++) pthread_join(th[i], NULL);

    verify_chaos_post_invariants();
    printf("  [PASS] Phase 4: writes=%lld queries=%lld ssi_ok=%lld ssi_409=%lld rel_ops=%lld checkpoints=%lld\n",
           (long long)atomic_load(&stat_writes),
           (long long)atomic_load(&stat_queries),
           (long long)atomic_load(&stat_tx_ok),
           (long long)atomic_load(&stat_tx_conflict),
           (long long)atomic_load(&stat_rel_ops),
           (long long)atomic_load(&stat_checkpoints));

    /* Phase 5: Close, reopen, and verify durability & persisted constraints */
    printf("[Phase 5] Checkpoint, close, reopen & post-recovery verification...\n");
    int64_t count_before = strata_count();
    CHECK(strata_checkpoint() == 0);
    CHECK(strata_close() == 0);

    CHECK(strata_open(path, 0) == 0);
    CHECK(strata_count() == count_before);
    CHECK(strata_use_db("chaos") == g_chaos_db);
    CHECK(strata_use_db("bank") == g_bank_db);
    CHECK(strata_use_db("rel_stress") == g_rel_db);

    verify_chaos_post_invariants();
    /* Verify CHECK constraint survived reopen */
    CHECK(strata_put(g_rel_db, 9999, 50, 0, NULL, 0) == 409);

    CHECK(strata_close() == 0);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    CHECK(system(cmd) == 0);

    printf("\n[ALL 5 STRESS PHASES PASSED] Total time: %.2f s (rows preserved=%lld)\n",
           now_sec() - t_start, (long long)count_before);
    return 0;
}
