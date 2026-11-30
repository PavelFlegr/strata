/*
 * Embedded Strata C Example & Verification Test (SQLite-style library mode).
 *
 * Build & run via `make lib-test`.
 */
#include "strata.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define EXPECT(cond)                                                               \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);        \
            exit(1);                                                               \
        }                                                                          \
    } while (0)

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int main(void) {
    char dir[] = "/tmp/strata-embed-XXXXXX";
    EXPECT(mkdtemp(dir) != NULL);
    char path[256];
    snprintf(path, sizeof(path), "%s/app.img", dir);

    /* 1. Open embedded DB (durable sync_io=1) */
    EXPECT(strata_open(path, 1) == 0);

    /* 2. Multi-DB CRUD + blobs + PATCH_ADD */
    int64_t db_notes = strata_create_db("notes");
    EXPECT(db_notes > 0);
    EXPECT(strata_use_db("notes") == db_notes);

    const char *msg = "hello embedded strata library";
    EXPECT(strata_put(db_notes, 1, 100, 200, msg, (int64_t)strlen(msg)) == 0);
    EXPECT(strata_patch_add(db_notes, 1, 2, 50) == 0);

    int64_t k1 = 0, k2 = 0, blen = 0;
    char buf[128] = {0};
    EXPECT(strata_get(db_notes, 1, &k1, &k2, buf, sizeof(buf) - 1, &blen) == 0);
    EXPECT(k1 == 100 && k2 == 250 && blen == (int64_t)strlen(msg));
    EXPECT(strcmp(buf, msg) == 0);

    /* Isolation: default DB (0) must not see notes DB key 1 */
    EXPECT(strata_get(0, 1, &k1, &k2, NULL, 0, NULL) == 404);

    /* 3. Multi-word FTS search */
    int64_t hits[8] = {0};
    EXPECT(strata_fts_search(db_notes, "embedded library", 16, hits, 8) == 1);
    EXPECT(hits[0] == 1);

    /* 4. SSI MVCC write-skew detection */
    EXPECT(strata_put(0, 10, 1, 0, NULL, 0) == 0);
    EXPECT(strata_put(0, 20, 1, 0, NULL, 0) == 0);
    int64_t t1 = strata_tx_begin();
    int64_t t2 = strata_tx_begin();
    EXPECT(t1 > 0 && t2 > 0);
    EXPECT(strata_tx_read(t1, 0, 10, &k1, &k2) == 0);
    EXPECT(strata_tx_read(t2, 0, 20, &k1, &k2) == 0);
    EXPECT(strata_tx_write(t1, 0, 20, 2, 0) == 0);
    EXPECT(strata_tx_write(t2, 0, 10, 2, 0) == 0);
    int64_t c1 = strata_tx_commit(t1);
    int64_t c2 = strata_tx_commit(t2);
    EXPECT((c1 == 0 && c2 == 409) || (c1 == 409 && c2 == 0)); /* write-skew prevented! */

    /* 5. TTL expiry */
    EXPECT(strata_put(0, 99, 7, 8, NULL, 0) == 0);
    EXPECT(strata_set_ttl(0, 99, 50) == 0);
    usleep(80000);
    EXPECT(strata_get(0, 99, &k1, &k2, NULL, 0, NULL) == 404);

    /* 6. Checkpoint, close, and reopen to verify durability */
    EXPECT(strata_checkpoint() == 0);
    EXPECT(strata_close() == 0);

    EXPECT(strata_open(path, 0) == 0);
    EXPECT(strata_use_db("notes") == db_notes);
    memset(buf, 0, sizeof(buf));
    EXPECT(strata_get(db_notes, 1, &k1, &k2, buf, sizeof(buf) - 1, &blen) == 0);
    EXPECT(k1 == 100 && k2 == 250 && strcmp(buf, msg) == 0);
    EXPECT(strata_fts_search(db_notes, "embedded library", 16, hits, 8) == 1);
    int64_t winner_key = (c1 == 0) ? 20 : 10;
    EXPECT(strata_get(0, winner_key, &k1, &k2, NULL, 0, NULL) == 0 && k1 == 2);

    /* 6b. Relational API: CHECK, UNIQUE, FK CASCADE, views, query, group-by, auto-index */
    int64_t db_rel = strata_create_db("rel");
    EXPECT(db_rel > 0);
    EXPECT(strata_add_constraint(db_rel, STRATA_CONS_CHECK, 1, STRATA_FLT_GE, 10) == 0);
    EXPECT(strata_add_constraint(db_rel, STRATA_CONS_UNIQUE, 1, 0, 0) == 0);
    EXPECT(strata_add_constraint(db_rel, STRATA_CONS_FK, 2, 0, STRATA_FK_CASCADE) == 0);

    EXPECT(strata_put(db_rel, 1, 5, 0, NULL, 0) == 409);    /* CHECK k1 >= 10 */
    EXPECT(strata_put(db_rel, 1, 100, 0, NULL, 0) == 0);    /* parent row */
    EXPECT(strata_put(db_rel, 2, 100, 1, NULL, 0) == 409);  /* UNIQUE k1 violation */
    EXPECT(strata_put(db_rel, 2, 200, 999, NULL, 0) == 409);/* FK missing parent 999 */
    EXPECT(strata_put(db_rel, 2, 200, 1, NULL, 0) == 0);    /* child -> parent 1 */
    EXPECT(strata_put(db_rel, 3, 300, 1, NULL, 0) == 0);    /* child -> parent 1 */
    EXPECT(strata_delete(db_rel, 1) == 0);                  /* ON DELETE CASCADE */
    EXPECT(strata_get(db_rel, 2, &k1, &k2, NULL, 0, NULL) == 404);
    EXPECT(strata_get(db_rel, 3, &k1, &k2, NULL, 0, NULL) == 404);

    /* Query, ORDER BY DESC, LIMIT, GROUP BY, Views, and adaptive secondary auto-index */
    int64_t db_q = strata_create_db("analytics");
    EXPECT(db_q > 0);
    for (int64_t i = 1; i <= 20; i++) {
        /* k1 = category (1 or 2), k2 = amount (i * 10) */
        EXPECT(strata_put(db_q, i, (i % 2) + 1, i * 10, NULL, 0) == 0);
    }
    strata_row_t qrows[16];
    /* Trigger adaptive auto-index on k1 after repeated filtered scans */
    for (int r = 0; r < 6; r++) {
        int64_t qn = strata_query(db_q, 1, STRATA_FLT_EQ, 2, 2, 1, 3, -1, qrows, 16);
        EXPECT(qn == 3);
        EXPECT(qrows[0].key == 19 && qrows[0].k2 == 190);
        EXPECT(qrows[1].key == 17 && qrows[1].k2 == 170);
        EXPECT(qrows[2].key == 15 && qrows[2].k2 == 150);
    }
    EXPECT(strata_auto_index_count(db_q) >= 1);

    /* GROUP BY k1, SUM(k2): category 1 (even keys 2..20 -> count 10, sum 1100),
     *                       category 2 (odd keys  1..19 -> count 10, sum 1000) */
    strata_row_t grows[8];
    int64_t gn = strata_group_by(db_q, 0, STRATA_FLT_NONE, 0, 1, 2, grows, 8);
    EXPECT(gn == 2);
    EXPECT(grows[0].key == 1 && grows[0].k1 == 10 && grows[0].k2 == 1100);
    EXPECT(grows[1].key == 2 && grows[1].k1 == 10 && grows[1].k2 == 1000);

    /* Named filtered view */
    EXPECT(strata_define_view(db_q, "high_amt", 2, STRATA_FLT_GE, 180) > 0);
    int64_t vn = strata_read_view(db_q, "high_amt", -1, qrows, 16);
    EXPECT(vn == 3 && qrows[0].key == 18 && qrows[1].key == 19 && qrows[2].key == 20);
    EXPECT(strata_drop_view(db_q, "high_amt") == 0);
    EXPECT(strata_read_view(db_q, "high_amt", -1, qrows, 16) == -404);

    /* 7. In-process embedded throughput smoke benchmark (1,000,000 GETs) */
    const int N = 1000000;
    double t0 = now_sec();
    for (int i = 0; i < N; i++) {
        int64_t rc = strata_get(0, winner_key, &k1, &k2, NULL, 0, NULL);
        EXPECT(rc == 0 && k1 == 2);
    }
    double dt = now_sec() - t0;
    printf("[PASS] Embedded C library mode (CRUD, blobs, FTS, SSI, TTL, CHECK/UNIQUE/FK, views, query/group-by/auto-index, reopen)\n");
    printf("[BENCH] Embedded C strata_get: %.2f Mops/s (%d ops in %.1f ms)\n",
           (N / dt) / 1e6, N, dt * 1000.0);

    EXPECT(strata_close() == 0);
    char cmd[320];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    (void)system(cmd);
    return 0;
}
