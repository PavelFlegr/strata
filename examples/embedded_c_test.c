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

    /* 7. In-process embedded throughput smoke benchmark (1,000,000 GETs) */
    const int N = 1000000;
    double t0 = now_sec();
    for (int i = 0; i < N; i++) {
        int64_t rc = strata_get(0, winner_key, &k1, &k2, NULL, 0, NULL);
        EXPECT(rc == 0 && k1 == 2);
    }
    double dt = now_sec() - t0;
    printf("[PASS] Embedded C library mode (CRUD, blobs, FTS, SSI write-skew, TTL, close/reopen)\n");
    printf("[BENCH] Embedded C strata_get: %.2f Mops/s (%d ops in %.1f ms)\n",
           (N / dt) / 1e6, N, dt * 1000.0);

    EXPECT(strata_close() == 0);
    char cmd[320];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    (void)system(cmd);
    return 0;
}
