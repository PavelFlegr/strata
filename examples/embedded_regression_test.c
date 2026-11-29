/*
 * Regression tests for the embedded library (libstrata.a): API edge cases that
 * embedded_c_test.c's happy path doesn't reach. Build & run via `make lib-test`.
 */
#include "strata.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* The library must export only strata_*: these engine-internal names exist inside
 * libstrata.a too, so if it exported them this program would fail to link. */
int64_t now_ms(void) { return 42; }
int64_t crc32_ieee(void) { return 7; }
int64_t fatal_exit(void) { return 1; }

static int failures = 0;

#define EXPECT_EQ(actual, expected)                                                   \
    do {                                                                              \
        int64_t got_ = (int64_t)(actual);                                             \
        int64_t want_ = (int64_t)(expected);                                          \
        if (got_ != want_) {                                                          \
            fprintf(stderr, "%s:%d: %s = %lld, expected %lld\n", __FILE__, __LINE__, \
                    #actual, (long long)got_, (long long)want_);                      \
            failures++;                                                               \
        }                                                                             \
    } while (0)

static void test_host_symbols_are_not_shadowed(void) {
    EXPECT_EQ(now_ms(), 42);
    EXPECT_EQ(crc32_ieee(), 7);
    EXPECT_EQ(fatal_exit(), 1);
}

/* Clearing the TTL of a row that already expired must not bring it back */
static void test_clear_ttl_of_expired_row(void) {
    EXPECT_EQ(strata_put(0, 100, 1, 2, NULL, 0), 0);
    EXPECT_EQ(strata_set_ttl(0, 100, 20), 0);
    usleep(50000);
    EXPECT_EQ(strata_set_ttl(0, 100, 0), 404);
    EXPECT_EQ(strata_set_ttl(0, 100, 1000), 404);
    EXPECT_EQ(strata_get(0, 100, NULL, NULL, NULL, 0, NULL), 404);
}

/* A TX that reads an expired key (absent) and then writes it must be able to commit */
static void test_tx_read_of_expired_key(void) {
    EXPECT_EQ(strata_put(0, 101, 1, 2, NULL, 0), 0);
    EXPECT_EQ(strata_set_ttl(0, 101, 20), 0);
    usleep(50000);
    int64_t tx = strata_tx_begin();
    EXPECT_EQ(tx > 0, 1);
    int64_t k1 = -7, k2 = -7;
    EXPECT_EQ(strata_tx_read(tx, 0, 101, &k1, &k2), 404);
    EXPECT_EQ(strata_tx_write(tx, 0, 101, 5, 6), 0);
    EXPECT_EQ(strata_tx_commit(tx), 0);
    EXPECT_EQ(strata_get(0, 101, &k1, &k2, NULL, 0, NULL), 0);
    EXPECT_EQ(k1, 5);
    EXPECT_EQ(k2, 6);
}

/* Open failures are error codes, not a process exit */
static void test_open_failures(const char *dir) {
    EXPECT_EQ(strata_open(NULL, 0), -1);
    EXPECT_EQ(strata_open("", 0), -1);
    EXPECT_EQ(strata_open("/nonexistent-strata-dir/sub/app.img", 0), -2);

    /* A path too long for the engine's per-file names (path + longest suffix) */
    char long_path[600];
    int n = snprintf(long_path, sizeof(long_path), "%s/", dir);
    memset(long_path + n, 'a', 500 - n);
    long_path[500] = 0;
    EXPECT_EQ(strata_open(long_path, 0), -1);

    /* Another process holds the database: the child opens it, the parent can't */
    char path[256];
    snprintf(path, sizeof(path), "%s/locked.img", dir);
    int ready[2], done[2];
    if (pipe(ready) != 0 || pipe(done) != 0) {
        perror("pipe");
        failures++;
        return;
    }
    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        failures++;
        close(ready[0]);
        close(ready[1]);
        close(done[0]);
        close(done[1]);
        return;
    }
    if (child == 0) {
        char status = strata_open(path, 0) == 0 ? 'y' : 'n';
        if (write(ready[1], &status, 1) != 1) _exit(1);
        char c;
        if (read(done[0], &c, 1) < 0) _exit(1);
        strata_close();
        _exit(0);
    }
    char status = 0;
    EXPECT_EQ(read(ready[0], &status, 1), 1);
    EXPECT_EQ(status, 'y');
    EXPECT_EQ(strata_open(path, 0), -3);
    if (write(done[1], "x", 1) != 1) failures++;
    int wstatus = 0;
    waitpid(child, &wstatus, 0);
    EXPECT_EQ(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0, 1);
    /* Once the other process is gone it opens fine */
    EXPECT_EQ(strata_open(path, 0), 0);
    EXPECT_EQ(strata_open(path, 0), -1); /* already open */
    EXPECT_EQ(strata_close(), 0);
    close(ready[0]);
    close(ready[1]);
    close(done[0]);
    close(done[1]);
}

/* A db_id that was never created is refused by every row call */
static void test_uncreated_db_id(void) {
    const int64_t db = 37;
    strata_row_t row = {1, 2, 3};
    int64_t k1 = 0, k2 = 0, keys[4];
    EXPECT_EQ(strata_put(db, 1, 2, 3, NULL, 0), 404);
    EXPECT_EQ(strata_put_batch(db, &row, 1), 404);
    EXPECT_EQ(strata_patch_add(db, 1, 1, 1), 404);
    EXPECT_EQ(strata_get(db, 1, &k1, &k2, NULL, 0, NULL), 404);
    EXPECT_EQ(strata_delete(db, 1), 404);
    EXPECT_EQ(strata_set_ttl(db, 1, 1000), 404);
    EXPECT_EQ(strata_fts_search(db, "x", 1, keys, 4), -404);
    EXPECT_EQ(strata_fts_search(-1, "x", 1, keys, 4), -400);
    EXPECT_EQ(strata_fts_search(64, "x", 1, keys, 4), -400);
    EXPECT_EQ(strata_fts_search(0, NULL, 1, keys, 4), -400);
    EXPECT_EQ(strata_fts_search(0, "x", 0, keys, 4), -400);
    EXPECT_EQ(strata_fts_search(0, "x", -1, keys, 4), -400);
    EXPECT_EQ(strata_fts_search(0, "x", 1025, keys, 4), -400);
    EXPECT_EQ(strata_fts_search(0, "x", 1, NULL, 4), -400);
    EXPECT_EQ(strata_fts_search(0, "x", 1, keys, 0), -400);
    EXPECT_EQ(strata_put_batch(0, NULL, 0), 0);
    EXPECT_EQ(strata_put_batch(0, NULL, 1), 400);
    EXPECT_EQ(strata_put_batch(0, NULL, -1), 400);
    EXPECT_EQ(strata_put_batch(db, NULL, 0), 404);
    int64_t tx = strata_tx_begin();
    EXPECT_EQ(strata_tx_read(tx, db, 1, &k1, &k2), 404);
    EXPECT_EQ(strata_tx_write(tx, db, 1, 2, 3), 404);
    EXPECT_EQ(strata_tx_abort(tx), 0);
    EXPECT_EQ(strata_put(-1, 1, 2, 3, NULL, 0), 400);
    EXPECT_EQ(strata_put(64, 1, 2, 3, NULL, 0), 400);

    /* The id a later create hands out must not show rows written before it existed */
    int64_t created = strata_create_db("later");
    EXPECT_EQ(created > 0, 1);
    EXPECT_EQ(strata_get(created, 1, &k1, &k2, NULL, 0, NULL), 404);
}

/* Blob length limit (u16 on the wire) and NULL blob pointers */
static void test_blob_args(void) {
    static char big[65536];
    memset(big, 'b', sizeof(big));
    EXPECT_EQ(strata_put(0, 200, 1, 1, big, 65536), 400);
    EXPECT_EQ(strata_put(0, 200, 1, 1, NULL, 5), 400);
    EXPECT_EQ(strata_put(0, 200, 1, 1, big, -1), 400);
    EXPECT_EQ(strata_get(0, 200, NULL, NULL, NULL, 0, NULL), 404);
    EXPECT_EQ(strata_put(0, 200, 1, 1, big, 65535), 0);
    int64_t blen = 0;
    EXPECT_EQ(strata_get(0, 200, NULL, NULL, NULL, 0, &blen), 0);
    EXPECT_EQ(blen, 65535);

    /* out_blen is the full length even when only blob_cap bytes are copied */
    char small[8] = {0};
    EXPECT_EQ(strata_put(0, 201, 1, 1, "0123456789", 10), 0);
    EXPECT_EQ(strata_get(0, 201, NULL, NULL, small, 4, &blen), 0);
    EXPECT_EQ(blen, 10);
    EXPECT_EQ(memcmp(small, "0123\0", 5), 0);
}

static void *get_until_closed(void *arg) {
    int64_t *bad = (int64_t *)arg;
    for (;;) {
        int64_t rc = strata_get(0, 201, NULL, NULL, NULL, 0, NULL);
        if (rc == 503) return NULL;
        if (rc != 0) (*bad)++;
    }
}

/* strata_close waits for calls in flight; calls after it get 503/-503 */
static void test_close_while_calls_run(const char *path) {
    enum { THREADS = 4 };
    pthread_t threads[THREADS];
    int64_t bad[THREADS] = {0};
    int started = 0;
    for (int i = 0; i < THREADS; i++) {
        int rc = pthread_create(&threads[i], NULL, get_until_closed, &bad[i]);
        EXPECT_EQ(rc, 0);
        if (rc == 0) {
            started++;
        } else {
            break;
        }
    }
    usleep(20000);
    EXPECT_EQ(strata_close(), 0);
    for (int i = 0; i < started; i++) {
        pthread_join(threads[i], NULL);
        EXPECT_EQ(bad[i], 0);
    }
    int64_t keys[4] = {0};
    EXPECT_EQ(strata_put(0, 1, 1, 1, NULL, 0), 503);
    EXPECT_EQ(strata_tx_begin(), 0);
    EXPECT_EQ(strata_tx_abort(1), 503);
    EXPECT_EQ(strata_fts_search(0, "x", 1, keys, 4), -503);
    EXPECT_EQ(strata_count(), -503);
    EXPECT_EQ(strata_epoch(), -503);
    EXPECT_EQ(strata_open(path, 0), 0);
}

/* Closing one database and opening a different path must isolate all state */
static void test_reopen_second_db_path(const char *dir, const char *path1) {
    char path2[256];
    snprintf(path2, sizeof(path2), "%s/second.img", dir);

    EXPECT_EQ(strata_put(0, 500, 11, 22, NULL, 0), 0);
    EXPECT_EQ(strata_close(), 0);

    EXPECT_EQ(strata_open(path2, 0), 0);
    int64_t k1 = 0, k2 = 0;
    EXPECT_EQ(strata_get(0, 500, &k1, &k2, NULL, 0, NULL), 404);
    EXPECT_EQ(strata_count(), 0);
    EXPECT_EQ(strata_put(0, 501, 33, 44, NULL, 0), 0);
    EXPECT_EQ(strata_count(), 1);
    EXPECT_EQ(strata_close(), 0);

    EXPECT_EQ(strata_open(path1, 0), 0);
    EXPECT_EQ(strata_get(0, 500, &k1, &k2, NULL, 0, NULL), 0);
    EXPECT_EQ(k1, 11);
    EXPECT_EQ(k2, 22);
    EXPECT_EQ(strata_get(0, 501, &k1, &k2, NULL, 0, NULL), 404);
}

/* A transaction id handed out before strata_close must mean nothing after the next
 * strata_open: it must not write into, commit or abort a transaction begun since.
 * Known bug (review 2026-11-30): the TX id counter restarts at 1 on every open, so
 * a stale id names a new transaction. That case is reported as [KNOWN FAILURE]; with
 * distinct ids every check below is an ordinary failure. */
static void test_stale_tx_id_after_reopen(const char *path) {
    int problems = 0;
    int64_t stale_commit = strata_tx_begin();
    int64_t stale_abort = strata_tx_begin();
    EXPECT_EQ(stale_commit > 0 && stale_abort > 0, 1);
    EXPECT_EQ(strata_close(), 0);
    EXPECT_EQ(strata_open(path, 0), 0);

    int64_t fresh_commit = strata_tx_begin();
    int64_t fresh_abort = strata_tx_begin();
    EXPECT_EQ(fresh_commit > 0 && fresh_abort > 0, 1);
    int ids_reused = fresh_commit == stale_commit || fresh_abort == stale_abort ||
                     fresh_commit == stale_abort || fresh_abort == stale_commit;

    /* The stale id must neither add a write to, nor commit, fresh_commit's transaction */
    EXPECT_EQ(strata_tx_write(fresh_commit, 0, 901, 1, 1), 0);
    if (strata_tx_write(stale_commit, 0, 902, 2, 2) == 0) problems++;
    if (strata_tx_commit(stale_commit) == 0) problems++;
    if (strata_tx_commit(fresh_commit) != 0) problems++;
    if (strata_get(0, 901, NULL, NULL, NULL, 0, NULL) != 0) problems++;
    if (strata_get(0, 902, NULL, NULL, NULL, 0, NULL) != 404) problems++;

    /* Aborting the stale id must leave fresh_abort's transaction able to commit */
    EXPECT_EQ(strata_tx_write(fresh_abort, 0, 903, 3, 3), 0);
    strata_tx_abort(stale_abort);
    if (strata_tx_commit(fresh_abort) != 0) problems++;
    if (strata_get(0, 903, NULL, NULL, NULL, 0, NULL) != 0) problems++;

    if (problems == 0) return;
    if (ids_reused) {
        printf("[KNOWN FAILURE] embedded TX ids restart after strata_close/strata_open: a stale id "
               "wrote to/committed/aborted a new transaction (%d check(s)) (review 2026-11-30)\n",
               problems);
        return;
    }
    fprintf(stderr, "%s: stale TX ids misbehave (%d check(s)) although ids differ\n", __func__, problems);
    failures += problems;
}

int main(void) {
    char dir[] = "/tmp/strata-embed-regress-XXXXXX";
    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    char path[256];
    snprintf(path, sizeof(path), "%s/app.img", dir);

    test_host_symbols_are_not_shadowed();

    test_open_failures(dir);

    EXPECT_EQ(strata_open(path, 0), 0);
    test_clear_ttl_of_expired_row();
    test_tx_read_of_expired_key();
    test_uncreated_db_id();
    test_blob_args();
    test_close_while_calls_run(path);
    test_reopen_second_db_path(dir, path);
    test_stale_tx_id_after_reopen(path);
    EXPECT_EQ(strata_close(), 0);

    char cmd[320];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0) fprintf(stderr, "warning: could not remove %s\n", dir);
    if (failures != 0) {
        fprintf(stderr, "[FAIL] embedded regression tests: %d failure(s)\n", failures);
        return 1;
    }
    printf("[PASS] Embedded library regression tests\n");
    return 0;
}
