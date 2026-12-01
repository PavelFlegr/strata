/* strata_get_many and the open/close gate:
 *  - strata_get_many returns what strata_get returns for every key (found, missing, bad
 *    key, NULL outputs), on the prefetching path and on the row-by-row path (TTLs);
 *  - strata_close racing 8 threads of strata_get: every call either reads a correct row or
 *    gets 503, and nothing crashes (calls count themselves with plain stores; close uses
 *    membarrier);
 *  - a forked child, which inherits the parent's in-flight slots, can open and close. */
#include "strata.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define DIR "build/embedded_gate_batch_test.data"
#define ROWS 5000
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static void same_as_get(const int64_t *keys, int n) {
    int64_t k1[64], k2[64], rc[64];
    CHECK(strata_get_many(0, keys, n, k1, k2, rc) == 0);
    for (int i = 0; i < n; i++) {
        int64_t a = -7, b = -7;
        int64_t r = strata_get(0, keys[i], &a, &b, NULL, 0, NULL);
        CHECK(r == rc[i]);
        if (r == 0) CHECK(a == k1[i] && b == k2[i]);
    }
    int64_t rc2[64];
    CHECK(strata_get_many(0, keys, n, NULL, NULL, rc2) == 0);
    for (int i = 0; i < n; i++) CHECK(rc2[i] == rc[i]);
}

static volatile int stop;
static long ok_gets, closed_gets, bad_gets;
static void *reader(void *arg) {
    unsigned long r = (unsigned long)arg * 7919 + 1;
    long ok = 0, closed = 0, bad = 0;
    while (!stop) {
        r = r * 6364136223846793005UL + 1;
        int64_t key = (int64_t)(r % ROWS) + 1, k1 = 0;
        int64_t rc = strata_get(0, key, &k1, NULL, NULL, 0, NULL);
        if (rc == 0) { ok++; if (k1 != key * 2) bad++; }
        else if (rc == 503) closed++;
        else bad++;
    }
    __atomic_add_fetch(&ok_gets, ok, __ATOMIC_RELAXED);
    __atomic_add_fetch(&closed_gets, closed, __ATOMIC_RELAXED);
    __atomic_add_fetch(&bad_gets, bad, __ATOMIC_RELAXED);
    return NULL;
}

int main(void) {
    CHECK(system("rm -rf " DIR " && mkdir -p " DIR) == 0);
    CHECK(strata_open(DIR "/d.img", 0) == 0);
    for (int64_t k = 1; k <= ROWS; k++) CHECK(strata_put(0, k, k * 2, k + 1, NULL, 0) == 0);

    int64_t keys[64];
    for (int i = 0; i < 64; i++) keys[i] = (int64_t)(i * 97) % (ROWS + 50) + 1; /* some missing */
    keys[3] = -5;                    /* bad keys */
    keys[9] = (int64_t)1 << 50;
    same_as_get(keys, 64);
    int64_t rc[64];
    CHECK(strata_get_many(0, keys, -1, NULL, NULL, rc) == 400);
    CHECK(strata_get_many(0, NULL, 1, NULL, NULL, rc) == 400);
    CHECK(strata_get_many(9, keys, 1, NULL, NULL, rc) == 404);
    CHECK(strata_get_many(0, keys, 0, NULL, NULL, rc) == 0);
    CHECK(strata_set_ttl(0, 1, 3600000) == 0); /* any TTL: the row-by-row path */
    same_as_get(keys, 64);
    puts("[PASS] strata_get_many matches strata_get (prefetching and row-by-row paths)");

    pthread_t t[8];
    for (long i = 0; i < 8; i++) CHECK(pthread_create(&t[i], NULL, reader, (void *)i) == 0);
    for (int i = 0; i < 100; i++) {
        usleep(2000);
        CHECK(strata_close() == 0);
        usleep(500);
        CHECK(strata_open(DIR "/d.img", 0) == 0);
    }
    stop = 1;
    for (int i = 0; i < 8; i++) pthread_join(t[i], NULL);
    CHECK(bad_gets == 0 && ok_gets > 0 && closed_gets > 0);
    puts("[PASS] strata_close racing 8 reader threads: every call read a correct row or got 503");

    CHECK(strata_close() == 0);
    pid_t pid = fork();
    if (pid == 0) {
        if (strata_open(DIR "/d.img", 0) != 0) _exit(2);
        int64_t k1 = 0;
        if (strata_get(0, 5, &k1, NULL, NULL, 0, NULL) != 0 || k1 != 10) _exit(3);
        if (strata_close() != 0) _exit(4);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    puts("[PASS] a forked child opens, reads and closes");
    return 0;
}
