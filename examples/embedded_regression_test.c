/*
 * Regression tests for the embedded library (libstrata.a): API edge cases that
 * embedded_c_test.c's happy path doesn't reach. Build & run via `make lib-test`.
 */
#include "strata.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

int main(void) {
    char dir[] = "/tmp/strata-embed-regress-XXXXXX";
    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    char path[256];
    snprintf(path, sizeof(path), "%s/app.img", dir);

    test_host_symbols_are_not_shadowed();

    EXPECT_EQ(strata_open(path, 0), 0);
    test_clear_ttl_of_expired_row();
    test_tx_read_of_expired_key();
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
