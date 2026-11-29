/*
 * Regression tests for the embedded library (libstrata.a): API edge cases that
 * embedded_c_test.c's happy path doesn't reach. Build & run via `make lib-test`.
 */
#include "strata.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

int main(void) {
    test_host_symbols_are_not_shadowed();
    if (failures != 0) {
        fprintf(stderr, "[FAIL] embedded regression tests: %d failure(s)\n", failures);
        return 1;
    }
    printf("[PASS] Embedded library regression tests\n");
    return 0;
}
