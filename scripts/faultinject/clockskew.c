/* LD_PRELOAD shim: CLOCK_REALTIME runs SKEW_MS milliseconds off (negative = behind),
 * to give cluster members disagreeing wall clocks. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <time.h>
static int (*real_cg)(clockid_t, struct timespec *);
static long long off_ns;
__attribute__((constructor)) static void init(void) {
    real_cg = dlsym(RTLD_NEXT, "clock_gettime");
    const char *e = getenv("SKEW_MS");
    off_ns = e ? atoll(e) * 1000000LL : 0;
}
int clock_gettime(clockid_t c, struct timespec *ts) {
    if (!real_cg) real_cg = dlsym(RTLD_NEXT, "clock_gettime");
    int r = real_cg(c, ts);
    if (r == 0 && c == CLOCK_REALTIME && off_ns) {
        long long ns = (long long)ts->tv_sec * 1000000000LL + ts->tv_nsec + off_ns;
        ts->tv_sec = ns / 1000000000LL; ts->tv_nsec = ns % 1000000000LL;
    }
    return r;
}
