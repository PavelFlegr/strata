/* LD_PRELOAD shim: while the file $SLOW_TRIGGER exists, fdatasync/fsync of a file
 * whose path contains $SLOW_PATTERN takes $SLOW_MS longer (a slow disk).
 *
 * Build: gcc -shared -fPIC -O2 -Wall -o slowsync.so slowsync.c -ldl
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int (*real_fdatasync)(int);
static int (*real_fsync)(int);

__attribute__((constructor)) static void init_slowsync(void) {
    real_fdatasync = (int (*)(int))dlsym(RTLD_NEXT, "fdatasync");
    real_fsync = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
}

static void maybe_delay(int fd) {
    int saved = errno;
    const char *trigger = getenv("SLOW_TRIGGER");
    const char *pattern = getenv("SLOW_PATTERN");
    const char *ms_str = getenv("SLOW_MS");
    if (trigger && pattern && ms_str && access(trigger, F_OK) == 0) {
        char link[64], path[4096];
        snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
        ssize_t n = readlink(link, path, sizeof path - 1);
        if (n > 0) {
            path[n] = 0;
            if (strstr(path, pattern)) {
                char *end = NULL;
                long long ms = strtoll(ms_str, &end, 10);
                if (end != ms_str && ms > 0) {
                    struct timespec req, rem;
                    req.tv_sec = (time_t)(ms / 1000);
                    req.tv_nsec = (long)((ms % 1000) * 1000000LL);
                    while (nanosleep(&req, &rem) == -1 && errno == EINTR)
                        req = rem;
                }
            }
        }
    }
    errno = saved;
}

int fdatasync(int fd) {
    if (!real_fdatasync) real_fdatasync = (int (*)(int))dlsym(RTLD_NEXT, "fdatasync");
    maybe_delay(fd);
    return real_fdatasync(fd);
}

int fsync(int fd) {
    if (!real_fsync) real_fsync = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
    maybe_delay(fd);
    return real_fsync(fd);
}
