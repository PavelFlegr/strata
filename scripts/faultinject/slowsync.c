/* LD_PRELOAD shim: while the file $SLOW_TRIGGER exists, fdatasync/fsync of a file
 * whose path contains $SLOW_PATTERN takes $SLOW_MS longer (a slow disk).
 * If $SLOW_RECORD is set, every delay, once slept, appends the delayed file's path
 * and a newline to that file, so a test can tell the slow path really ran.
 *
 * Build: gcc -shared -fPIC -O2 -Wall -o slowsync.so slowsync.c -ldl
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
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

/* The whole line in one O_APPEND write, so lines from concurrent threads (or
 * several processes sharing the record) don't interleave. The record file is
 * never synced, so recording can't recurse into the delay. */
static void record_delay(const char *path) {
    const char *record = getenv("SLOW_RECORD");
    if (!record || !*record) return;
    char line[4097];
    int len = snprintf(line, sizeof line, "%s\n", path);
    if (len <= 0 || len >= (int)sizeof line) return;
    int rfd = open(record, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
    if (rfd < 0) return;
    ssize_t written = write(rfd, line, (size_t)len);
    (void)written;
    close(rfd);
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
                    record_delay(path);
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
