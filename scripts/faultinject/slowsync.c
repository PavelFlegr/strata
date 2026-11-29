/* LD_PRELOAD shim: while the file $SLOW_TRIGGER exists, fdatasync of a file whose
 * path contains $SLOW_PATTERN takes $SLOW_MS longer (a slow disk).
 *
 * Build: gcc -shared -fPIC -O1 -o slowsync.so slowsync.c -ldl
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int fdatasync(int fd) {
    static int (*real)(int);
    if (!real) real = (int (*)(int))dlsym(RTLD_NEXT, "fdatasync");
    const char *trigger = getenv("SLOW_TRIGGER");
    const char *pattern = getenv("SLOW_PATTERN");
    const char *ms = getenv("SLOW_MS");
    if (trigger && pattern && ms && access(trigger, F_OK) == 0) {
        char link[64], path[4096];
        snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
        ssize_t n = readlink(link, path, sizeof path - 1);
        if (n > 0) {
            path[n] = 0;
            if (strstr(path, pattern)) usleep(atoi(ms) * 1000);
        }
    }
    return real(fd);
}
