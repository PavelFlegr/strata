/* faultfs: LD_PRELOAD disk fault injection and power-loss simulation.
 *
 * Build: gcc -shared -fPIC -O1 -o faultfs.so faultfs.c -ldl -lpthread
 *
 * Only files under $FAULTFS_DIR are touched; everything else passes straight through.
 *
 * Rules ($FAULTFS_RULES, armed from process start; or the contents of the file named
 * by $FAULTFS_ARM, armed the first time that file is seen, so call counting starts
 * at a point the test chooses): ';'-separated "op:glob:nth[+]:action".
 *   op      open pread pwrite fdatasync fsync ftruncate rename unlink msync
 *   glob    fnmatch on the basename (rename: of the destination); "@dir" = a directory
 *   nth     1-based count of matching calls since arming; "+" = that call and all later
 *   action  err        fail with EIO, the call is not performed
 *           errdrop    (sync) discard the file's unsynced data, then fail with EIO
 *           enospc     fail with ENOSPC
 *           short      (pwrite) write half and report it; later calls are normal
 *           shortfail  (pwrite) write half and report it; the file's next pwrite fails
 *           kill       die before the call
 *           killafter  die after performing the call
 *           torn       (pwrite) write half, then die
 *           stall      sleep 2 s before the call; other calls proceed meanwhile
 *
 * Dying: with FAULTFS_POWERLOSS=1 everything not yet durable is discarded first (data
 * written since the file's last successful fsync/fdatasync, and renames, file
 * creations and unlinks since the last directory fsync), except files matching a glob
 * in the comma-separated FAULTFS_KEEP (models the kernel having written back some
 * files but not others). Otherwise the page cache survives, as with SIGKILL. SIGUSR2
 * always simulates power loss.
 *
 * $FAULTFS_TRACE: every armed call is appended as "op basename", every rule that
 * fires as "FIRED rule".
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MAX_RULES 16
#define MAX_FDS 4096
#define MAX_FILES 512
#define MAX_DIROPS 1024

/* The functions are declared returning long so the full return register is under our
 * control: callers that compare it as 64-bit must see exactly what glibc gives them.
 * glibc's rename/ftruncate/unlink stubs return -1 as 0x00000000ffffffff, the others
 * as a full -1. */
#define FAIL_FULL (-1L)
#define FAIL_INT ((long)0xffffffffUL)

enum { DIROP_RENAME = 1, DIROP_CREATE = 2, DIROP_UNLINK = 3 };

typedef struct { char op[12]; char glob[128]; long nth; int plus; char action[12]; long seen; } Rule;
typedef struct Undo { struct Undo *next; off_t off; off_t old_size; size_t len; char data[]; } Undo;
typedef struct { dev_t dev; ino_t ino; int fd; int fail_next_write; char path[PATH_MAX]; Undo *undo; } File;
typedef struct { int kind; char from[PATH_MAX]; char to[PATH_MAX]; char backup[PATH_MAX + 24]; } DirOp;

static int (*real_open)(const char *, int, ...);
static int (*real_close)(int);
static long (*real_pread)(int, void *, size_t, off_t);
static long (*real_pwrite)(int, const void *, size_t, off_t);
static int (*real_fdatasync)(int);
static int (*real_fsync)(int);
static int (*real_ftruncate)(int, off_t);
static int (*real_rename)(const char *, const char *);
static int (*real_unlink)(const char *);
static int (*real_msync)(void *, size_t, int);

static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static char root[PATH_MAX];
static char *fd_path[MAX_FDS];
static Rule rules[MAX_RULES];
static int nrules, armed, powerloss, trace_fd = -1;
static const char *arm_file, *keep_globs;
static File files[MAX_FILES];
static int nfiles;
static DirOp dirops[MAX_DIROPS];
static int ndirops, backup_seq;

static void die(const char *msg) {
    syscall(SYS_write, 2, "faultfs: ", 9);
    syscall(SYS_write, 2, msg, strlen(msg));
    syscall(SYS_write, 2, "\n", 1);
    syscall(SYS_exit_group, 97);
}

static const char *base_name(const char *path) {
    const char *s = strrchr(path, '/');
    return s ? s + 1 : path;
}

static int in_root(const char *path) {
    size_t n = strlen(root);
    return n && strncmp(path, root, n) == 0 && (path[n] == '/' || path[n] == 0);
}

static int is_dir(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static void trace(const char *a, const char *b) {
    char line[512];
    if (trace_fd < 0) return;
    int n = snprintf(line, sizeof line, "%s %s\n", a, b);
    if (n < 0) die("trace format failed");
    size_t len = (size_t)n >= sizeof line ? sizeof line - 1 : (size_t)n;
    if (syscall(SYS_write, trace_fd, line, len) != (long)len) die("trace write failed");
}

static void parse_rules(const char *spec) {
    char *copy = strdup(spec), *save = NULL;
    for (char *tok = strtok_r(copy, ";\n", &save); tok; tok = strtok_r(NULL, ";\n", &save)) {
        Rule *r = &rules[nrules];
        char nth[24];
        if (nrules == MAX_RULES || sscanf(tok, "%11[^:]:%127[^:]:%23[^:]:%11s", r->op, r->glob, nth, r->action) != 4)
            die("bad rule");
        r->nth = atol(nth);
        r->plus = strchr(nth, '+') != NULL;
        nrules++;
    }
    free(copy);
}

static void check_armed(void) {
    if (armed || !arm_file) return;
    char buf[2048];
    long fd = real_open(arm_file, O_RDONLY);
    if (fd < 0) return;
    long n = syscall(SYS_read, (int)fd, buf, sizeof buf - 1);
    real_close((int)fd);
    if (n < 0) die("cannot read the arm file");
    buf[n] = 0;
    parse_rules(buf);
    armed = 1;
}

/* Returns the action to inject into this call, or NULL. Caller holds mtx. */
static const char *match(const char *op, const char *path) {
    check_armed();
    if (!armed) return NULL;
    const char *name = is_dir(path) ? "@dir" : base_name(path);
    const char *hit = NULL;
    trace(op, name);
    for (int i = 0; i < nrules; i++) {
        Rule *r = &rules[i];
        if (strcmp(r->op, op) != 0 || fnmatch(r->glob, name, 0) != 0) continue;
        r->seen++;
        if (!hit && (r->seen == r->nth || (r->plus && r->seen > r->nth))) {
            hit = r->action;
            char desc[320];
            snprintf(desc, sizeof desc, "%.12s:%.128s:%ld:%.12s %.120s", r->op, r->glob, r->seen, r->action, name);
            trace("FIRED", desc);
        }
    }
    return hit;
}

/* --- Durability tracking ------------------------------------------------- */

static File *file_for(int fd, const char *path) {
    struct stat st;
    if (fstat(fd, &st) != 0) die("fstat failed");
    for (int i = 0; i < nfiles; i++)
        if (files[i].dev == st.st_dev && files[i].ino == st.st_ino) return &files[i];
    if (nfiles == MAX_FILES) die("too many files");
    File *f = &files[nfiles++];
    f->dev = st.st_dev;
    f->ino = st.st_ino;
    /* Our own read-write handle, so the file can be restored after renames/closes */
    char proc[64];
    snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
    f->fd = (int)real_open(proc, O_RDWR);
    if (f->fd < 0) die("cannot reopen a tracked file");
    snprintf(f->path, sizeof f->path, "%s", path);
    return f;
}

/* Remembers how to undo a change of [off, off+len) made to a file of old_size. */
static void undo_push(File *f, off_t off, size_t len, off_t old_size) {
    size_t save = 0;
    if (off < old_size) save = (size_t)(old_size - off) < len ? (size_t)(old_size - off) : len;
    Undo *u = malloc(sizeof *u + save);
    if (!u) die("out of memory");
    u->off = off;
    u->old_size = old_size;
    u->len = save;
    if (save && real_pread(f->fd, u->data, save, off) != (long)save) die("cannot read a pre-image");
    u->next = f->undo;
    f->undo = u;
}

static void undo_drop(File *f) {
    while (f->undo) {
        Undo *u = f->undo;
        f->undo = u->next;
        free(u);
    }
}

static void undo_apply(File *f) {
    while (f->undo) {
        Undo *u = f->undo;
        if (real_ftruncate(f->fd, u->old_size) != 0) die("rollback ftruncate failed");
        if (u->len && real_pwrite(f->fd, u->data, u->len, u->off) != (long)u->len) die("rollback write failed");
        f->undo = u->next;
        free(u);
    }
}

static off_t size_of(int fd) {
    struct stat st;
    if (fstat(fd, &st) != 0) die("fstat failed");
    return st.st_size;
}

static void dirops_commit(void) {
    for (int i = 0; i < ndirops; i++)
        if (dirops[i].backup[0]) real_unlink(dirops[i].backup);
    ndirops = 0;
}

static int kept(const char *path) {
    if (!keep_globs || !*keep_globs) return 0;
    char *copy = strdup(keep_globs), *save = NULL;
    int hit = 0;
    for (char *g = strtok_r(copy, ",", &save); g && !hit; g = strtok_r(NULL, ",", &save))
        hit = fnmatch(g, base_name(path), 0) == 0;
    free(copy);
    return hit;
}

static void lose_unsynced(void) {
    for (int i = 0; i < nfiles; i++)
        if (!kept(files[i].path)) undo_apply(&files[i]);
    while (ndirops > 0) {
        DirOp *r = &dirops[--ndirops];
        if (r->kind == DIROP_RENAME) {
            if (kept(r->to)) {
                if (r->backup[0]) real_unlink(r->backup);
                continue;
            }
            if (real_rename(r->to, r->from) != 0) die("rollback rename failed");
            if (r->backup[0] && real_rename(r->backup, r->to) != 0) die("rollback restore failed");
        } else if (r->kind == DIROP_CREATE) {
            if (kept(r->from)) continue;
            if (real_unlink(r->from) != 0 && errno != ENOENT) die("rollback create failed");
        } else if (r->kind == DIROP_UNLINK) {
            if (kept(r->from)) {
                if (r->backup[0]) real_unlink(r->backup);
                continue;
            }
            if (r->backup[0] && real_rename(r->backup, r->from) != 0) die("rollback unlink failed");
        }
    }
}

static void crash(int lose) {
    if (lose) lose_unsynced();
    syscall(SYS_kill, getpid(), SIGKILL);
    for (;;) pause();
}

static void *signal_thread(void *arg) {
    sigset_t set;
    int sig;
    (void)arg;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    if (sigwait(&set, &sig) != 0) die("sigwait failed");
    pthread_mutex_lock(&mtx); /* no write is halfway through while we roll back */
    crash(1);
    return NULL;
}

__attribute__((constructor)) static void init(void) {
    real_open = dlsym(RTLD_NEXT, "open");
    real_close = dlsym(RTLD_NEXT, "close");
    real_pread = dlsym(RTLD_NEXT, "pread");
    real_pwrite = dlsym(RTLD_NEXT, "pwrite");
    real_fdatasync = dlsym(RTLD_NEXT, "fdatasync");
    real_fsync = dlsym(RTLD_NEXT, "fsync");
    real_ftruncate = dlsym(RTLD_NEXT, "ftruncate");
    real_rename = dlsym(RTLD_NEXT, "rename");
    real_unlink = dlsym(RTLD_NEXT, "unlink");
    real_msync = dlsym(RTLD_NEXT, "msync");
    const char *dir = getenv("FAULTFS_DIR");
    if (!dir) return;
    snprintf(root, sizeof root, "%s", dir);
    size_t rlen = strlen(root);
    while (rlen > 1 && root[rlen - 1] == '/') root[--rlen] = '\0';
    arm_file = getenv("FAULTFS_ARM");
    keep_globs = getenv("FAULTFS_KEEP");
    const char *pl = getenv("FAULTFS_POWERLOSS");
    powerloss = pl && *pl == '1';
    const char *tr = getenv("FAULTFS_TRACE");
    if (tr) trace_fd = (int)real_open(tr, O_WRONLY | O_CREAT | O_APPEND, 0644);
    const char *spec = getenv("FAULTFS_RULES");
    if (spec) {
        parse_rules(spec);
        armed = 1;
    }
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &set, NULL); /* inherited by every server thread */
    pthread_t t;
    if (pthread_create(&t, NULL, signal_thread, NULL) != 0) die("cannot start the signal thread");
    pthread_detach(t);
}

/* --- Interposed calls ---------------------------------------------------- */

static long fail(int err, long ret) {
    pthread_mutex_unlock(&mtx);
    errno = err;
    return ret;
}

/* Handles the actions every call supports. Returns 1 when *ret holds the result. */
static int injected(const char *action, long fail_ret, long *ret) {
    if (!action) return 0;
    if (!strcmp(action, "kill")) crash(powerloss);
    if (!strcmp(action, "stall")) {
        pthread_mutex_unlock(&mtx);
        sleep(2);
        pthread_mutex_lock(&mtx);
        return 0;
    }
    if (!strcmp(action, "err") || !strcmp(action, "errdrop")) {
        *ret = fail(EIO, fail_ret);
        return 1;
    }
    if (!strcmp(action, "enospc")) {
        *ret = fail(ENOSPC, fail_ret);
        return 1;
    }
    return 0;
}

static long finish(const char *action, long ret) {
    int saved = errno;
    if (action && !strcmp(action, "killafter")) crash(powerloss);
    pthread_mutex_unlock(&mtx);
    errno = saved;
    return ret;
}

static long do_open(const char *path, int flags, mode_t mode) {
    if (!in_root(path)) return real_open(path, flags, mode);
    pthread_mutex_lock(&mtx);
    const char *action = match("open", path);
    long ret;
    if (injected(action, FAIL_FULL, &ret)) return ret;
    /* O_TRUNC of an existing file destroys data that may be durable: keep it */
    char *old = NULL;
    off_t old_size = 0;
    struct stat st;
    int existed = (stat(path, &st) == 0);
    if ((flags & O_TRUNC) && existed && S_ISREG(st.st_mode) && st.st_size > 0) {
        old_size = st.st_size;
        old = malloc((size_t)old_size);
        long rfd = real_open(path, O_RDONLY);
        if (!old || rfd < 0 || real_pread((int)rfd, old, (size_t)old_size, 0) != old_size) die("cannot save before O_TRUNC");
        real_close((int)rfd);
    }
    ret = real_open(path, flags, mode);
    if (ret >= MAX_FDS) die("fd exceeds MAX_FDS");
    if (ret >= 0) {
        free(fd_path[ret]);
        fd_path[ret] = strdup(path);
        if ((flags & O_CREAT) && !existed) {
            if (ndirops == MAX_DIROPS) die("too many unsynced dir ops");
            DirOp *d = &dirops[ndirops++];
            d->kind = DIROP_CREATE;
            snprintf(d->from, sizeof d->from, "%s", path);
            d->to[0] = 0;
            d->backup[0] = 0;
        }
        if (old) {
            File *f = file_for((int)ret, path);
            Undo *u = malloc(sizeof *u + (size_t)old_size);
            if (!u) die("out of memory");
            u->off = 0;
            u->old_size = old_size;
            u->len = (size_t)old_size;
            memcpy(u->data, old, (size_t)old_size);
            u->next = f->undo;
            f->undo = u;
        }
    }
    free(old);
    return finish(action, ret);
}

long fi_open(const char *path, int flags, ...) __asm__("open");
long fi_open(const char *path, int flags, ...) {
    va_list ap;
    va_start(ap, flags);
    mode_t mode = (flags & O_CREAT) ? va_arg(ap, mode_t) : 0;
    va_end(ap);
    return do_open(path, flags, mode);
}

long fi_open64(const char *path, int flags, ...) __asm__("open64");
long fi_open64(const char *path, int flags, ...) {
    va_list ap;
    va_start(ap, flags);
    mode_t mode = (flags & O_CREAT) ? va_arg(ap, mode_t) : 0;
    va_end(ap);
    return do_open(path, flags | O_LARGEFILE, mode);
}

long fi_close(int fd) __asm__("close");
long fi_close(int fd) {
    if (fd >= 0 && fd < MAX_FDS) {
        pthread_mutex_lock(&mtx);
        long ret = real_close(fd);
        int saved = errno;
        free(fd_path[fd]);
        fd_path[fd] = NULL;
        pthread_mutex_unlock(&mtx);
        errno = saved;
        return ret;
    }
    return real_close(fd);
}

long fi_pread(int fd, void *buf, size_t n, off_t off) __asm__("pread");
long fi_pread(int fd, void *buf, size_t n, off_t off) {
    if (fd < 0 || fd >= MAX_FDS) return real_pread(fd, buf, n, off);
    pthread_mutex_lock(&mtx);
    if (!fd_path[fd]) {
        pthread_mutex_unlock(&mtx);
        return real_pread(fd, buf, n, off);
    }
    const char *action = match("pread", fd_path[fd]);
    long ret;
    if (injected(action, FAIL_FULL, &ret)) return ret;
    if (!fd_path[fd]) {
        pthread_mutex_unlock(&mtx);
        return real_pread(fd, buf, n, off);
    }
    return finish(action, real_pread(fd, buf, n, off));
}

long fi_pread64(int fd, void *buf, size_t n, off_t off) __asm__("pread64");
long fi_pread64(int fd, void *buf, size_t n, off_t off) { return fi_pread(fd, buf, n, off); }

long fi_pwrite(int fd, const void *buf, size_t n, off_t off) __asm__("pwrite");
long fi_pwrite(int fd, const void *buf, size_t n, off_t off) {
    if (fd < 0 || fd >= MAX_FDS) return real_pwrite(fd, buf, n, off);
    pthread_mutex_lock(&mtx);
    if (!fd_path[fd]) {
        pthread_mutex_unlock(&mtx);
        return real_pwrite(fd, buf, n, off);
    }
    const char *action = match("pwrite", fd_path[fd]);
    long ret;
    if (injected(action, FAIL_FULL, &ret)) return ret;
    if (!fd_path[fd]) {
        pthread_mutex_unlock(&mtx);
        return real_pwrite(fd, buf, n, off);
    }
    File *f = file_for(fd, fd_path[fd]);
    if (f->fail_next_write) {
        f->fail_next_write = 0;
        return fail(ENOSPC, FAIL_FULL);
    }
    size_t todo = n;
    if (action && (!strcmp(action, "short") || !strcmp(action, "shortfail") || !strcmp(action, "torn"))) {
        todo = n / 2;
        if (!strcmp(action, "shortfail")) f->fail_next_write = 1;
    }
    undo_push(f, off, todo, size_of(fd));
    ret = real_pwrite(fd, buf, todo, off);
    if (action && !strcmp(action, "torn")) {
        /* The torn half is what reached the disk; only older unsynced data is at risk */
        if (powerloss) {
            Undo *u = f->undo;
            f->undo = u->next;
            free(u);
            lose_unsynced();
        }
        crash(0);
    }
    return finish(action, ret);
}

long fi_pwrite64(int fd, const void *buf, size_t n, off_t off) __asm__("pwrite64");
long fi_pwrite64(int fd, const void *buf, size_t n, off_t off) { return fi_pwrite(fd, buf, n, off); }

static long do_sync(const char *op, int (*real)(int), int fd) {
    if (fd < 0 || fd >= MAX_FDS) return real(fd);
    pthread_mutex_lock(&mtx);
    if (!fd_path[fd]) {
        pthread_mutex_unlock(&mtx);
        return real(fd);
    }
    const char *action = match(op, fd_path[fd]);
    int dir = is_dir(fd_path[fd]);
    if (action && !strcmp(action, "errdrop")) {
        if (!dir) undo_apply(file_for(fd, fd_path[fd]));
        return fail(EIO, FAIL_FULL);
    }
    long ret;
    if (injected(action, FAIL_FULL, &ret)) return ret;
    if (!fd_path[fd]) {
        pthread_mutex_unlock(&mtx);
        return real(fd);
    }
    dir = is_dir(fd_path[fd]);
    ret = real(fd);
    if (ret == 0) {
        if (dir) dirops_commit();
        else undo_drop(file_for(fd, fd_path[fd]));
    }
    return finish(action, ret);
}

long fi_fdatasync(int fd) __asm__("fdatasync");
long fi_fdatasync(int fd) { return do_sync("fdatasync", real_fdatasync, fd); }

long fi_fsync(int fd) __asm__("fsync");
long fi_fsync(int fd) { return do_sync("fsync", real_fsync, fd); }

long fi_ftruncate(int fd, off_t len) __asm__("ftruncate");
long fi_ftruncate(int fd, off_t len) {
    if (fd < 0 || fd >= MAX_FDS) return real_ftruncate(fd, len);
    pthread_mutex_lock(&mtx);
    if (!fd_path[fd]) {
        pthread_mutex_unlock(&mtx);
        return real_ftruncate(fd, len);
    }
    const char *action = match("ftruncate", fd_path[fd]);
    long ret;
    if (injected(action, FAIL_INT, &ret)) return ret;
    if (!fd_path[fd]) {
        pthread_mutex_unlock(&mtx);
        return real_ftruncate(fd, len);
    }
    File *f = file_for(fd, fd_path[fd]);
    off_t size = size_of(fd);
    if (len != size) undo_push(f, len < size ? len : size, len < size ? (size_t)(size - len) : 0, size);
    return finish(action, real_ftruncate(fd, len));
}

long fi_ftruncate64(int fd, off_t len) __asm__("ftruncate64");
long fi_ftruncate64(int fd, off_t len) { return fi_ftruncate(fd, len); }

long fi_rename(const char *from, const char *to) __asm__("rename");
long fi_rename(const char *from, const char *to) {
    if (!in_root(to)) return real_rename(from, to);
    pthread_mutex_lock(&mtx);
    const char *action = match("rename", to);
    long ret;
    if (injected(action, FAIL_INT, &ret)) return ret;
    if (ndirops == MAX_DIROPS) die("too many unsynced dir ops");
    DirOp *r = &dirops[ndirops];
    r->kind = DIROP_RENAME;
    snprintf(r->from, sizeof r->from, "%s", from);
    snprintf(r->to, sizeof r->to, "%s", to);
    snprintf(r->backup, sizeof r->backup, "%s.fibak%d", to, ++backup_seq);
    if (link(to, r->backup) != 0) r->backup[0] = 0; /* no previous target */
    ret = real_rename(from, to);
    if (ret == 0) {
        ndirops++;
        for (int i = 0; i < nfiles; i++)
            if (!strcmp(files[i].path, from)) snprintf(files[i].path, sizeof files[i].path, "%s", to);
    } else if (r->backup[0]) {
        int saved = errno;
        real_unlink(r->backup);
        r->backup[0] = 0;
        errno = saved;
    }
    return finish(action, ret);
}

long fi_unlink(const char *path) __asm__("unlink");
long fi_unlink(const char *path) {
    if (!in_root(path)) return real_unlink(path);
    pthread_mutex_lock(&mtx);
    const char *action = match("unlink", path);
    long ret;
    if (injected(action, FAIL_INT, &ret)) return ret;
    if (ndirops == MAX_DIROPS) die("too many unsynced dir ops");
    DirOp *d = &dirops[ndirops];
    d->kind = DIROP_UNLINK;
    snprintf(d->from, sizeof d->from, "%s", path);
    d->to[0] = 0;
    snprintf(d->backup, sizeof d->backup, "%s.fibak%d", path, ++backup_seq);
    if (link(path, d->backup) != 0) d->backup[0] = 0;
    ret = real_unlink(path);
    if (ret == 0) {
        if (d->backup[0]) ndirops++;
    } else if (d->backup[0]) {
        int saved = errno;
        real_unlink(d->backup);
        d->backup[0] = 0;
        errno = saved;
    }
    return finish(action, ret);
}

long fi_msync(void *addr, size_t len, int flags) __asm__("msync");
long fi_msync(void *addr, size_t len, int flags) {
    if (!root[0]) return real_msync(addr, len, flags);
    pthread_mutex_lock(&mtx);
    const char *action = match("msync", "mapping");
    long ret;
    if (injected(action, FAIL_FULL, &ret)) return ret;
    return finish(action, real_msync(addr, len, flags));
}
