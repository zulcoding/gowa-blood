/* Linux smoke-only LD_PRELOAD shim, never linked into the shell. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

/* Modes: "file"/"dir" inject EIO; "dir-einval"/"dir-enotsup" target unsupported flushes. */
static int consume_failure(int sync_fd) {
    const char *path = getenv("GOWA_TEST_SYNC_COUNT_FILE");
    if (!path) return 0;
    int saved_errno = errno;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    int inject = 0;
    if (fd >= 0) {
        char count[32];
        if (flock(fd, LOCK_EX) == 0) {
            ssize_t n = pread(fd, count, sizeof(count) - 1, 0);
            if (n > 0) {
                count[n] = '\0';
                char *mode;
                long remaining = strtol(count, &mode, 10);
                struct stat st;
                int fault = 0;
                if (remaining > 0 && fstat(sync_fd, &st) == 0) {
                    if (S_ISREG(st.st_mode) && strcmp(mode, " file\n") == 0) fault = EIO;
                    if (S_ISDIR(st.st_mode)) {
                        if (strcmp(mode, " dir\n") == 0) fault = EIO;
                        if (strcmp(mode, " dir-einval\n") == 0) fault = EINVAL;
                        if (strcmp(mode, " dir-enotsup\n") == 0) fault = ENOTSUP;
                    }
                }
                if (fault) {
                    char next[32];
                    int len = snprintf(next, sizeof(next), "%ld%s", remaining - 1, mode);
                    if (pwrite(fd, next, len, 0) == len && ftruncate(fd, len) == 0) inject = fault;
                }
            }
        }
        close(fd);
    }
    errno = saved_errno;
    return inject;
}

static int sync_or_fail(const char *symbol, int fd) {
    int fault = consume_failure(fd);
    if (fault) {
        errno = fault;
        return -1;
    }
    int (*real_sync)(int) = dlsym(RTLD_NEXT, symbol);
    if (!real_sync) {
        errno = ENOSYS;
        return -1;
    }
    return real_sync(fd);
}

int fsync(int fd) { return sync_or_fail("fsync", fd); }
int fdatasync(int fd) { return sync_or_fail("fdatasync", fd); }
