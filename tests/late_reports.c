/*
 * For scripts/test_cli_serve.py, loaded into `pl-cli serve --pty --loop` with LD_PRELOAD on Linux. The report that a program
 * has written to the port (IN_MODIFY) arrives LATE_US microseconds later, as when a busy machine stops that program inside
 * write(): the device already has the data then. The program does nothing else in the meantime, so a report is late only
 * as long as no other follows.
 *
 * With CHANGE_US, reports are lost as in Linux when a program changes what is reported to it.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <time.h>
#include <unistd.h>

enum { ONE = sizeof(struct inotify_event) }; /* a watched file has no name in its reports */

static int reports = -1;
static char waiting[1024 * ONE];
static size_t size;
static long due_us; /* when the last one arrives, if it is late */

static long now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}

int inotify_init1(int flags) {
    int (*next)(int) = (int (*)(int))dlsym(RTLD_NEXT, "inotify_init1");
    return reports = next(flags);
}

/* A program that changes what is reported misses what happens meanwhile. In Linux that takes nanoseconds, here CHANGE_US. */
int inotify_add_watch(int fd, const char* path, uint32_t mask) {
    static int (*next)(int, const char*, uint32_t);
    const char* const change_us = getenv("CHANGE_US");
    if (next && change_us) {
        (void)next(fd, path, IN_MOVE_SELF);
        for (const long end_us = now_us() + atol(change_us); now_us() < end_us;) {}
    }
    if (!next) next = (int (*)(int, const char*, uint32_t))dlsym(RTLD_NEXT, "inotify_add_watch");
    return next(fd, path, mask);
}

ssize_t read(int fd, void* buf, size_t len) {
    static ssize_t (*next)(int, void*, size_t);
    if (!next) next = (ssize_t (*)(int, void*, size_t))dlsym(RTLD_NEXT, "read");
    if (fd != reports || fd < 0) return next(fd, buf, len);
    int more_came = 0;
    for (ssize_t n; (n = next(fd, waiting + size, sizeof waiting - size)) > 0; more_came = 1) size += (size_t)n;
    size_t arrived = size;
    if (size > 0) {
        struct inotify_event last;
        memcpy(&last, waiting + size - ONE, ONE);
        if (last.mask & IN_MODIFY) {
            if (more_came) due_us = now_us() + atol(getenv("LATE_US"));
            if (now_us() < due_us) arrived -= ONE;
        }
    }
    if (arrived > len) arrived = len / ONE * ONE;
    if (arrived == 0) {
        errno = EAGAIN;
        return -1;
    }
    memcpy(buf, waiting, arrived);
    memmove(waiting, waiting + arrived, size - arrived);
    size -= arrived;
    return (ssize_t)arrived;
}

int poll(struct pollfd* fds, nfds_t count, int timeout_ms) {
    static int (*next)(struct pollfd*, nfds_t, int);
    if (!next) next = (int (*)(struct pollfd*, nfds_t, int))dlsym(RTLD_NEXT, "poll");
    struct pollfd* late = NULL;
    for (nfds_t i = 0; i < count; ++i) {
        if (size > 0 && fds[i].fd == reports) late = &fds[i];
    }
    if (!late) return next(fds, count, timeout_ms);
    const long end_us = now_us() + (timeout_ms < 0 ? 1000000000L : timeout_ms * 1000L);
    for (;;) {
        const long wait_us = (due_us < end_us ? due_us : end_us) - now_us();
        const int ready = next(fds, count, wait_us > 0 ? (int)((wait_us + 999) / 1000) : 0);
        if (ready != 0) return ready;
        if (now_us() >= due_us) {
            late->revents = POLLIN;
            return 1;
        }
        if (now_us() >= end_us) return 0;
    }
}

/* What a compiler with _FORTIFY_SOURCE calls instead. */
ssize_t __read_chk(int fd, void* buf, size_t len, size_t room) { return len <= room ? read(fd, buf, len) : (abort(), -1); }
int __poll_chk(struct pollfd* fds, nfds_t count, int timeout_ms, size_t room) {
    return count <= room / sizeof *fds ? poll(fds, count, timeout_ms) : (abort(), -1);
}
