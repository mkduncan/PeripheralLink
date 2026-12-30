/* Does inotify lose a report while the mask of the watch is replaced?  gap <file> <seconds> <replace: 0|1> */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/inotify.h>
#include <time.h>
#include <unistd.h>

static atomic_int stop;
static const char* path;
static int fd, replace;

static void* toggle(void* unused) {
    (void)unused;
    while (!atomic_load(&stop)) {
        if (replace) inotify_add_watch(fd, path, IN_CLOSE_WRITE | IN_MODIFY);
        if (replace) inotify_add_watch(fd, path, IN_OPEN | IN_CLOSE | IN_MODIFY);
    }
    return NULL;
}

int main(int argc, char** argv) {
    if (argc != 4) return 2;
    path = argv[1];
    replace = atoi(argv[3]);
    close(open(path, O_CREAT | O_RDWR, 0600));
    fd = inotify_init1(IN_NONBLOCK);
    inotify_add_watch(fd, path, IN_OPEN | IN_CLOSE | IN_MODIFY);
    pthread_t t;
    pthread_create(&t, NULL, toggle, NULL);
    long visits = 0, written = 0, closed = 0;
    for (const time_t end = time(NULL) + atoi(argv[2]); time(NULL) < end; ++visits) {
        const int f = open(path, O_RDWR);
        if (pwrite(f, "I", 1, 0) != 1) return 1;
        close(f);
        _Alignas(struct inotify_event) char buf[4096];
        for (ssize_t n; (n = read(fd, buf, sizeof buf)) > 0;) {
            for (ssize_t at = 0; at < n;) {
                const struct inotify_event* e = (const struct inotify_event*)(buf + at);
                at += (ssize_t)(sizeof *e + e->len);
                written += (e->mask & IN_MODIFY) != 0;
                closed += (e->mask & IN_CLOSE_WRITE) != 0;
            }
        }
    }
    atomic_store(&stop, 1);
    pthread_join(t, NULL);
    printf("replace=%d visits %ld, lost: written %ld, closed %ld\n", replace, visits, visits - written, visits - closed);
    return 0;
}
