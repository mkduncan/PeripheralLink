#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t calls;
static int mode; /* 0: SA_RESETHAND, 1: the second one ends it by hand, 2: only counts */

static void on_signal(int which) {
    calls = calls + 1;
    if (mode == 1 && calls > 1) {
        signal(which, SIG_DFL);
        raise(which);
    }
}

int main(int argc, char** argv) {
    mode = argc > 1 ? atoi(argv[1]) : 0;
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_signal;
    action.sa_flags = mode == 0 ? SA_RESETHAND : 0;
    sigaction(SIGINT, &action, NULL);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in at;
    memset(&at, 0, sizeof(at));
    at.sin_family = AF_INET;
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(fd, (struct sockaddr*)&at, sizeof(at));
    write(1, "ready\n", 6);
    while (!calls) {
        struct pollfd p = {fd, POLLIN, 0};
        char bytes[64];
        if (poll(&p, 1, 50) > 0) recv(fd, bytes, sizeof(bytes), 0);
    }
    usleep(20000);
    printf("calls %d\n", (int)calls);
    return 0;
}
