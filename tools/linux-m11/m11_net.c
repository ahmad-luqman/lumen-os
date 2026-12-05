#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int failures;
static void check(const char *name, int ok) {
    printf("%s %s\n", ok ? "ok" : "FAIL", name);
    failures += !ok;
}
static int close_error(int fd) {
    int error = errno;
    close(fd);
    errno = error;
    return -1;
}
static int tcp(const char *ip, int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(port)};
    if (fd < 0 || inet_pton(AF_INET, ip, &peer.sin_addr) != 1) exit(2);
    if (connect(fd, (void *)&peer, sizeof(peer))) {
        return close_error(fd);
    }
    return fd;
}
static struct sockaddr_un abstract(void) {
    struct sockaddr_un name = {.sun_family = AF_UNIX};
    memcpy(name.sun_path + 1, "m11-s3-boot", 11);
    return name;
}
static int unix_connect(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un name = abstract();
    if (fd < 0) exit(2);
    if (connect(fd, (void *)&name, offsetof(struct sockaddr_un, sun_path) + 12)) {
        return close_error(fd);
    }
    return fd;
}
static void park(int listener) {
    int pipefd[2];
    if (pipe(pipefd)) exit(2);
    pid_t pid = fork();
    if (pid < 0) exit(2);
    if (pid) {
        close(pipefd[1]); char byte;
        if (read(pipefd[0], &byte, 1) != 1) exit(2);
        exit(0);
    }
    close(pipefd[0]);
    if (setsid() < 0) exit(2);
    printf("ready %d\n", getpid());
    if (write(pipefd[1], "x", 1) != 1) exit(2);
    close(pipefd[1]);
    for (;;) {
        if (listener >= 0) {
            int client = accept(listener, NULL, NULL);
            if (client >= 0) close(client);
        } else pause();
    }
}
int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (argc > 1 && !strcmp(argv[1], "--listen")) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un name = abstract();
        if (fd < 0 || bind(fd, (void *)&name, offsetof(struct sockaddr_un, sun_path) + 12) || listen(fd, 8)) return 2;
        park(fd);
    }
    if (argc > 1 && !strcmp(argv[1], "--park")) park(-1);
    if (argc > 1 && !strcmp(argv[1], "--control")) {
        int fd = unix_connect(); check("abstract_control", fd >= 0);
        if (fd >= 0) close(fd);
        return failures != 0;
    }
    if (argc > 1 && !strcmp(argv[1], "--isolated")) {
        int fd = tcp("10.0.2.100", 7);
        check("no_uplink", fd == -1 && errno == ENETUNREACH);
        if (fd >= 0) close(fd);
        return failures != 0;
    }
    if (argc > 1 && !strcmp(argv[1], "--interfaces")) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        struct ifreq rows[8];
        struct ifconf list = {.ifc_len = sizeof(rows), .ifc_req = rows};
        if (fd < 0 || ioctl(fd, SIOCGIFCONF, &list)) return 2;
        check("only_lo", list.ifc_len == sizeof(rows[0]) && !strcmp(rows[0].ifr_name, "lo"));
        struct ifreq eth = {0};
        strcpy(eth.ifr_name, "eth0");
        check("eth0_absent", ioctl(fd, SIOCGIFINDEX, &eth) == -1 && errno == ENODEV);
        close(fd); return failures != 0;
    }
    int fd = tcp("10.0.2.100", 7);
    check("allowed_connect", fd >= 0);
    if (fd >= 0) {
        char reply[4];
        check("echo", write(fd, "echo", 4) == 4 && recv(fd, reply, 4, MSG_WAITALL) == 4 && !memcmp(reply, "echo", 4));
        close(fd);
    }
    fd = tcp("10.0.2.100", 80);
    check("denied_connect", fd == -1 && errno == EACCES);
    if (fd >= 0) close(fd);
    fd = unix_connect();
    check("abstract_isolated", fd == -1 && errno == ECONNREFUSED);
    if (fd >= 0) close(fd);
    int wildcard = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in any = {.sin_family = AF_INET};
    if (wildcard < 0 || bind(wildcard, (void *)&any, sizeof(any))) return 2;
    check("wildcard_listen_denied", listen(wildcard, 1) == -1 && errno == EACCES);
    close(wildcard);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(local);
    if (listener < 0 || bind(listener, (void *)&local, len) || listen(listener, 1) || getsockname(listener, (void *)&local, &len)) return 2;
    fd = tcp("127.0.0.1", ntohs(local.sin_port));
    check("own_loopback", fd >= 0);
    if (fd >= 0) {
        int accepted = accept(listener, NULL, NULL);
        check("own_accept", accepted >= 0);
        if (accepted >= 0) {
            char byte = 0;
            check("accepted_exchange", write(fd, "x", 1) == 1 && read(accepted, &byte, 1) == 1 && byte == 'x');
            close(accepted);
        }
        close(fd);
    }
    close(listener);
    return failures != 0;
}
