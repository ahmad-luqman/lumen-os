#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static int fill(unsigned long mib, int hold, int ready_fd) {
    size_t bytes = mib * 1024 * 1024;
    volatile unsigned char *pages = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED) return 2;
    for (size_t i = 0; i < bytes; i += 4096) pages[i] = (unsigned char)(i / 4096);
    if (hold) {
        printf("ready %d\n", getpid());
        if (write(ready_fd, "x", 1) != 1) return 2;
        close(ready_fd);
        for (;;) pause();
    }
    for (size_t i = 0; i < bytes; i += 4096)
        if (pages[i] != (unsigned char)(i / 4096)) return 3;
    puts("done");
    return munmap((void *)pages, bytes) ? 2 : 0;
}
static int scenario(void) {
    int ready[2];
    if (pipe(ready)) return 2;
    pid_t victim = fork();
    if (victim < 0) return 2;
    if (!victim) {
        close(ready[0]);
        _exit(fill(24, 1, ready[1]));
    }
    close(ready[1]);
    char byte;
    if (read(ready[0], &byte, 1) != 1) return 2;
    close(ready[0]);
    int filled = fill(16, 0, -1);
    int status;
    if (waitpid(victim, &status, 0) != victim) return 2;
    int code = WIFSIGNALED(status) ? 128 + WTERMSIG(status) : WEXITSTATUS(status);
    printf("victim_pid=%d victim_status=%d fill_status=%d\n", victim, code, filled);
    return code != 137 || filled;
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (argc == 2 && !strcmp(argv[1], "--scenario")) return scenario();
    if (argc < 3) return 2;
    int parked = !strcmp(argv[1], "--park");
    int hold = parked || !strcmp(argv[1], "--hold");
    if (!hold && strcmp(argv[1], "--fill")) return 2;
    int pipefd[2] = {-1, -1};
    if (parked) {
        if (pipe(pipefd)) return 2;
        pid_t pid = fork();
        if (pid < 0) return 2;
        if (pid) {
            close(pipefd[1]); char byte;
            return read(pipefd[0], &byte, 1) != 1;
        }
        close(pipefd[0]);
        if (setsid() < 0) return 2;
    }
    char *end;
    unsigned long mib = strtoul(argv[2], &end, 10);
    if (*end || !mib || mib > 1024) return 2;
    size_t bytes = mib * 1024 * 1024;
    volatile unsigned char *pages = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED) return 2;
    for (size_t i = 0; i < bytes; i += 4096) pages[i] = (unsigned char)(i / 4096);
    if (hold) {
        printf("ready %d\n", getpid());
        if (argc > 3) {
            int fd = open(argv[3], O_CREAT | O_WRONLY | O_TRUNC, 0600);
            if (fd < 0 || dprintf(fd, "%d\n", getpid()) < 0 || close(fd)) return 2;
        }
        if (parked) {
            if (write(pipefd[1], "x", 1) != 1) return 2;
            close(pipefd[1]);
        }
        for (;;) pause();
    }
    for (size_t i = 0; i < bytes; i += 4096) if (pages[i] != (unsigned char)(i / 4096)) return 3;
    puts("done");
    if (munmap((void *)pages, bytes)) return 2;
    return 0;
}
