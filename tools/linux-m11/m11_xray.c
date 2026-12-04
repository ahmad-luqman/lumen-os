#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static _Atomic uint32_t futex_word = 0;
static _Atomic pid_t waiter_tid = 0;

static void *futex_waiter(void *arg) {
    (void)arg;
    pid_t tid = (pid_t)syscall(SYS_gettid);
    atomic_store_explicit(&waiter_tid, tid, memory_order_release);
    while (atomic_load_explicit(&futex_word, memory_order_acquire) == 0) {
        syscall(SYS_futex, &futex_word, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0);
    }
    return NULL;
}

/* Return 1 if /proc/self/task/<tid>/stat reports state 'S', 0 if another state,
 * or -1 if /proc/self/task/<tid>/stat is unavailable (ENOENT). */
static int task_is_sleeping(pid_t tid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/task/%d/stat", (int)tid);
    FILE *f = fopen(path, "r");
    if (!f) {
        return errno == ENOENT ? -1 : 0;
    }
    char buf[256];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    char *rparen = strrchr(buf, ')');
    if (!rparen || rparen[1] != ' ' || rparen[2] == '\0') {
        return 0;
    }
    return rparen[2] == 'S' ? 1 : 0;
}

static int run_futex_handshake(void) {
    atomic_store_explicit(&futex_word, 0, memory_order_relaxed);
    atomic_store_explicit(&waiter_tid, 0, memory_order_relaxed);

    pthread_t th;
    if (pthread_create(&th, NULL, futex_waiter, NULL) != 0) {
        return -1;
    }
    pid_t tid;
    while ((tid = atomic_load_explicit(&waiter_tid, memory_order_acquire)) == 0) {
        sched_yield();
    }

    int st = task_is_sleeping(tid);
    if (st >= 0) {
        while (st == 0) {
            sched_yield();
            st = task_is_sleeping(tid);
        }
        atomic_store_explicit(&futex_word, 1, memory_order_release);
        syscall(SYS_futex, &futex_word, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0);
    } else {
        /* Fallback when /proc/self/task is absent: keep calling FUTEX_WAKE while
         * futex_word == 0 until it actually wakes the enqueued waiter (return > 0),
         * guaranteeing at least one completed FUTEX_WAIT before flipping the word. */
        while (syscall(SYS_futex, &futex_word, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0) == 0) {
            sched_yield();
        }
        atomic_store_explicit(&futex_word, 1, memory_order_release);
        syscall(SYS_futex, &futex_word, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0);
    }

    if (pthread_join(th, NULL) != 0) {
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (argc == 3 && strcmp(argv[1], "--release") == 0) {
        int fd = open(argv[2], O_WRONLY);
        if (fd < 0) {
            perror("open fifo");
            return 2;
        }
        if (write(fd, "x", 1) != 1) {
            close(fd);
            return 2;
        }
        close(fd);
        return 0;
    }
    if (argc != 2) {
        fprintf(stderr, "usage: m11_xray <fifo_path> | --release <fifo_path>\n");
        return 2;
    }
    const char *fifo_path = argv[1];
    unlink(fifo_path);
    if (mkfifo(fifo_path, 0666) < 0) {
        perror("mkfifo");
        return 2;
    }

    int ready_pipe[2];
    if (pipe(ready_pipe) < 0) {
        return 2;
    }
    pid_t daemon = fork();
    if (daemon < 0) {
        return 2;
    }
    if (daemon > 0) {
        close(ready_pipe[1]);
        char c;
        if (read(ready_pipe[0], &c, 1) != 1) {
            close(ready_pipe[0]);
            return 2;
        }
        close(ready_pipe[0]);
        return 0;
    }
    close(ready_pipe[0]);
    if (setsid() < 0) {
        _exit(2);
    }

    /* 1. Make exactly 1000 getppid calls. */
    volatile long sink = 0;
    for (int i = 0; i < 1000; i++) {
        sink += syscall(SYS_getppid);
    }
    (void)sink;

    /* 2. Touch 64 fresh anonymous pages. */
    const size_t page = 4096;
    volatile char *anon = mmap(NULL, 64 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (anon == MAP_FAILED) {
        _exit(2);
    }
    for (size_t i = 0; i < 64; i++) {
        anon[i * page] = (char)(i + 1);
    }

    /* 3. Touch 32 more anonymous pages, then fork. */
    volatile char *cow = mmap(NULL, 32 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cow == MAP_FAILED) {
        _exit(2);
    }
    for (size_t i = 0; i < 32; i++) {
        cow[i * page] = (char)(i + 1);
    }

    int child_done[2];
    int release_pipe[2];
    if (pipe(child_done) < 0 || pipe(release_pipe) < 0) {
        _exit(2);
    }
    pid_t child = fork();
    if (child < 0) {
        _exit(2);
    }
    if (child == 0) {
        /* 4. In the child, write those 32 pages (32 CoW faults), signal parent,
         *    and park until parent closes release_pipe. */
        close(ready_pipe[1]);
        close(child_done[0]);
        close(release_pipe[1]);
        for (size_t i = 0; i < 32; i++) {
            cow[i * page] = (char)(i + 2);
        }
        if (write(child_done[1], "c", 1) != 1) {
            _exit(2);
        }
        close(child_done[1]);
        char b;
        (void)read(release_pipe[0], &b, 1);
        close(release_pipe[0]);
        _exit(0);
    }
    close(child_done[1]);
    close(release_pipe[0]);
    char ack;
    if (read(child_done[0], &ack, 1) != 1) {
        _exit(2);
    }
    close(child_done[0]);

    /* 5. Wait on a futex woken by another thread. */
    if (run_futex_handshake() != 0) {
        _exit(2);
    }

    /* 6. Announce parent and child pids, release launcher, and park on FIFO. */
    printf("ready %d %d\n", (int)getpid(), (int)child);
    if (write(ready_pipe[1], "x", 1) != 1) {
        _exit(2);
    }
    close(ready_pipe[1]);

    int ffd = open(fifo_path, O_RDONLY);
    if (ffd >= 0) {
        char buf[16];
        while (read(ffd, buf, sizeof(buf)) > 0) {
        }
        close(ffd);
    }

    close(release_pipe[1]);
    (void)waitpid(child, NULL, 0);
    unlink(fifo_path);
    _exit(0);
}
