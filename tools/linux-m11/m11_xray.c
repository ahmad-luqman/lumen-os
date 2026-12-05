/*
 * M11 X (#654) Linux workload probe for X-ray's live scenario.
 *
 * Protocol:
 *   1. `m11_xray <fifo_path>` (launcher): creates `<fifo_path>` and forks a
 *      session-leader daemon connected via `ready_pipe`, waits for the daemon
 *      to send `"<daemon_pid> <child_pid>\n"`, prints `"ready <p> <c>\n"` to
 *      stdout, and exits 0 so the shell command completes while the daemon and
 *      child remain alive for X-ray to inspect.
 *   2. Daemon:
 *      - runs 1000 `getppid` syscalls,
 *      - faults 64 fresh anonymous pages,
 *      - faults 32 anonymous pages and forks a child that writes them (32 CoW
 *        faults), signals `child_done`, and parks on `release_pipe`,
 *      - spawns a waiter thread that sleeps on `FUTEX_WAIT` and wakes it from
 *        the daemon thread (`FUTEX_WAKE`),
 *      - writes `"<daemon_pid> <child_pid>\n"` to `ready_pipe`, then blocks in
 *        `open(fifo_path, O_RDONLY)` until released.
 *   3. `m11_xray --release <fifo_path>`: opens `<fifo_path>` for writing,
 *      writes one byte, and closes it; the daemon wakes, closes `release_pipe`
 *      so the child exits, reaps the child, unlinks `<fifo_path>`, and exits.
 */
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

_Noreturn static void fail_exit(const char *step, int err) {
    fprintf(stderr, "FAIL %s errno=%d\n", step, err);
    fflush(stderr);
    _exit(2);
}

static ssize_t write_all(int fd, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        done += (size_t)n;
    }
    return (ssize_t)done;
}

static ssize_t read_eintr(int fd, void *buf, size_t len) {
    ssize_t n;
    do {
        n = read(fd, buf, len);
    } while (n < 0 && errno == EINTR);
    return n;
}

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
 * or -1 if /proc/self/task/<tid>/stat is unavailable (ENOENT). Any other
 * fopen error is fatal. */
static int task_is_sleeping(pid_t tid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/task/%d/stat", (int)tid);
    FILE *f = fopen(path, "r");
    if (!f) {
        if (errno == ENOENT) {
            return -1;
        }
        fail_exit("task_stat", errno);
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
    int rc = pthread_create(&th, NULL, futex_waiter, NULL);
    if (rc != 0) {
        errno = rc;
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
        while (syscall(SYS_futex, &futex_word, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0) <= 0) {
            sched_yield();
        }
        atomic_store_explicit(&futex_word, 1, memory_order_release);
        syscall(SYS_futex, &futex_word, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0);
    }

    rc = pthread_join(th, NULL);
    if (rc != 0) {
        errno = rc;
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (argc == 3 && strcmp(argv[1], "--release") == 0) {
        int fd = open(argv[2], O_WRONLY);
        if (fd < 0) {
            fail_exit("open_fifo", errno);
        }
        if (write_all(fd, "x", 1) != 1) {
            int err = errno;
            close(fd);
            fail_exit("write_fifo", err);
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
        fail_exit("mkfifo", errno);
    }

    int ready_pipe[2];
    if (pipe(ready_pipe) < 0) {
        fail_exit("ready_pipe", errno);
    }
    pid_t daemon = fork();
    if (daemon < 0) {
        fail_exit("fork_daemon", errno);
    }
    if (daemon > 0) {
        close(ready_pipe[1]);
        char buf[64];
        size_t len = 0;
        while (len + 1 < sizeof(buf)) {
            ssize_t n = read_eintr(ready_pipe[0], buf + len, sizeof(buf) - 1 - len);
            if (n < 0) {
                int err = errno;
                close(ready_pipe[0]);
                fail_exit("read_ready", err);
            }
            if (n == 0) {
                break;
            }
            len += (size_t)n;
            if (memchr(buf, '\n', len) != NULL) {
                break;
            }
        }
        close(ready_pipe[0]);
        buf[len] = '\0';
        int parent_pid = 0;
        int child_pid = 0;
        if (sscanf(buf, "%d %d", &parent_pid, &child_pid) != 2 || parent_pid <= 0 || child_pid <= 0) {
            int status = 0;
            pid_t waited;
            do {
                waited = waitpid(daemon, &status, 0);
            } while (waited < 0 && errno == EINTR);
            fprintf(stderr, "FAIL daemon exited before ready status=0x%x\n", status);
            fflush(stderr);
            _exit(2);
        }
        if (printf("ready %d %d\n", parent_pid, child_pid) < 0) {
            fail_exit("printf_ready", errno);
        }
        return 0;
    }
    close(ready_pipe[0]);
    if (setsid() < 0) {
        fail_exit("setsid", errno);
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
        fail_exit("mmap_anon", errno);
    }
    for (size_t i = 0; i < 64; i++) {
        anon[i * page] = (char)(i + 1);
    }

    /* 3. Touch 32 more anonymous pages, then fork. */
    volatile char *cow = mmap(NULL, 32 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cow == MAP_FAILED) {
        fail_exit("mmap_cow", errno);
    }
    for (size_t i = 0; i < 32; i++) {
        cow[i * page] = (char)(i + 1);
    }

    int child_done[2];
    int release_pipe[2];
    if (pipe(child_done) < 0) {
        fail_exit("pipe_child_done", errno);
    }
    if (pipe(release_pipe) < 0) {
        fail_exit("pipe_release", errno);
    }
    pid_t child = fork();
    if (child < 0) {
        fail_exit("fork_child", errno);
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
        if (write_all(child_done[1], "c", 1) != 1) {
            fail_exit("child_write_done", errno);
        }
        close(child_done[1]);
        char b;
        (void)read_eintr(release_pipe[0], &b, 1);
        close(release_pipe[0]);
        _exit(0);
    }
    close(child_done[1]);
    close(release_pipe[0]);
    char ack;
    ssize_t ack_n = read_eintr(child_done[0], &ack, 1);
    if (ack_n != 1) {
        fail_exit("read_child_done", ack_n < 0 ? errno : EPIPE);
    }
    close(child_done[0]);

    /* 5. Spawn a waiter thread that sleeps on FUTEX_WAIT and wake it from this thread. */
    if (run_futex_handshake() != 0) {
        fail_exit("futex_handshake", errno);
    }

    /* 6. Send parent and child pids to the launcher, then park on FIFO. */
    char ready_msg[64];
    int ready_len = snprintf(ready_msg, sizeof(ready_msg), "%d %d\n", (int)getpid(), (int)child);
    if (ready_len <= 0 || write_all(ready_pipe[1], ready_msg, (size_t)ready_len) != ready_len) {
        fail_exit("write_ready", errno);
    }
    close(ready_pipe[1]);

    int ffd = open(fifo_path, O_RDONLY);
    if (ffd < 0) {
        fail_exit("fifo-open", errno);
    }
    char buf[16];
    while (read_eintr(ffd, buf, sizeof(buf)) > 0) {
    }
    close(ffd);

    close(release_pipe[1]);
    (void)waitpid(child, NULL, 0);
    (void)unlink(fifo_path);
    return 0;
}
