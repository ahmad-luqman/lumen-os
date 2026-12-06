/*
 * M11 N2 (#658) live-undo probe.
 *
 * Protocol:
 *   1. `m11_undo <ctrl_fifo> <result_fifo> <file_a> <file_b> <stale_dir>` (launcher):
 *      creates the two FIFOs (which the caller places on tmpfs, e.g. /tmp),
 *      forks a session-leader daemon connected via `ready_pipe`, waits for the
 *      daemon to send `"<daemon_pid>\n"`, prints `"ready <pid>\n"` to stdout,
 *      and exits 0 so the shell command completes while the daemon stays
 *      parked across `undo`.
 *   2. Daemon:
 *      - opens `<file_a>` (pre-snapshot file modified in place), `<file_b>`
 *        (post-snapshot file) with O_RDWR, and `<stale_dir>` (post-snapshot
 *        directory) with O_RDONLY | O_DIRECTORY, then `chdir(<stale_dir>)`,
 *      - maps page 0 of both files (`PROT_READ, MAP_SHARED`) and faults both
 *        pages before parking so both page-cache PTEs are present before `undo`,
 *      - writes `"<daemon_pid>\n"` to `ready_pipe`, then blocks in
 *        `open(ctrl_fifo, O_RDONLY)` until released.
 *      - after `undo`, checks `a` first (mapping and pread must read the
 *        pre-snapshot bytes, fstat must show the pre-snapshot size), then `b`
 *        (`pread` and `fstat` must fail with ESTALE, and reading `b`'s mapping
 *        must deliver SIGBUS), then stale cwd/dirfd (`open("x")` -> ENOENT,
 *        `getcwd` -> ENOENT, `fchdir(fd_dir)` -> ESTALE, `chdir("/")` -> 0),
 *        writes the key=value results to `<result_fifo>`, cleans up both
 *        FIFOs, and exits 0.
 *   3. `m11_undo --release <ctrl_fifo> <result_fifo>`: wakes the daemon via
 *      `<ctrl_fifo>`, reads the daemon's report from `<result_fifo>`, prints
 *      it to stdout, and exits 0.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static sigjmp_buf g_bus_env;
static volatile sig_atomic_t g_expect_bus = 0;

static void sigbus_handler(int sig) {
    (void)sig;
    if (g_expect_bus) {
        g_expect_bus = 0;
        siglongjmp(g_bus_env, 1);
    }
    _exit(128 + SIGBUS);
}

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

static int open_eintr(const char *path, int flags) {
    int fd;
    do {
        fd = open(path, flags);
    } while (fd < 0 && errno == EINTR);
    return fd;
}

/* Attempt to read `n` bytes from `map` into `dst`. Returns 0 on success or 1 if SIGBUS fired. */
static int probe_read_map(const volatile unsigned char *map, char *dst, size_t n) {
    if (sigsetjmp(g_bus_env, 1) != 0) {
        return 1;
    }
    g_expect_bus = 1;
    for (size_t i = 0; i < n; i++) {
        dst[i] = (char)map[i];
    }
    g_expect_bus = 0;
    return 0;
}

static void trim_line(char *s, size_t n) {
    s[n] = '\0';
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '\n' || s[i] == '\r' || s[i] == '\0') {
            s[i] = '\0';
            break;
        }
    }
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);

    if (argc == 4 && strcmp(argv[1], "--release") == 0) {
        const char *ctrl_fifo = argv[2];
        const char *result_fifo = argv[3];
        int cfd = open_eintr(ctrl_fifo, O_WRONLY);
        if (cfd < 0) {
            fail_exit("open_ctrl_fifo", errno);
        }
        if (write_all(cfd, "x", 1) != 1) {
            fail_exit("write_ctrl_fifo", errno);
        }
        close(cfd);

        int rfd = open_eintr(result_fifo, O_RDONLY);
        if (rfd < 0) {
            fail_exit("open_result_fifo", errno);
        }
        char buf[1024];
        for (;;) {
            ssize_t n = read_eintr(rfd, buf, sizeof(buf));
            if (n < 0) {
                fail_exit("read_result_fifo", errno);
            }
            if (n == 0) {
                break;
            }
            if (write_all(STDOUT_FILENO, buf, (size_t)n) != n) {
                fail_exit("write_stdout", errno);
            }
        }
        close(rfd);
        return 0;
    }

    if (argc != 6) {
        fprintf(
            stderr,
            "usage: m11_undo <ctrl_fifo> <result_fifo> <file_a> <file_b> <stale_dir> | "
            "--release <ctrl_fifo> <result_fifo>\n"
        );
        return 2;
    }

    const char *ctrl_fifo = argv[1];
    const char *result_fifo = argv[2];
    const char *path_a = argv[3];
    const char *path_b = argv[4];
    const char *path_dir = argv[5];

    unlink(ctrl_fifo);
    unlink(result_fifo);
    if (mkfifo(ctrl_fifo, 0666) < 0) {
        fail_exit("mkfifo_ctrl", errno);
    }
    if (mkfifo(result_fifo, 0666) < 0) {
        fail_exit("mkfifo_result", errno);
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
                fail_exit("read_ready", errno);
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
        int daemon_pid = 0;
        if (sscanf(buf, "%d", &daemon_pid) != 1 || daemon_pid <= 0) {
            int status = 0;
            pid_t waited;
            do {
                waited = waitpid(daemon, &status, 0);
            } while (waited < 0 && errno == EINTR);
            fprintf(stderr, "FAIL daemon exited before ready status=0x%x\n", status);
            fflush(stderr);
            _exit(2);
        }
        if (printf("ready %d\n", daemon_pid) < 0) {
            fail_exit("printf_ready", errno);
        }
        return 0;
    }

    close(ready_pipe[0]);
    if (setsid() < 0) {
        fail_exit("setsid", errno);
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigbus_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;
    if (sigaction(SIGBUS, &sa, NULL) < 0) {
        fail_exit("sigaction_sigbus", errno);
    }

    const size_t page = 4096;
    int fd_a = open_eintr(path_a, O_RDWR);
    if (fd_a < 0) {
        fail_exit("open_a", errno);
    }
    int fd_b = open_eintr(path_b, O_RDWR);
    if (fd_b < 0) {
        fail_exit("open_b", errno);
    }
    int fd_dir = open_eintr(path_dir, O_RDONLY | O_DIRECTORY);
    if (fd_dir < 0) {
        fail_exit("open_stale_dir", errno);
    }
    if (chdir(path_dir) < 0) {
        fail_exit("chdir_stale_dir", errno);
    }

    void *raw_a = mmap(NULL, page, PROT_READ, MAP_SHARED, fd_a, 0);
    if (raw_a == MAP_FAILED) {
        fail_exit("mmap_a", errno);
    }
    void *raw_b = mmap(NULL, page, PROT_READ, MAP_SHARED, fd_b, 0);
    if (raw_b == MAP_FAILED) {
        fail_exit("mmap_b", errno);
    }

    /* Fault both mappings before parking so both page-cache PTEs are populated. */
    const volatile unsigned char *map_a = (const volatile unsigned char *)raw_a;
    const volatile unsigned char *map_b = (const volatile unsigned char *)raw_b;
    volatile unsigned char pre_a = map_a[0];
    volatile unsigned char pre_b = map_b[0];
    (void)pre_a;
    (void)pre_b;

    char ready_msg[32];
    int ready_len = snprintf(ready_msg, sizeof(ready_msg), "%d\n", (int)getpid());
    if (ready_len <= 0 || write_all(ready_pipe[1], ready_msg, (size_t)ready_len) != ready_len) {
        fail_exit("write_ready", errno);
    }
    close(ready_pipe[1]);

    /* Park until released after live `undo`. */
    int cfd = open_eintr(ctrl_fifo, O_RDONLY);
    if (cfd < 0) {
        fail_exit("daemon_open_ctrl", errno);
    }
    char sink[16];
    while (read_eintr(cfd, sink, sizeof(sink)) > 0) {
    }
    close(cfd);

    /* 1. Check `a`: refreshed to pre-snapshot bytes through both mapping and pread. */
    struct stat st_a;
    int a_fstat_errno = 0;
    long long a_size = -1;
    if (fstat(fd_a, &st_a) < 0) {
        a_fstat_errno = errno;
    } else {
        a_size = (long long)st_a.st_size;
    }

    char a_mmap_str[64];
    memset(a_mmap_str, 0, sizeof(a_mmap_str));
    size_t a_copy_len = (a_size > 0 && (size_t)a_size < sizeof(a_mmap_str) - 1) ? (size_t)a_size : 32;
    int a_bus = probe_read_map(map_a, a_mmap_str, a_copy_len);
    if (a_bus != 0) {
        snprintf(a_mmap_str, sizeof(a_mmap_str), "SIGBUS");
    } else {
        trim_line(a_mmap_str, a_copy_len);
    }

    char a_read_str[64];
    memset(a_read_str, 0, sizeof(a_read_str));
    int a_read_errno = 0;
    ssize_t a_read_n = pread(fd_a, a_read_str, sizeof(a_read_str) - 1, 0);
    if (a_read_n < 0) {
        a_read_errno = errno;
        snprintf(a_read_str, sizeof(a_read_str), "ERR");
    } else {
        trim_line(a_read_str, (size_t)a_read_n);
    }

    /* 2. Check `b`: stale -> ESTALE on pread/fstat, SIGBUS on mapped page fault. */
    char b_buf[16];
    int b_read_errno = 0;
    if (pread(fd_b, b_buf, sizeof(b_buf), 0) < 0) {
        b_read_errno = errno;
    }
    struct stat st_b;
    int b_fstat_errno = 0;
    if (fstat(fd_b, &st_b) < 0) {
        b_fstat_errno = errno;
    }
    char b_byte = 0;
    int b_bus = probe_read_map(map_b, &b_byte, 1);

    /* 3. Check stale cwd and stale dirfd (item 7):
     *    open("x") -> ENOENT, getcwd -> ENOENT, fchdir(fd_dir) -> ESTALE, chdir("/") -> 0. */
    int cwd_open_errno = 0;
    int fd_x = open_eintr("x", O_RDONLY);
    if (fd_x < 0) {
        cwd_open_errno = errno;
    } else {
        close(fd_x);
    }
    char cwd_buf[256];
    int cwd_getcwd_errno = 0;
    if (getcwd(cwd_buf, sizeof(cwd_buf)) == NULL) {
        cwd_getcwd_errno = errno;
    }
    int cwd_fchdir_errno = 0;
    if (fchdir(fd_dir) < 0) {
        cwd_fchdir_errno = errno;
    }
    int cwd_chdir_root_rc = chdir("/");

    char report[1024];
    int report_len = snprintf(
        report,
        sizeof(report),
        "a_fstat_errno=%d\n"
        "a_size=%lld\n"
        "a_mmap=%s\n"
        "a_read_errno=%d\n"
        "a_read=%s\n"
        "b_read_errno=%d\n"
        "b_fstat_errno=%d\n"
        "b_mmap=%s\n"
        "cwd_open_errno=%d\n"
        "cwd_getcwd_errno=%d\n"
        "cwd_fchdir_errno=%d\n"
        "cwd_chdir_root_rc=%d\n",
        a_fstat_errno,
        a_size,
        a_mmap_str,
        a_read_errno,
        a_read_str,
        b_read_errno,
        b_fstat_errno,
        b_bus ? "SIGBUS" : "NO_SIGBUS",
        cwd_open_errno,
        cwd_getcwd_errno,
        cwd_fchdir_errno,
        cwd_chdir_root_rc
    );

    int rfd = open_eintr(result_fifo, O_WRONLY);
    if (rfd >= 0 && report_len > 0) {
        (void)write_all(rfd, report, (size_t)report_len);
        close(rfd);
    }

    (void)munmap(raw_b, page);
    (void)munmap(raw_a, page);
    close(fd_dir);
    close(fd_b);
    close(fd_a);
    unlink(ctrl_fifo);
    unlink(result_fifo);
    return 0;
}
