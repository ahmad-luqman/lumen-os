"""M8 ring-3 scenarios of cross-CPU TLB shootdowns (ARCHITECTURE section
15, "M8's tests"), each check an `ok` line of `tools/linux-m8/m8_vm`.
"""

import re

from lumen_harness.qemu import EXIT_SUCCESS, Devices
from lumen_harness.rng import boot_with_virtio_rng
from lumen_harness.rootfs import copy_rootfs
from lumen_harness.shell import run

VM = "/usr/local/bin/m8_vm"


def test_cross_cpu_munmap_and_mprotect_shootdown(boot, tmp_path):
    """C11: cross-CPU munmap, mprotect, threaded fork write-protect and CoW split shootdowns."""
    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        extra=["-smp", "4"],
        devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True),
    )
    m.expect(r"lumen> ", 60)
    assert "INFO  smp: 4 CPUs online\n" in m.output, m.output
    # First run warms multi-thread stack-window page tables; the second identical
    # run must return every frame.
    for attempt in range(2):
        out = run(m, f"linux {VM} shootdown", 180)
        assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
            "munmap-shootdown",
            "mprotect-shootdown",
            "fork-write-protect-shootdown",
            "cow-split-shootdown",
        ], out
        assert "FAIL" not in out, out
        if attempt == 0:
            assert f"linux: {VM} exit=0 " in out, out
        else:
            assert re.search(rf"linux: {VM} exit=0 leaked_frames=0\b", out), out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


M10_VM_SOURCE = r"""
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <unistd.h>
#define P 4096UL
static unsigned long field(const char *name) {
    static char text[8192];
    int fd = open("/proc/self/status", O_RDONLY); assert(fd >= 0);
    ssize_t size = read(fd, text, sizeof(text)-1); assert(size > 0);
    assert(close(fd) == 0); text[size] = 0;
    for (char *line = text; line && *line; ) {
        if (!strncmp(line, name, strlen(name))) {
            return strtoul(line + strlen(name), 0, 10);
        }
        line = strchr(line, '\n');
        if (line) ++line;
    }
    assert(!"missing status field"); return 0;
}
static void jit(void) {
    unsigned char *a = mmap(0, P, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    assert(a != MAP_FAILED);
    unsigned char code[] = {0xb8, 42, 0, 0, 0, 0xc3};
    memcpy(a, code, sizeof code);
    assert(mprotect(a, P, PROT_READ|PROT_EXEC) == 0);
    assert(((int (*)(void))a)() == 42);
    assert(mprotect(a, P, PROT_READ|PROT_WRITE) == 0);
    a[1] = 43;
    assert(mprotect(a, P, PROT_READ|PROT_EXEC) == 0);
    assert(((int (*)(void))a)() == 43);
    assert(madvise(a, P, MADV_DONTNEED) == 0);
    for (unsigned i=0; i<P; ++i) assert(a[i] == 0);
    assert(munmap(a, P) == 0);
}
static void remap(void) {
    unsigned char *a = mmap(0, 4*P, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    assert(a != MAP_FAILED); a[0] = 73; a[P] = 91; a[2*P] = 123;
    assert(mremap(a, 4*P, 2*P, 0) == a);
    assert(mremap(a, 2*P, 3*P, 0) == a);
    assert(a[0] == 73 && a[P] == 91 && a[2*P] == 0);
    unsigned char *b = mmap(0, 5*P, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    assert(b != MAP_FAILED);
    assert(mremap(a, 3*P, 4*P, MREMAP_MAYMOVE|MREMAP_FIXED, b) == b);
    assert(b[0] == 73 && b[P] == 91 && b[3*P] == 0);
    errno = 0; assert(mremap(b, P, P, MREMAP_DONTUNMAP) == MAP_FAILED && errno == EINVAL);
    assert(mlock(b+1, P) == 0); assert(field("VmLck:") == 8);
    assert(mlock(b, P) == 0); assert(field("VmLck:") == 8);
    errno=0; assert(madvise(b, P, MADV_DONTNEED) == -1 && errno == EINVAL);
    assert(munlock(b, 2*P) == 0); assert(field("VmLck:") == 0);
    assert(madvise(b, P, MADV_DONTFORK) == 0);
    pid_t pid=fork(); assert(pid >= 0);
    if (!pid) { volatile unsigned char n = *b; (void)n; _exit(7); }
    int st; assert(waitpid(pid, &st, 0) == pid); assert(WIFSIGNALED(st) && WTERMSIG(st) == 11);
    assert(madvise(b, P, MADV_DOFORK) == 0);
    pid=fork(); assert(pid >= 0);
    if (!pid) _exit(*b == 73 ? 0 : 8);
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    assert(munmap(b, 5*P) == 0);
    a = mmap(0, 3*P, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    assert(a != MAP_FAILED); a[0] = 39;
    assert(mprotect(a+2*P, P, PROT_NONE) == 0);
    errno=0; assert(mremap(a, 2*P, 4*P, 0) == MAP_FAILED && errno == ENOMEM);
    b = mremap(a, 2*P, 4*P, MREMAP_MAYMOVE);
    assert(b != MAP_FAILED && b != a && b[0] == 39);
    assert(munmap(a+2*P, P) == 0); assert(munmap(b, 4*P) == 0);
    a = mmap(0, P, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_LOCKED, -1, 0);
    assert(a != MAP_FAILED && field("VmLck:") == 4);
    errno=0; assert(msync(a, P, MS_INVALIDATE) == -1 && errno == EBUSY);
    assert(munlock(a, P) == 0);
    assert(msync(a, P, MS_INVALIDATE) == 0);
    assert(mprotect(a, P, PROT_NONE) == 0);
    errno=0; assert(mlock(a, P) == -1 && errno == ENOMEM);
    assert(field("VmLck:") == 4);
    errno=0; assert(syscall(SYS_mlock2, a, P, 2) == -1 && errno == EINVAL);
    errno=0; assert(mlockall(MCL_ONFAULT) == -1 && errno == EINVAL);
    assert(mlockall(MCL_CURRENT) == 0 && field("VmLck:") > 0);
    assert(munlockall() == 0 && field("VmLck:") == 0);
    assert(munmap(a, P) == 0);
}
static void sparse(void) {
    size_t size=4UL*1024*1024*1024;
    /* Warm the fixed status buffer before measuring; its first read can fault
       buffer/stack pages after the kernel has formatted the status snapshot. */
    (void)field("VmPTE:");
    unsigned long before=field("VmPTE:");
    unsigned char *a=mmap(0, size, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0);
    assert(a != MAP_FAILED); assert(field("VmPTE:") == before);
    assert(mprotect(a, P, PROT_READ|PROT_WRITE) == 0);
    assert(mprotect(a+size-P, P, PROT_READ|PROT_WRITE) == 0);
    a[0]=23; a[size-P]=51;
    assert(a[0]==23 && a[size-P]==51); assert(field("VmPTE:") > before);
    assert(munmap(a, size) == 0);
}
int main(int argc, char **argv) {
    assert(argc == 2);
    if (!strcmp(argv[1], "jit")) jit();
    else if (!strcmp(argv[1], "remap")) remap();
    else if (!strcmp(argv[1], "sparse")) sparse();
    else return 2;
    puts("M10_VM_OK"); return 0;
}
"""


def _run_m10_vm(boot, tmp_path, mode):
    import os
    import subprocess

    from lumen_harness import BUILD_DIR
    from lumen_harness.rootfs import debugfs

    source = tmp_path / "m10_vm.c"
    binary = tmp_path / "m10_vm"
    source.write_text(M10_VM_SOURCE)
    subprocess.run(
        [str(BUILD_DIR / "deps/zig/zig"), "cc", "-target", "x86_64-linux-musl",
         "-static", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(binary)],
        env={**os.environ, "ZIG_GLOBAL_CACHE_DIR": str(tmp_path / "cache"),
             "ZIG_LOCAL_CACHE_DIR": str(tmp_path / "local")},
        check=True,
    )  # fmt: skip
    disk = copy_rootfs(tmp_path)
    debugfs(disk, f'write "{binary}" /m10_vm', write=True)
    m = boot_with_virtio_rng(boot, "qemutest", devices=Devices(blk_image=disk, rng=True))
    m.expect(r"lumen> ", 60)
    warning = (
        r"WARN  user: pid \d+: killed by signal 11: trap 14 error=0x4 "
        r"rip=0x[0-9a-f]+ cr2=0x[0-9a-f]+|WARN  linux: unsupported mremap MREMAP_DONTUNMAP"
        if mode == "remap"
        else None
    )
    out = run(m, f"linux /m10_vm {mode}", 180, allow=warning)
    assert "M10_VM_OK" in out, out
    assert re.search(r"linux: /m10_vm exit=0 leaked_frames=0\b", out), out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_jit_mprotect_and_madvise_dontneed(boot, tmp_path):
    """Execute both RW-to-RX code versions, then refault zeroed anonymous data."""
    _run_m10_vm(boot, tmp_path, "jit")


def test_mremap_mlock_and_dontfork(boot, tmp_path):
    """Shrink, grow, relocate, count locks, and check fork omission/restoration."""
    _run_m10_vm(boot, tmp_path, "remap")


def test_sparse_4gb_va_reservation(boot, tmp_path):
    """Reserve 4 GiB without page tables and populate two distant pages."""
    _run_m10_vm(boot, tmp_path, "sparse")


MEMFD_SEALS_SOURCE = r"""
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define P 4096UL
#define FOLIO (2UL * 1024UL * 1024UL)
#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994L
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef MFD_HUGETLB
#define MFD_HUGETLB 0x0004U
#endif
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif
#ifndef F_SEAL_WRITE
#define F_SEAL_WRITE 0x0008
#endif
#ifndef F_SEAL_FUTURE_WRITE
#define F_SEAL_FUTURE_WRITE 0x0010
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif

static int do_memfd_create(const char *name, unsigned int flags) {
    return (int)syscall(SYS_memfd_create, name, flags);
}

static ssize_t do_copy_file_range(int fd_in, off_t *off_in, int fd_out, off_t *off_out, size_t len) {
    return (ssize_t)syscall(SYS_copy_file_range, fd_in, off_in, fd_out, off_out, len, 0U);
}

static void expect_fd_link(int fd, const char *expected) {
    char proc[64], target[512];
    snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(proc, target, sizeof target - 1);
    assert(n > 0);
    target[n] = '\0';
    assert(strcmp(target, expected) == 0);
}

static void check_maps_contains(const char *needle) {
    char buf[16384];
    int fd = open("/proc/self/maps", O_RDONLY);
    assert(fd >= 0);
    ssize_t n = read(fd, buf, sizeof buf - 1);
    assert(n > 0);
    buf[n] = '\0';
    assert(close(fd) == 0);
    assert(strstr(buf, needle) != NULL);
}

static void test_names_flags_and_procfs(void) {
    errno = 0;
    assert(do_memfd_create("bad", MFD_HUGETLB) == -1 && errno == EINVAL);
    errno = 0;
    assert(do_memfd_create("bad", MFD_NOEXEC_SEAL | MFD_EXEC) == -1 && errno == EINVAL);
    errno = 0;
    assert(do_memfd_create("bad", 1U << 20) == -1 && errno == EINVAL);
    errno = 0;
    assert(do_memfd_create(NULL, 0) == -1 && errno == EFAULT);

    char long_name[251];
    memset(long_name, 'a', 250);
    long_name[250] = '\0';
    errno = 0;
    assert(do_memfd_create(long_name, 0) == -1 && errno == EINVAL);
    long_name[249] = '\0';
    int fmax = do_memfd_create(long_name, MFD_CLOEXEC);
    assert(fmax >= 0);
    assert((fcntl(fmax, F_GETFD) & FD_CLOEXEC) == FD_CLOEXEC);
    assert((fcntl(fmax, F_GETFL) & O_ACCMODE) == O_RDWR);
    assert(fcntl(fmax, F_GET_SEALS) == F_SEAL_SEAL);
    errno = 0;
    assert(fcntl(fmax, F_ADD_SEALS, F_SEAL_SHRINK) == -1 && errno == EPERM);
    assert(close(fmax) == 0);

    int fempty = do_memfd_create("", 0);
    assert(fempty >= 0);
    expect_fd_link(fempty, "/memfd: (deleted)");
    struct stat st;
    assert(fstat(fempty, &st) == 0);
    assert(S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0777 && st.st_nlink == 0 && st.st_size == 0);
    struct statfs sfs;
    assert(fstatfs(fempty, &sfs) == 0);
    assert(sfs.f_type == TMPFS_MAGIC && sfs.f_bsize == (long)P);
    assert(sfs.f_blocks == 0 && sfs.f_bfree == 0 && sfs.f_bavail == 0 && sfs.f_files == 0 && sfs.f_ffree == 0);
    assert(close(fempty) == 0);

    /* MFD_NOEXEC_SEAL: mode 0666, st_nlink == 0, preset F_SEAL_EXEC, allows sealing, blocks exec chmod. */
    int fnoexec = do_memfd_create("noexec", MFD_NOEXEC_SEAL);
    assert(fnoexec >= 0);
    assert(fstat(fnoexec, &st) == 0);
    assert((st.st_mode & 07777) == 0666 && st.st_nlink == 0);
    assert(fcntl(fnoexec, F_GET_SEALS) == F_SEAL_EXEC);
    errno = 0;
    assert(fchmod(fnoexec, 0777) == -1 && errno == EPERM);
    assert(fchmod(fnoexec, 0600) == 0);
    assert(fcntl(fnoexec, F_ADD_SEALS, F_SEAL_SHRINK) == 0);
    assert(fcntl(fnoexec, F_GET_SEALS) == (F_SEAL_EXEC | F_SEAL_SHRINK));
    assert(close(fnoexec) == 0);

    /* MFD_EXEC: mode 0777, preset F_SEAL_SEAL unless MFD_ALLOW_SEALING is set. */
    int fexec = do_memfd_create("exec", MFD_EXEC);
    assert(fexec >= 0);
    assert(fstat(fexec, &st) == 0 && (st.st_mode & 07777) == 0777);
    assert(fcntl(fexec, F_GET_SEALS) == F_SEAL_SEAL);
    assert(close(fexec) == 0);

    int fslash = do_memfd_create("sub/name", MFD_ALLOW_SEALING);
    assert(fslash >= 0);
    assert((fcntl(fslash, F_GETFD) & FD_CLOEXEC) == 0);
    expect_fd_link(fslash, "/memfd:sub/name (deleted)");
    /* O_TRUNC at size 0 under F_SEAL_SHRINK succeeds. */
    char self_path[64];
    snprintf(self_path, sizeof self_path, "/proc/self/fd/%d", fslash);
    assert(fcntl(fslash, F_ADD_SEALS, F_SEAL_SHRINK) == 0);
    int ftrunc0 = open(self_path, O_RDWR | O_TRUNC);
    assert(ftrunc0 >= 0 && close(ftrunc0) == 0);
    assert(write(fslash, "hello-world", 11) == 11);

    /* Reopen from /proc/self/fd and from a forked child via /proc/<ppid>/fd. */
    int ro = open(self_path, O_RDONLY);
    assert(ro >= 0);
    expect_fd_link(ro, "/memfd:sub/name (deleted)");
    char got[16] = {0};
    assert(read(ro, got, 11) == 11 && memcmp(got, "hello-world", 11) == 0);
    errno = 0;
    assert(fcntl(ro, F_ADD_SEALS, F_SEAL_GROW) == -1 && errno == EPERM);
    /* O_RDONLY (-EPERM) is checked before unknown seal bits (-EINVAL). */
    errno = 0;
    assert(fcntl(ro, F_ADD_SEALS, 1 << 20) == -1 && errno == EPERM);
    assert(fcntl(ro, F_GET_SEALS) == F_SEAL_SHRINK);
    errno = 0;
    assert(open(self_path, O_RDWR | O_TRUNC) == -1 && errno == EPERM);

    pid_t parent_pid = getpid();
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char ppath[64], cbuf[16] = {0};
        snprintf(ppath, sizeof ppath, "/proc/%d/fd/%d", (int)parent_pid, fslash);
        int cfd = open(ppath, O_RDONLY);
        assert(cfd >= 0);
        expect_fd_link(cfd, "/memfd:sub/name (deleted)");
        assert(read(cfd, cbuf, 11) == 11 && memcmp(cbuf, "hello-world", 11) == 0);
        assert(fcntl(cfd, F_GET_SEALS) == F_SEAL_SHRINK);
        errno = 0;
        assert(fcntl(cfd, F_ADD_SEALS, F_SEAL_GROW) == -1 && errno == EPERM);
        assert(close(cfd) == 0);
        _exit(0);
    }
    int status = 0;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(close(ro) == 0);
    assert(close(fslash) == 0);

    /* Ordinary tmpfs file has preset F_SEAL_SEAL; pipe and ext4 give -EINVAL. */
    const char *tmp_path = "/tmp/m10-memfd-reg";
    int tfd = open(tmp_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    assert(tfd >= 0);
    assert(fcntl(tfd, F_GET_SEALS) == F_SEAL_SEAL);
    errno = 0;
    assert(fcntl(tfd, F_ADD_SEALS, F_SEAL_SHRINK) == -1 && errno == EPERM);
    assert(close(tfd) == 0);
    assert(unlink(tmp_path) == 0);

    int pfds[2];
    assert(pipe(pfds) == 0);
    errno = 0;
    assert(fcntl(pfds[0], F_GET_SEALS) == -1 && errno == EINVAL);
    errno = 0;
    assert(fcntl(pfds[1], F_ADD_SEALS, F_SEAL_SHRINK) == -1 && errno == EINVAL);
    assert(close(pfds[0]) == 0 && close(pfds[1]) == 0);
}

static void test_shrink_and_grow_seals(void) {
    /* Linux v6.12 shmem large-folio (2 MiB) F_SEAL_GROW granularity across
     * pwrite, write, writev, sendfile, and copy_file_range. */
    const size_t four_mib = 2UL * FOLIO;
    unsigned char *buf = mmap(NULL, four_mib, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(buf != MAP_FAILED);
    int src = do_memfd_create("grow-src", 0);
    assert(src >= 0 && ftruncate(src, (off_t)four_mib) == 0);

    struct {
        size_t size;
        off_t off;
        size_t len;
        ssize_t expected;
    } cases[] = {
        {4196, 0, 8192, -1},
        {12388, 0, 16384, -1},
        {FOLIO + 100, 0, four_mib, (ssize_t)FOLIO},
        {FOLIO + 100, 4096, four_mib, (ssize_t)(FOLIO - 4096)},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        int fd = do_memfd_create("grow-case", MFD_ALLOW_SEALING);
        assert(fd >= 0);
        assert(ftruncate(fd, (off_t)cases[i].size) == 0);
        assert(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW) == 0);

        errno = 0;
        ssize_t r = pwrite(fd, buf, cases[i].len, cases[i].off);
        if (cases[i].expected < 0) {
            assert(r == -1 && errno == EPERM);
        } else {
            assert(r == cases[i].expected);
        }

        assert(lseek(fd, cases[i].off, SEEK_SET) == cases[i].off);
        errno = 0;
        r = write(fd, buf, cases[i].len);
        if (cases[i].expected < 0) {
            assert(r == -1 && errno == EPERM);
        } else {
            assert(r == cases[i].expected);
        }

        struct iovec iov[2] = {{buf, 2048}, {buf + 2048, cases[i].len - 2048}};
        assert(lseek(fd, cases[i].off, SEEK_SET) == cases[i].off);
        errno = 0;
        r = writev(fd, iov, 2);
        if (cases[i].expected < 0) {
            assert(r == -1 && errno == EPERM);
        } else {
            assert(r == cases[i].expected);
        }

        off_t in_off = 0;
        assert(lseek(fd, cases[i].off, SEEK_SET) == cases[i].off);
        errno = 0;
        r = sendfile(fd, src, &in_off, cases[i].len);
        if (cases[i].expected < 0) {
            assert(r == -1 && errno == EPERM);
        } else {
            assert(r == cases[i].expected);
        }

        in_off = 0;
        off_t out_off = cases[i].off;
        errno = 0;
        r = do_copy_file_range(src, &in_off, fd, &out_off, cases[i].len);
        if (cases[i].expected < 0) {
            assert(r == -1 && errno == EPERM);
        } else {
            assert(r == cases[i].expected);
        }

        struct stat st;
        assert(fstat(fd, &st) == 0 && (size_t)st.st_size == cases[i].size);
        assert(close(fd) == 0);
    }

    /* Linux v6.12 do_splice_direct 64 KiB round + source-EOF clamp for
     * sendfile and copy_file_range under F_SEAL_GROW. */
    struct {
        size_t dst_size;
        size_t src_size;
        size_t req_len;
        ssize_t expected;
    } splice_cases[] = {
        {96UL * 1024UL, 128UL * 1024UL, 128UL * 1024UL, 65536},
        {100000UL, four_mib, 200000UL, 65536},
        {4196UL, 4096UL, 8192UL, 4096},
        {8UL * 1024UL, 8UL * 1024UL, 1024UL * 1024UL, 8192},
    };
    for (size_t i = 0; i < sizeof(splice_cases) / sizeof(splice_cases[0]); ++i) {
        int sfd = do_memfd_create("splice-src", 0);
        assert(sfd >= 0 && ftruncate(sfd, (off_t)splice_cases[i].src_size) == 0);
        int dfd = do_memfd_create("splice-dst", MFD_ALLOW_SEALING);
        assert(dfd >= 0 && ftruncate(dfd, (off_t)splice_cases[i].dst_size) == 0);
        assert(fcntl(dfd, F_ADD_SEALS, F_SEAL_GROW) == 0);

        off_t in_off = 0;
        assert(lseek(dfd, 0, SEEK_SET) == 0);
        assert(sendfile(dfd, sfd, &in_off, splice_cases[i].req_len) == splice_cases[i].expected);

        in_off = 0;
        off_t out_off = 0;
        assert(do_copy_file_range(sfd, &in_off, dfd, &out_off, splice_cases[i].req_len) == splice_cases[i].expected);

        struct stat st;
        assert(fstat(dfd, &st) == 0 && (size_t)st.st_size == splice_cases[i].dst_size);
        assert(close(dfd) == 0 && close(sfd) == 0);
    }

    /* F_SEAL_GROW and F_SEAL_SHRINK on ftruncate. */
    int fd = do_memfd_create("grow-shrink", MFD_ALLOW_SEALING);
    assert(fd >= 0);
    assert(ftruncate(fd, (off_t)(P + 100)) == 0);
    assert(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW) == 0);
    errno = 0;
    assert(ftruncate(fd, (off_t)(P + 101)) == -1 && errno == EPERM);
    assert(ftruncate(fd, (off_t)(P + 100)) == 0);
    assert(fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK) == 0);
    errno = 0;
    assert(ftruncate(fd, (off_t)(P + 99)) == -1 && errno == EPERM);
    assert(ftruncate(fd, (off_t)(P + 100)) == 0);

    assert(close(fd) == 0);
    assert(close(src) == 0);
    assert(munmap(buf, four_mib) == 0);
}

static void test_write_and_future_write_seals(void) {
    int fd = do_memfd_create("write-seal", MFD_ALLOW_SEALING);
    assert(fd >= 0);
    assert(ftruncate(fd, (off_t)(2 * P)) == 0);

    /* Read-only shared mapping of a writable fd still blocks F_SEAL_WRITE (-EBUSY). */
    unsigned char *ro_shared = mmap(NULL, P, PROT_READ, MAP_SHARED, fd, 0);
    assert(ro_shared != MAP_FAILED);
    unsigned char *priv_rw = mmap(NULL, P, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    assert(priv_rw != MAP_FAILED);

    /* Atomic refusal: neither F_SEAL_SHRINK nor F_SEAL_WRITE is applied on -EBUSY. */
    errno = 0;
    assert(fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_WRITE) == -1 && errno == EBUSY);
    assert(fcntl(fd, F_GET_SEALS) == 0);

    /* Unmapping the shared VMA allows F_SEAL_WRITE even while MAP_PRIVATE RW lives. */
    assert(munmap(ro_shared, P) == 0);
    assert(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == 0);
    assert(munmap(priv_rw, P) == 0);

    errno = 0;
    assert(write(fd, "x", 1) == -1 && errno == EPERM);
    errno = 0;
    assert(mmap(NULL, P, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED && errno == EPERM);

    /* Post-seal MAP_SHARED|PROT_READ succeeds with may_write cleared: mprotect -> EACCES. */
    unsigned char *post_ro = mmap(NULL, P, PROT_READ, MAP_SHARED, fd, 0);
    assert(post_ro != MAP_FAILED);
    check_maps_contains("/memfd:write-seal (deleted)");
    errno = 0;
    assert(mprotect(post_ro, P, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);

    /* MAP_PRIVATE|PROT_WRITE remains allowed and isolated (CoW). */
    unsigned char *post_priv = mmap(NULL, P, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    assert(post_priv != MAP_FAILED);
    post_priv[0] = 0x77;
    assert(post_ro[0] == 0);
    assert(munmap(post_priv, P) == 0);
    assert(munmap(post_ro, P) == 0);

    /* F_SEAL_WRITE alone still permits ftruncate; F_SEAL_SEAL locks seals permanently. */
    assert(ftruncate(fd, (off_t)P) == 0);
    assert(fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL) == 0);
    errno = 0;
    assert(fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK) == -1 && errno == EPERM);
    assert(close(fd) == 0);

    /* F_SEAL_FUTURE_WRITE keeps existing shared mappings writable, blocks new writes/mmaps. */
    int ffd = do_memfd_create("future-write", MFD_ALLOW_SEALING);
    assert(ffd >= 0);
    assert(ftruncate(ffd, (off_t)P) == 0);
    unsigned char *pre_rw = mmap(NULL, P, PROT_READ | PROT_WRITE, MAP_SHARED, ffd, 0);
    unsigned char *pre_ro = mmap(NULL, P, PROT_READ, MAP_SHARED, ffd, 0);
    assert(pre_rw != MAP_FAILED && pre_ro != MAP_FAILED);
    assert(fcntl(ffd, F_ADD_SEALS, F_SEAL_FUTURE_WRITE) == 0);

    memcpy(pre_rw, "live", 4);
    assert(mprotect(pre_ro, P, PROT_READ | PROT_WRITE) == 0);
    memcpy(pre_ro + 4, "ok", 2);
    char check[8] = {0};
    assert(lseek(ffd, 0, SEEK_SET) == 0);
    assert(read(ffd, check, 6) == 6 && memcmp(check, "liveok", 6) == 0);

    errno = 0;
    assert(write(ffd, "no", 2) == -1 && errno == EPERM);
    errno = 0;
    assert(madvise(pre_rw, P, MADV_REMOVE) == -1 && errno == EPERM);
    assert(memcmp(pre_rw, "liveok", 6) == 0);

    errno = 0;
    assert(mmap(NULL, P, PROT_READ | PROT_WRITE, MAP_SHARED, ffd, 0) == MAP_FAILED && errno == EPERM);
    unsigned char *new_ro = mmap(NULL, P, PROT_READ, MAP_SHARED, ffd, 0);
    assert(new_ro != MAP_FAILED);
    errno = 0;
    assert(mprotect(new_ro, P, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);

    /* Once pre-seal mappings are gone, stripped new_ro does NOT block F_SEAL_WRITE. */
    assert(munmap(pre_ro, P) == 0);
    assert(munmap(pre_rw, P) == 0);
    assert(fcntl(ffd, F_ADD_SEALS, F_SEAL_WRITE) == 0);
    assert(munmap(new_ro, P) == 0);
    assert(close(ffd) == 0);

    /* MAP_SHARED via O_RDONLY /proc/self/fd reopen does NOT block F_SEAL_WRITE. */
    int rwfd = do_memfd_create("ro-map", MFD_ALLOW_SEALING);
    assert(rwfd >= 0 && ftruncate(rwfd, (off_t)P) == 0);
    char ro_path[64];
    snprintf(ro_path, sizeof ro_path, "/proc/self/fd/%d", rwfd);
    int rofd = open(ro_path, O_RDONLY);
    assert(rofd >= 0);
    unsigned char *ro_reopen = mmap(NULL, P, PROT_READ, MAP_SHARED, rofd, 0);
    assert(ro_reopen != MAP_FAILED);
    assert(fcntl(rwfd, F_ADD_SEALS, F_SEAL_WRITE) == 0);
    assert(munmap(ro_reopen, P) == 0);
    assert(close(rofd) == 0 && close(rwfd) == 0);

    /* F_SEAL_EXEC on exec (0777) memfd: Linux v6.12 checks writable mappings
     * only when the caller's mask contains F_SEAL_WRITE, then expands F_SEAL_EXEC
     * to SHRINK|GROW|WRITE|FUTURE_WRITE; plain F_SEAL_EXEC succeeds while mapped. */
    int efd = do_memfd_create("exec-seal", MFD_ALLOW_SEALING);
    assert(efd >= 0 && ftruncate(efd, (off_t)P) == 0);
    unsigned char *em = mmap(NULL, P, PROT_READ | PROT_WRITE, MAP_SHARED, efd, 0);
    assert(em != MAP_FAILED);
    errno = 0;
    assert(fcntl(efd, F_ADD_SEALS, F_SEAL_EXEC | F_SEAL_WRITE) == -1 && errno == EBUSY);
    assert(fcntl(efd, F_GET_SEALS) == 0);
    assert(fcntl(efd, F_ADD_SEALS, F_SEAL_EXEC) == 0);
    assert(fcntl(efd, F_GET_SEALS) ==
           (F_SEAL_EXEC | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE));
    errno = 0;
    assert(fchmod(efd, 0666) == -1 && errno == EPERM);
    assert(fchmod(efd, 0755) == 0);
    assert(munmap(em, P) == 0);
    assert(close(efd) == 0);
}

int main(void) {
    test_names_flags_and_procfs();
    test_shrink_and_grow_seals();
    test_write_and_future_write_seals();
    puts("M10_MEMFD_OK");
    return 0;
}
"""


def test_memfd_seals(boot, tmp_path):
    """M10 B2 (#597): memfd_create flags/names, /proc/<pid>/fd reopen, and seals."""
    import os
    import subprocess

    from lumen_harness import BUILD_DIR
    from lumen_harness.rootfs import debugfs

    source = tmp_path / "m10_memfd.c"
    binary = tmp_path / "m10_memfd"
    source.write_text(MEMFD_SEALS_SOURCE)
    subprocess.run(
        [
            str(BUILD_DIR / "deps/zig/zig"),
            "cc",
            "-target",
            "x86_64-linux-musl",
            "-static",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(source),
            "-o",
            str(binary),
        ],
        env={
            **os.environ,
            "ZIG_GLOBAL_CACHE_DIR": str(tmp_path / "cache"),
            "ZIG_LOCAL_CACHE_DIR": str(tmp_path / "local"),
        },
        check=True,
    )
    disk = copy_rootfs(tmp_path)
    debugfs(disk, f'write "{binary}" /m10_memfd', write=True)
    m = boot_with_virtio_rng(boot, "qemutest", devices=Devices(blk_image=disk, rng=True))
    m.expect(r"lumen> ", 60)
    out = run(m, "linux /m10_memfd", 180)
    assert "M10_MEMFD_OK" in out, out
    assert re.search(r"linux: /m10_memfd exit=0 leaked_frames=0\b", out), out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
