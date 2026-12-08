"""M8 ring-3 scenarios of cross-CPU TLB shootdowns (ARCHITECTURE section
15, "M8's tests"), each check an `ok` line of `tools/linux-m8/m8_vm`.
"""

import re

import pytest
from lumen_harness import require_heavy_shard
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


def _guest_disk(tmp_path, name, source):
    """Compile a static probe and install it only in a disposable rootfs copy."""
    import os
    import subprocess

    from lumen_harness import BUILD_DIR
    from lumen_harness.rootfs import debugfs

    path, binary = tmp_path / f"{name}.c", tmp_path / name
    path.write_text(source)
    subprocess.run(
        [str(BUILD_DIR / "deps/zig/zig"), "cc", "-target", "x86_64-linux-musl",
         "-static", "-O2", "-Wall", "-Wextra", "-Werror", str(path), "-o", str(binary)],
        env={**os.environ, "ZIG_GLOBAL_CACHE_DIR": str(tmp_path / "cache"),
             "ZIG_LOCAL_CACHE_DIR": str(tmp_path / "local")},
        check=True,
    )  # fmt: skip
    disk = copy_rootfs(tmp_path)
    debugfs(disk, f'write "{binary}" /{name}', write=True)
    return disk


def _run_m10_vm(boot, tmp_path, mode):
    disk = _guest_disk(tmp_path, "m10_vm", M10_VM_SOURCE)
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


def _pressure_meminfo(m):
    out = run(m, "vfstest cat /proc/meminfo")
    fields = {
        key: int(value)
        for key, value in re.findall(r"^([A-Za-z]+):\s+(\d+) kB$", out, re.MULTILINE)
    }
    assert {
        "MemTotal",
        "MemFree",
        "MemAvailable",
        "Cached",
        "Dirty",
        "Writeback",
        "Shmem",
    } <= fields.keys(), out
    assert re.search(r"^LumenProcSnapshotFallbacks: 0$", out, re.MULTILINE), out
    assert fields["MemFree"] <= fields["MemAvailable"] <= fields["MemTotal"], out
    return fields


def test_meminfo_and_ram_scaled_limits(boot, tmp_path):
    """#600/#529: stable owned MemTotal, scaled mount limits, dirty and shmem lifecycle."""
    from lumen_harness.shell import mem_frames

    # Above the old floor so a fixed 32 MiB mount quota cannot pass.
    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        memory="512M",
        devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True),
    )
    m.expect(r"lumen> ", 60)
    boot_frames = re.search(r"mem: frames: (\d+) usable,", m.output)
    assert boot_frames, m.output
    assert "mm: kreclaimd spawned" in m.output, m.output
    expected_limit = max(int(boot_frames[1]) // 8, 8192) * 4096
    mount = run(m, "mount")
    rows = [line.split() for line in mount.splitlines() if line.strip()]
    for path in ("/tmp", "/dev/shm"):
        matches = [row for row in rows if row[0] == path]
        assert len(matches) == 1, mount
        row = matches[0]
        assert len(row) == 6, mount
        assert row[1] == "tmpfs" and int(row[-1]) == expected_limit, mount
    sync = run(m, "sync", 120)
    assert sync.strip() == "sync: ok", sync
    before = _pressure_meminfo(m)
    _, owned, _, _ = mem_frames(m)
    assert before["MemTotal"] == owned * 4
    for path in ("/tmp/pressure.bin", "/pressure.bin"):
        out = run(m, f"vfstest write-pattern {path} 1048576", 120)
        assert "wrote 1048576" in out, out
    written = _pressure_meminfo(m)
    assert written["MemTotal"] == before["MemTotal"]
    assert written["Shmem"] == before["Shmem"] + 1024
    assert written["Dirty"] >= before["Dirty"] + 1024
    sync = run(m, "sync", 120)
    assert sync.strip() == "sync: ok", sync
    synced = _pressure_meminfo(m)
    assert synced["Dirty"] == 0 and synced["Writeback"] == 0
    for path in ("/tmp/pressure.bin", "/pressure.bin"):
        verified = run(m, f"vfstest verify-pattern {path} 1048576", 120)
        assert "verify-pattern: ok (1048576)" in verified, verified
        removed = run(m, f"vfstest unlink {path}")
        assert "unlink: ok" in removed, removed
    after = _pressure_meminfo(m)
    assert after["MemTotal"] == before["MemTotal"]
    assert after["Shmem"] == before["Shmem"]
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
     * sendfile and copy_file_range under F_SEAL_GROW. src_offset shortens
     * the first round by src_offset % PAGE_SIZE; later rounds are full. */
    struct {
        off_t src_offset;
        size_t dst_size;
        size_t src_size;
        size_t req_len;
        ssize_t expected;
    } splice_cases[] = {
        {1, 65535UL, 131073UL, 131072UL, 65535},
        {0, 96UL * 1024UL, 128UL * 1024UL, 128UL * 1024UL, 65536},
        {0, 100000UL, four_mib, 200000UL, 65536},
        {0, 4196UL, 4096UL, 8192UL, 4096},
        {0, 8UL * 1024UL, 8UL * 1024UL, 1024UL * 1024UL, 8192},
    };
    for (size_t i = 0; i < sizeof(splice_cases) / sizeof(splice_cases[0]); ++i) {
        int sfd = do_memfd_create("splice-src", 0);
        assert(sfd >= 0 && ftruncate(sfd, (off_t)splice_cases[i].src_size) == 0);
        int dfd = do_memfd_create("splice-dst", MFD_ALLOW_SEALING);
        assert(dfd >= 0 && ftruncate(dfd, (off_t)splice_cases[i].dst_size) == 0);
        assert(fcntl(dfd, F_ADD_SEALS, F_SEAL_GROW) == 0);

        off_t in_off = splice_cases[i].src_offset;
        assert(lseek(dfd, 0, SEEK_SET) == 0);
        assert(sendfile(dfd, sfd, &in_off, splice_cases[i].req_len) == splice_cases[i].expected);

        assert(in_off == splice_cases[i].src_offset + splice_cases[i].expected);
        if (i == 0) {
            errno = 0;
            assert(sendfile(dfd, sfd, &in_off, 131072) == -1 && errno == EPERM);
            assert(in_off == 65536 && lseek(dfd, 0, SEEK_CUR) == 65535);
        }

        in_off = splice_cases[i].src_offset;
        off_t out_off = 0;
        assert(do_copy_file_range(sfd, &in_off, dfd, &out_off, splice_cases[i].req_len) == splice_cases[i].expected);

        assert(in_off == splice_cases[i].src_offset + splice_cases[i].expected);
        assert(out_off == splice_cases[i].expected);
        if (i == 0) {
            errno = 0;
            assert(do_copy_file_range(sfd, &in_off, dfd, &out_off, 131072) == -1 && errno == EPERM);
            assert(in_off == 65536 && out_off == 65535);
        }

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
    disk = _guest_disk(tmp_path, "m10_memfd", MEMFD_SEALS_SOURCE)
    m = boot_with_virtio_rng(boot, "qemutest", devices=Devices(blk_image=disk, rng=True))
    m.expect(r"lumen> ", 60)
    out = run(m, "linux /m10_memfd", 180)
    assert "M10_MEMFD_OK" in out, out
    assert re.search(r"linux: /m10_memfd exit=0 leaked_frames=0\b", out), out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


# Built offline with the existing Rust musl sysroot; no crate dependencies.
_PRESSURE_GUEST = r"""
use std::collections::BTreeMap;
use std::fs::{File, read_to_string, remove_file};
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
unsafe extern "C" {
    fn pipe(fds: *mut i32) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
}
fn info() -> BTreeMap<String, u64> {
    read_to_string("/proc/meminfo").unwrap().lines().map(|line| {
        let mut words = line.split_whitespace();
        let key = words.next().unwrap().trim_end_matches(':').to_owned();
        (key, words.next().unwrap().parse().unwrap())
    }).collect()
}
fn channel() -> (File, File) {
    let mut fds = [-1; 2];
    // SAFETY: the two-element array is writable; successful pipe returns owned fds.
    assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: each new fd is transferred to exactly one File.
    unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) }
}
fn progress(message: std::fmt::Arguments<'_>) {
    println!("pressure: {message}");
    std::io::stdout().flush().unwrap();
}
fn main() {
    let total = info()["MemTotal"];
    let low_kb = (total / 64).max(4096);
    let soft_kb = (total / 8).max(32768);
    let baseline = info();
    progress(format_args!("pressure probe total_kb={total} low_kb={low_kb}"));
    // Prime clean cache, then consume free RAM plus half that cache. Repeat
    // until the worker has made progress; event floors only. Fault retry
    // is covered deterministically by ktests, not by a scheduling race.
    for attempt in 0..8 {
        let mut seed = File::create("/pressure-seed").unwrap();
        let chunk = [0x5a; 65536];
        for _ in 0..(soft_kb * 3 / 4 / 64) { seed.write_all(&chunk).unwrap(); }
        seed.sync_all().unwrap();
        let start = info();
        let reclaimable = start["MemAvailable"] - start["MemFree"];
        assert!(reclaimable >= low_kb * 2);
        let mut probe = vec![0u8; ((start["MemFree"] + reclaimable / 2) * 1024) as usize];
        let mut waited = false;
        for i in (0..probe.len()).step_by(4096) {
            // SAFETY: i indexes our owned live vector; volatile forces a fault.
            unsafe { probe.as_mut_ptr().add(i).write_volatile(0x91); }
            if !waited && i % (256 * 1024) == 0 && info()["MemFree"] < low_kb {
                // Keep the holder live until kreclaimd has made real progress.
                for wait in 0..100000 {
                    let now = info();
                    if now["LumenReclaimPasses"] > start["LumenReclaimPasses"] { break; }
                    assert!(wait < 99999, "reclaim probe exhausted: {now:?}");
                    std::thread::yield_now();
                }
                waited = true;
            }
        }
        drop(probe);
        drop(seed);
        remove_file("/pressure-seed").unwrap();
        let after = info();
        if after["LumenReclaimPasses"] > baseline["LumenReclaimPasses"] { break; }
        assert!(attempt < 7, "pressure probes exhausted: {after:?}");
        progress(format_args!("repeat pressure probe until the worker reclaims"));
    }
    let io_baseline = info();
    let held_bytes = (total * 1024 / 2) as usize;
    // Round up to whole chunks across 16 files: at least twice owned RAM.
    let chunks = (total * 1024 * 2).div_ceil(16 * 65536);
    let io_bytes = chunks * 16 * 65536;
    progress(format_args!("start total_kb={total} held_bytes={held_bytes} io_bytes={io_bytes}"));
    let (mut ready_r, mut ready_w) = channel();
    let (mut release_r, mut release_w) = channel();
    // SAFETY: single-threaded program; both branches use only their own memory/fds.
    let pid = unsafe { fork() };
    assert!(pid >= 0);
    if pid == 0 {
        drop(ready_r); drop(release_w);
        let mut held = vec![0u8; held_bytes];
        for i in (0..held.len()).step_by(4096) {
            // SAFETY: i is within this exclusively owned vector.
            unsafe { held.as_mut_ptr().add(i).write_volatile(0xa5); }
            if i % (16 * 1024 * 1024) == 0 {
                progress(format_args!("holder touched={} of {held_bytes}", i + 4096));
            }
        }
        progress(format_args!("holder ready"));
        ready_w.write_all(b"R").unwrap();
        let mut release = [0];
        release_r.read_exact(&mut release).unwrap();
        assert_eq!(release, *b"D");
        for i in (0..held.len()).step_by(4096) {
            // SAFETY: i remains within the live vector.
            assert_eq!(unsafe { held.as_ptr().add(i).read_volatile() }, 0xa5);
        }
        progress(format_args!("holder verified"));
        return;
    }
    drop(ready_w); drop(release_r);
    let mut ready = [0];
    ready_r.read_exact(&mut ready).unwrap();
    assert_eq!(ready, *b"R");
    progress(format_args!("write phase"));
    let mut peak = 0;
    let mut sample = || {
        let snapshot = info();
        assert_eq!(snapshot["MemTotal"], total);
        peak = peak.max(snapshot["Cached"] - snapshot["Shmem"]);
    };
    // Retain all files until the read phase. Twice owned RAM in file data
    // with half of RAM held anonymously proves growth beyond the fixed cap.
    let mut buffer = vec![0u8; 65536];
    for file in 0..16u8 {
        buffer.fill(file + 1);
        let mut out = File::create(format!("/pressure-{file}")).unwrap();
        for chunk in 0..chunks {
            out.write_all(&buffer).unwrap();
            if (chunk + 1) % 256 == 0 || chunk + 1 == chunks {
                sample();
                progress(format_args!("write file={file} bytes={} of {io_bytes}",
                    (u64::from(file) * chunks + chunk + 1) * 65536));
            }
        }
    }
    // Second phase: consume the remaining headroom so read preflight crosses
    // the low watermark even when half-RAM plus the soft cache target fits.
    let headroom = info()["MemFree"].saturating_sub(low_kb / 2);
    let mut pressure = vec![0u8; (headroom * 1024) as usize];
    for i in (0..pressure.len()).step_by(4096) {
        // SAFETY: i is within the live vector; retain it through all reads.
        unsafe { pressure.as_mut_ptr().add(i).write_volatile(0x71); }
    }
    progress(format_args!("read/verify phase"));
    for file in 0..16u8 {
        let path = format!("/pressure-{file}");
        let mut input = File::open(&path).unwrap();
        for chunk in 0..chunks {
            input.read_exact(&mut buffer).unwrap();
            assert!(buffer.iter().all(|&byte| byte == file + 1));
            if (chunk + 1) % 256 == 0 || chunk + 1 == chunks {
                sample();
                progress(format_args!("read file={file} bytes={} of {io_bytes}",
                    (u64::from(file) * chunks + chunk + 1) * 65536));
            }
        }
        assert_eq!(input.read(&mut buffer).unwrap(), 0);
        // Close before unlink: open-unlinked ext4 data uses the separate
        // non-evictable detached quota (32 MiB here), below this file size.
        drop(input);
        remove_file(path).unwrap();
    }
    let after = info(); // snapshot the I/O phase before releasing the holder
    progress(format_args!("files verified/removed; releasing holder"));
    release_w.write_all(b"D").unwrap();
    let mut status = -1;
    // SAFETY: pid names our child and status points to writable storage.
    assert_eq!(unsafe { waitpid(pid, &mut status, 0) }, pid);
    assert_eq!(status, 0); // the anonymous-memory holder also survived
    // Both design floors reject the old fixed 32/64 MiB limits.
    assert!(peak > 65536 && peak > total / 16, "peak={peak} total={total}");
    for key in ["LumenLowMemSets", "LumenReclaimPasses"] {
        let delta = after[key] - io_baseline[key];
        assert!(delta >= 1, "I/O phase {key} did not advance: {after:?}");
        println!("pressure-io-counter {key}={delta}");
    }
    drop(pressure);
    for key in ["LumenLowMemSets", "LumenReclaimPasses", "LumenReclaimFreed"] {
        let delta = after[key] - baseline[key];
        assert!(delta >= 1, "{key} did not advance");
        println!("pressure-counter {key}={delta}");
    }
    println!("pressure-ok total={total} peak={peak} written={io_bytes} read={io_bytes}");
    std::io::stdout().flush().unwrap();
}
"""


def _pressure_binary(tmp_path):
    import subprocess
    from pathlib import Path

    source = tmp_path / "pressure.rs"
    binary = tmp_path / "pressure"
    source.write_text(_PRESSURE_GUEST)
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    host = subprocess.check_output(["rustc", "--print", "host-tuple"], text=True).strip()
    linker = Path(sysroot) / "lib" / "rustlib" / host / "bin" / "rust-lld"
    subprocess.run(
        [
            "rustc",
            "--edition=2024",
            "-O",
            "--target=x86_64-unknown-linux-musl",
            "-C",
            f"linker={linker}",
            "-C",
            "linker-flavor=ld.lld",
            "-C",
            "target-feature=+crt-static",
            str(source),
            "-o",
            str(binary),
        ],
        check=True,
    )
    return binary


# Main run 47647908177: reclaim took 568/575/488/716 s on shards 1-4;
# other scenarios took 259/628/435/675 s, leaving shard 1 the most room.
# PR run 47644252797 whole jobs took 26.7/32.4/25.8/37.8 min.
_RECLAIM_HEAVY_SHARD = 1


@pytest.mark.heavy
def test_page_cache_reclaim_under_memory_pressure(boot, tmp_path):
    """#600: 2 GiB, half-RAM holder, twice-RAM I/O, then read pressure."""
    require_heavy_shard("test_page_cache_reclaim_under_memory_pressure", _RECLAIM_HEAVY_SHARD)

    import subprocess

    from lumen_harness.rootfs import debugfs, find_e2fsprogs

    disk = copy_rootfs(tmp_path)
    # Expand the existing ext4 filesystem offline, retaining its boot programs.
    with disk.open("r+b") as image:
        image.truncate(6 * 1024**3)
    _, e2fsck = find_e2fsprogs()
    subprocess.run([str(e2fsck.parent / "resize2fs"), str(disk)], check=True)
    # Check filesystem geometry, not just the backing file length.
    header = subprocess.check_output([str(e2fsck.parent / "dumpe2fs"), "-h", str(disk)], text=True)
    geometry = {
        key: int(value)
        for key, value in re.findall(
            r"^(Block count|Free blocks|Block size):\s+(\d+)$", header, re.MULTILINE
        )
    }
    assert geometry["Block count"] * geometry["Block size"] == 6 * 1024**3, header
    assert geometry["Free blocks"] * geometry["Block size"] > 4 * 1024**3 + 64 * 1024**2, header
    binary = _pressure_binary(tmp_path)
    debugfs(disk, f'write "{binary}" /pressure-test', write=True)
    debugfs(disk, "set_inode_field /pressure-test mode 0100755", write=True)
    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        memory="2G",
        devices=Devices(blk_image=disk, rng=True),
    )
    m.expect(r"lumen> ", 180)
    out = run(m, "linux /pressure-test", 1800)
    match = re.search(r"pressure-ok total=(\d+) peak=(\d+) written=(\d+) read=(\d+)", out)
    assert match, out
    total, peak, written, read = map(int, match.groups())
    assert written == read and written >= total * 1024 * 2, out
    # Floor only: cache residency varies with reclaim scheduling on busy hosts.
    assert peak > max(65536, total // 16), out
    for key in ("LumenLowMemSets", "LumenReclaimPasses", "LumenReclaimFreed"):
        counter = re.search(rf"pressure-counter {key}=(\d+)", out)
        assert counter and int(counter[1]) >= 1, out
    for key in ("LumenLowMemSets", "LumenReclaimPasses"):
        counter = re.search(rf"pressure-io-counter {key}=(\d+)", out)
        assert counter and int(counter[1]) >= 1, out
    assert "linux: /pressure-test exit=0 " in out, out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


OOM_GUEST_SOURCE = r"""
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE 23
#endif
#define P 4096UL
static size_t available(void) {
    char text[8192];
    int fd = open("/proc/meminfo", O_RDONLY); assert(fd >= 0);
    ssize_t n = read(fd, text, sizeof(text)-1); assert(n > 0);
    text[n] = 0; assert(close(fd) == 0);
    char *line = strstr(text, "MemAvailable:"); assert(line);
    return strtoul(line + strlen("MemAvailable:"), NULL, 10) * 1024;
}
int main(void) {
    setbuf(stdout, NULL);
    size_t mem = available(); /* One snapshot shared by both children. */
    int ready[2], gate[2]; assert(pipe(ready) == 0 && pipe(gate) == 0);
    printf("oom driver pid=%d available=%zu\n", getpid(), mem);
    pid_t big = fork(); assert(big >= 0);
    if (!big) {
        close(ready[0]); close(gate[0]); close(gate[1]);
        assert(prctl(PR_SET_NAME, "oom-big") == 0);
        size_t size = (mem / P * 70 / 100) * P;
        printf("oom big pid=%d size=%zu\n", getpid(), size);
        void *p = mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED || madvise(p, size, MADV_POPULATE_WRITE) != 0) {
            puts("oom populate failed"); _exit(2); /* EOF wakes the driver. */
        }
        puts("oom filled");
        assert(write(ready[1], "F", 1) == 1); close(ready[1]);
        for (;;) pause();
    }
    pid_t small = fork(); assert(small >= 0);
    if (!small) {
        close(ready[0]); close(ready[1]); close(gate[1]);
        assert(prctl(PR_SET_NAME, "oom-small") == 0);
        printf("oom small pid=%d\n", getpid());
        char token; assert(read(gate[0], &token, 1) == 1 && token == 'G'); close(gate[0]);
        size_t size = (mem / P * 50 / 100) * P;
        volatile unsigned char *p = mmap(NULL, size, PROT_READ|PROT_WRITE,
                                        MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        assert(p != MAP_FAILED);
        /* Plain stores force ring-3 faults; MADV_POPULATE would return ENOMEM. */
        for (size_t i = 0; i < size; i += P) p[i] = 0x63;
        puts("oom small done"); _exit(0);
    }
    close(ready[1]); close(gate[0]);
    char token;
    if (read(ready[0], &token, 1) != 1 || token != 'F') {
        kill(big, SIGKILL); kill(small, SIGKILL);
        waitpid(big, NULL, 0); waitpid(small, NULL, 0);
        puts("oom populate failed"); return 2;
    }
    close(ready[0]); assert(write(gate[1], "G", 1) == 1); close(gate[1]);
    int st;
    assert(waitpid(small, &st, 0) == small);
    printf("oom small exit=%d\n", WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    assert(waitpid(big, &st, 0) == big);
    printf("oom big exit=%d\n", WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
    assert(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
    puts("OOM_OK"); return 0;
}
"""


def test_oom_kills_largest_process(boot, tmp_path):
    """#643: Big is killed by Small's ring-3 fault; Small and the driver survive."""
    from lumen_harness.klog import OOM_FALLBACK_WARNING, OOM_KILL_WARNING
    from lumen_harness.shell import read_output, wait_for_output

    disk = _guest_disk(tmp_path, "oom", OOM_GUEST_SOURCE)
    # 128 MiB fails in Limine's high-memory allocator before kernel entry.
    m = boot_with_virtio_rng(
        boot, "qemutest", memory="256M", devices=Devices(blk_image=disk, rng=True)
    )
    m.expect(r"lumen> ", 60)
    start = len(m.output)
    m.send_line("linux /oom")
    # The 180 s waits are hang guards, not elapsed-time assertions. Include setup failure so
    # a failed populate cannot leave the test waiting for a nonexistent kill.
    event = wait_for_output(
        m, start, rf"(?m:{OOM_KILL_WARNING})|oom populate failed|linux: /oom exit=", 180
    )
    assert event.groupdict().get("victim") is not None, m.output[start:]
    out = read_output(m, "linux /oom", 180, allow=OOM_KILL_WARNING)
    pids = {name: int(pid) for name, pid in re.findall(r"oom (driver|big|small) pid=(\d+)", out)}
    assert pids.keys() == {"driver", "big", "small"}, out
    kills = [re.search(OOM_KILL_WARNING, line) for line in out.logs]
    kills = [match for match in kills if match]
    assert len(kills) == 1, out.logs
    assert int(kills[0]["victim"]) == pids["big"], out.logs
    assert int(kills[0]["faulter"]) == pids["small"], out.logs
    big_size = int(re.search(r"oom big pid=\d+ size=(\d+)", out)[1])
    assert kills[0]["comm"] == "oom-big"
    assert int(kills[0]["kb"]) * 1024 >= big_size
    assert not any(re.search(OOM_FALLBACK_WARNING, line) for line in out.logs)
    for line in ("oom filled", "oom small done", "oom small exit=0", "oom big exit=137", "OOM_OK"):
        assert line in out, out
    assert "linux: /oom exit=0 " in out, out
    assert "oom-shell-alive" in run(m, "echo oom-shell-alive")
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
