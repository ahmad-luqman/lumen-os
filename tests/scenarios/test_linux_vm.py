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
