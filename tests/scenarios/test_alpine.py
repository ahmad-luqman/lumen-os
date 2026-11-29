"""Unmodified Alpine Linux software on Lumen's writable ext4 rootfs.

M7 checks individual applets and ash built-ins; M8's D1 gate runs ash
scripts, external commands, pipelines and background jobs (#393).
"""

import hashlib
import os
import re
import sqlite3
import struct
import sys

import pytest
from lumen_harness import BUILD_DIR, netfix
from lumen_harness.crash import BEGIN as CRASH_BEGIN
from lumen_harness.klog import unexpected_warnings
from lumen_harness.netfix import NetFixture
from lumen_harness.qemu import (
    EXIT_SUCCESS,
    SERVICE_ADDRESS,
    Devices,
    Machine,
    wait_restricted_dhcp_lease,
)
from lumen_harness.rootfs import (
    BUSYBOX_EXIT,
    copy_dev_rootfs,
    copy_rootfs,
    debugfs,
    debugfs_names,
    e2fsck_check,
    run_busybox,
    warm_up,
)
from lumen_harness.shell import PROMPT, run

BOOT_TIMEOUT = 60
MINIROOTFS = BUILD_DIR / "deps" / "alpine-minirootfs"
ASH_PROMPT = r"[~/][^\n]* # "


class Busybox:
    """Runs `/bin/busybox` applets, each one's leaked frames exactly the
    page-cache pages of the files it creates (or frees)."""

    def __init__(self, m):
        self.m = m
        warm_up(m)

    def __call__(self, args, *, status=0, leaked=0):
        """`/bin/busybox <args>`'s output, less the `linux:` line, which must
        give `status` as its exit code and `leaked` frames."""
        done = run_busybox(self.m, args)
        assert done.status == status, done.raw
        assert done.leaked == leaked, f"expected leaked_frames={leaked}:\n{done.raw}"
        return done.output

    def assert_gone(self, path):
        """`ls <path>` fails: no such file or directory."""
        out = self("ls " + path, status=1)
        assert "No such file or directory" in out, out


def test_alpine_minirootfs_coreutils(boot, tmp_path):
    """Alpine's minirootfs (`build/alpine-rootfs.ext4`, copied for this
    test) boots as `/`, and its dynamic `/bin/busybox` runs through
    `/lib/ld-musl-x86_64.so.1`:

    - `cat` and `ls` read the files as the host has them;
    - `cp` copies a file to tmpfs; `mv` moves it from `/tmp` to `/` and
      back (across mounts: rename's EXDEV, then busybox copies and
      unlinks), and a directory tree the same way, the source gone each
      time and `cmp` finding the copy equal;
    - `grep -n`, `sed -n` with `p`, `sed -i` (a temporary file renamed over
      an ext4 one) and `awk` (a field filter, `END`'s `NR`) give what the
      same tools give on the host's copy of the files;
    - uncompressed `tar -cf` onto tmpfs, `-tf` listing it, and `-xf` onto
      ext4, the extracted files equal to the originals;
    - `ash -s` runs a script of built-ins fed line by line on stdin over
      serial (arithmetic, `cd` and `$PWD`, `for`, `[`, `case`, `read`), and
      its `exit 3` is the process's exit code.

    Each run leaks exactly the pages of the files it makes (or frees),
    every kernel stack's page tables included (#300). Then `sync` and
    `exit`; the image passes the host's `e2fsck -fn`, and its `debugfs`
    finds the changes on the disk: `/group.sed` edited, `/untar`'s files
    equal to the host's, `/` holding exactly the image's names plus the
    test's (the moved file and tree gone, no temporary file left), and
    `/tmp` (a tmpfs mount over it) empty there."""
    passwd = (MINIROOTFS / "etc" / "passwd").read_text()
    group = (MINIROOTFS / "etc" / "group").read_text()
    release = (MINIROOTFS / "etc" / "alpine-release").read_text()

    disk = copy_rootfs(tmp_path)
    m = boot("qemutest", devices=Devices(blk_image=disk, rng=True))
    m.expect(PROMPT, BOOT_TIMEOUT)
    busybox = Busybox(m)
    # The files the applets read in the page cache first, and ash's history
    # file made (it appends to it): no run counts their pages.
    for path in ("/etc/passwd", "/etc/group", "/etc/alpine-release"):
        assert re.fullmatch(r"read: \d+\n", run(m, f"vfstest read {path} 8192"))
    assert run(m, "vfstest write /.ash_history x") == "wrote 1\n"

    # ls and cat.
    assert busybox("cat /etc/alpine-release") == release
    assert busybox("cat /etc/passwd") == passwd
    top = busybox("ls -1 --color=never /").split()
    assert {"bin", "dev", "etc", "lib", "proc", "tmp", "usr"} <= set(top), top
    listing = busybox("ls -ln --color=never /etc/passwd")
    assert re.fullmatch(rf"-rw-r--r-- +1 +0 +0 +{len(passwd)} .* /etc/passwd\n", listing), listing

    # cp, then mv across the mounts both ways: a file, then a tree. A copy
    # holds a page (`leaked=1`); a move frees the source's as it fills the
    # destination's.
    assert busybox("cp /etc/passwd /tmp/passwd", leaked=1) == ""
    assert busybox("cmp /etc/passwd /tmp/passwd") == ""
    assert busybox("mv /tmp/passwd /passwd.moved") == ""
    assert busybox("cat /passwd.moved") == passwd
    busybox.assert_gone("/tmp/passwd")
    assert busybox("mv /passwd.moved /tmp/passwd.back") == ""
    assert busybox("cmp /etc/passwd /tmp/passwd.back") == ""
    busybox.assert_gone("/passwd.moved")

    assert busybox("mkdir -p /tmp/tree/sub") == ""
    assert busybox("cp /etc/group /tmp/tree/sub/group", leaked=1) == ""
    assert busybox("mv /tmp/tree /tree") == ""
    assert busybox("cmp /etc/group /tree/sub/group") == ""
    busybox.assert_gone("/tmp/tree")
    assert busybox("mv /tree /tmp/tree2") == ""
    assert busybox("cmp /etc/group /tmp/tree2/sub/group") == ""
    busybox.assert_gone("/tree")

    # grep, sed, awk, against the host's copies of the files.
    lines = passwd.splitlines()
    roots = "".join(f"{n}:{line}\n" for n, line in enumerate(lines, 1) if "root" in line)
    assert busybox("grep -n root /etc/passwd") == roots
    nologin = sum(1 for line in lines if line.endswith("/sbin/nologin"))
    assert busybox("grep -c /sbin/nologin$ /etc/passwd") == f"{nologin}\n"
    root_line = next(line for line in lines if line.startswith("root:"))
    assert busybox("sed -n s/^root:/ROOT:/p /etc/passwd") == "ROOT:" + root_line[5:] + "\n"
    assert busybox("cp /etc/group /group.sed", leaked=1) == ""
    assert busybox("sed -i s/^root:/toor:/ /group.sed") == ""
    edited = "".join(
        ("toor:" + line[5:] if line.startswith("root:") else line) + "\n"
        for line in group.splitlines()
    )
    assert busybox("cat /group.sed") == edited
    uid0 = "".join(f"{f[0]}|{f[6]}\n" for f in (line.split(":") for line in lines) if f[2] == "0")
    assert busybox("awk -F: '$3 == 0 { print $1 \"|\" $7 }' /etc/passwd") == uid0
    assert busybox("awk 'END { print NR }' /etc/passwd") == f"{len(lines)}\n"

    # tar: created on tmpfs (one page: two headers, two files, the end),
    # extracted onto ext4 (a page per file).
    assert busybox("tar -cf /tmp/etc.tar -C /etc passwd group", leaked=1) == ""
    assert busybox("tar -tf /tmp/etc.tar") == "passwd\ngroup\n"
    assert busybox("mkdir /untar") == ""
    assert busybox("tar -xf /tmp/etc.tar -C /untar", leaked=2) == ""
    assert busybox("cmp /etc/passwd /untar/passwd") == ""
    assert busybox("cmp /etc/group /untar/group") == ""

    # ash -s: built-ins only, the script fed a line at a time. Each `echo`
    # prints text its typed line doesn't contain, so the terminal's echo of
    # that line can't match the pattern.
    ash_from = len(m.output)
    m.send_line("linux /bin/busybox ash -s")
    m.expect(ASH_PROMPT, 30)
    script = [
        ('echo "sum=$((6 * 7))"', r"^sum=42\r?\n"),
        ('cd /tmp && echo "cwd=$PWD"', r"^cwd=/tmp\r?\n"),
        ('for i in 1 2 3; do echo "loop-$i"; done', r"^loop-1\r?\nloop-2\r?\nloop-3\r?\n"),
        ('R=release; [ -f /etc/alpine-$R ] && echo "found-$R"', r"^found-release\r?\n"),
        ('case $PWD in /tmp) echo "case-$PWD";; esac', r"^case-/tmp\r?\n"),
    ]
    for line, expected in script:
        m.send_line(line)
        m.expect(re.compile(expected, re.MULTILINE), 20)
        m.expect(ASH_PROMPT, 20)
    m.send_line("read NAME")
    m.send_line("lumen-input")
    m.expect(ASH_PROMPT, 20)
    m.send_line('echo "read=$NAME"')
    m.expect(re.compile(r"^read=lumen-input\r?\n", re.MULTILINE), 20)
    m.expect(ASH_PROMPT, 20)
    m.send_line("exit 3")
    m.expect(r"linux: /bin/busybox exit=3 leaked_frames=0\n", 30)
    m.expect(PROMPT, 10)
    assert CRASH_BEGIN not in m.output
    assert unexpected_warnings(m.output[ash_from:]) == []

    assert run(m, "sync", 60) == "sync: ok\n"
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
    e2fsck_check(disk)

    pristine = debugfs_names(BUILD_DIR / "alpine-rootfs.ext4", "/")
    assert "tmp" in pristine, pristine
    assert debugfs_names(disk, "/") == pristine | {".ash_history", "group.sed", "untar"}
    assert debugfs_names(disk, "/tmp") == set()
    assert debugfs_names(disk, "/untar") == {"passwd", "group"}
    assert debugfs(disk, "cat /group.sed") == edited
    assert debugfs(disk, "cat /untar/passwd") == passwd
    assert debugfs(disk, "cat /untar/group") == group


def test_ash_scripts_and_pipelines(boot, tmp_path):
    """D1: real ash scripts on the developer image, with exact output and status.

    External commands carry more than a pipe's capacity through three stages;
    redirections, subshell isolation, command substitution, signal/EXIT traps
    and selected background waits preserve data, exit statuses and child reaping.
    FIFO handshakes establish readiness for selected waits. Bare wait returns
    zero and leaves both children reaped; this does not prove it blocked.
    The changed ext4 files survive sync and pass the host's fsck.
    """
    # The developer image is its own target (`make rootfs-dev`): `make test`
    # leaves it out (test_make_deps_build_and_test_leave_the_dev_image_out),
    # so a local run without it skips. CI builds it first, so there a missing
    # image fails rather than skips, and the gate can't pass unchecked.
    if not (BUILD_DIR / "alpine-dev.ext4").is_file():
        if os.environ.get("CI") and sys.platform == "linux":
            pytest.fail("build/alpine-dev.ext4 is missing: CI runs `make rootfs-dev` first")
        pytest.skip("no build/alpine-dev.ext4 (run `make rootfs-dev`)")
    disk = copy_dev_rootfs(tmp_path)
    script = tmp_path / "d1.sh"
    script.write_text(
        r"""set -eu
export PATH=/bin:/usr/bin
/bin/busybox mkdir /ash-d1
cd /ash-d1

# Explicit busybox paths force external execs, even for ash built-ins.
# 108894 bytes, larger than the default 65536-byte pipe, and EOF at each hop.
/bin/busybox seq 1 20000 | /bin/busybox cat | /bin/busybox awk '
    NR == 1 { first = $1 }
    NF != 1 || $1 != NR { exit 31 }
    { sum += $1; last = $1 }
    END { printf "pipeline=%d,%d,%d,%d\n", NR, first, last, sum }
'
/bin/busybox false | /bin/busybox true
left=$?
if /bin/busybox true | /bin/busybox false; then right=0; else right=$?; fi
printf 'pipeline-status=%s,%s\n' "$left" "$right"

printf 'discard this longer content\n' > data
printf 'alpha\n' > data
printf 'beta\n' >> data
/bin/busybox cat < data
{ printf 'stdout\n'; printf 'stderr\n' >&2; } > out 2> err
/bin/busybox cat out err
{ printf 'merged-out\n'; printf 'merged-err\n' >&2; } > merged 2>&1
/bin/busybox cat merged
# Order matters: stderr keeps the old stdout while stdout goes to a file.
{ printf 'file-only\n'; printf 'console-only\n' >&2; } 2>&1 > ordered
/bin/busybox cat ordered
printf 'stdout-restored\n'

value=parent
(cd /tmp; value=child; printf 'subshell=%s,%s\n' "$PWD" "$value")
printf 'parent=%s,%s\n' "$PWD" "$value"
captured=$(/bin/busybox printf 'first\nsecond\n\n')
[ "$captured" = 'first
second' ]
printf 'substitution=<%s>\n' "$captured"
if captured=$(/bin/busybox ash -c 'printf failed-value; exit 19'); then
    status=0
else
    status=$?
fi
printf 'substitution-status=%s,%s\n' "$status" "$captured"

# Execute a shell script, retaining argv and env.
cat > child.sh <<'CHILD'
#!/bin/sh
printf 'script=%s,%s,%s,%s\n' "$#" "$1" "$D1_VALUE" "$PWD"
exit 17
CHILD
/bin/busybox chmod 755 child.sh
export D1_VALUE=inherited
if ./child.sh 'two words'; then status=0; else status=$?; fi
printf 'script-status=%s\n' "$status"

# cat prints the source; ash's ENOEXEC fallback would execute its echo.
# This distinguishes the kernel's shebang handling from that fallback.
cat > cat.sh <<'CAT'
#!/bin/busybox cat
echo ash-fallback
CAT
/bin/busybox chmod 755 cat.sh
./cat.sh

trapped=missing
trap 'trapped=USR1' USR1
/bin/busybox kill -USR1 "$$"
printf 'trap=%s\n' "$trapped"
trap - USR1

assert_reaped() {
    if kill -0 "$1" 2>/dev/null; then
        printf 'not-reaped=%s\n' "$2"
        exit 31
    fi
}

# Both children announce readiness before the parent releases the second
# first. The first cannot finish until after wait has selected the second.
/bin/busybox mkfifo ready first-go second-go
(
    printf 'first\n' > ready
    read -r token < first-go
    [ "$token" = release-first ]
    printf 'first-done\n' > first-result
    exit 7
) &
first=$!
read -r ready_name < ready
[ "$ready_name" = first ]
kill -0 "$first"
(
    printf 'second\n' > ready
    read -r token < second-go
    [ "$token" = release-second ]
    printf 'second-done\n' > second-result
    exit 9
) &
second=$!
read -r ready_name < ready
[ "$ready_name" = second ]
[ "$first" != "$second" ]
kill -0 "$second"
printf 'release-second\n' > second-go
if wait "$second"; then status=0; else status=$?; fi
printf 'wait-second=%s\n' "$status"
assert_reaped "$second" selected-second
[ ! -e first-result ]
/bin/busybox cat second-result
printf 'release-first\n' > first-go
if wait "$first"; then status=0; else status=$?; fi
printf 'wait-first=%s\n' "$status"
assert_reaped "$first" selected-first
/bin/busybox cat first-result

# Bare wait returns zero despite distinct non-zero child statuses, and leaves
# both children reaped. This does not prove it blocked while they were alive:
# ash can incidentally reap finished children before the kill -0 checks.
(printf 'all-a\n' > all-a; exit 3) &
all_a=$!
(printf 'all-b\n' > all-b; exit 5) &
all_b=$!
if wait; then status=0; else status=$?; fi
printf 'wait-all=%s\n' "$status"
assert_reaped "$all_a" wait-all-a
assert_reaped "$all_b" wait-all-b
/bin/busybox cat all-a all-b
/bin/busybox rm ready first-go second-go
trap 'printf "exit-trap=%s\n" "$?"' EXIT
exit 23
""",
        encoding="utf-8",
    )
    # Stage only this test's disk, before QEMU opens it. The script never
    # travels through the console, so echoed source cannot satisfy a check.
    debugfs(disk, f'write "{script}" /d1.sh', write=True)
    m = boot("qemutest", memory="512M", devices=Devices(blk_image=disk, rng=True))
    m.expect(PROMPT, BOOT_TIMEOUT)
    done = run_busybox(m, "ash /d1.sh")
    assert done.status == 23, done.raw
    assert done.output.splitlines() == [
        "pipeline=20000,1,20000,200010000",
        "pipeline-status=0,1",
        "alpha",
        "beta",
        "stdout",
        "stderr",
        "merged-out",
        "merged-err",
        "console-only",
        "file-only",
        "stdout-restored",
        "subshell=/tmp,child",
        "parent=/ash-d1,parent",
        "substitution=<first",
        "second>",
        "substitution-status=19,failed-value",
        "script=1,two words,inherited,/ash-d1",
        "script-status=17",
        "#!/bin/busybox cat",
        "echo ash-fallback",
        "trap=USR1",
        "wait-second=9",
        "second-done",
        "wait-first=7",
        "first-done",
        "wait-all=0",
        "all-a",
        "all-b",
        "exit-trap=23",
    ], done.raw
    assert CRASH_BEGIN not in m.output
    assert run(m, "sync", 60) == "sync: ok\n"
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
    e2fsck_check(disk)
    for name, contents in {
        "data": "alpha\nbeta\n",
        "out": "stdout\n",
        "err": "stderr\n",
        "merged": "merged-out\nmerged-err\n",
        "ordered": "file-only\n",
        "first-result": "first-done\n",
        "second-result": "second-done\n",
        "all-a": "all-a\n",
        "all-b": "all-b\n",
    }.items():
        assert debugfs(disk, f"cat /ash-d1/{name}") == contents, name
    assert debugfs_names(disk, "/ash-d1") == {
        "data",
        "out",
        "err",
        "merged",
        "ordered",
        "child.sh",
        "cat.sh",
        "first-result",
        "second-result",
        "all-a",
        "all-b",
    }


def _require_dev_rootfs() -> None:
    """Skip locally when `build/alpine-dev.ext4` hasn't been built; fail on Linux CI."""
    if not (BUILD_DIR / "alpine-dev.ext4").is_file():
        if os.environ.get("CI") and sys.platform == "linux":
            pytest.fail("build/alpine-dev.ext4 is missing: CI runs `make rootfs-dev` first")
        pytest.skip("no build/alpine-dev.ext4 (run `make rootfs-dev`)")


def test_gcc_gpp_compile_cpp_and_shared_lib(boot, tmp_path):
    """D2: unmodified Alpine gcc/g++ and GNU make on the developer image at 512 MiB.

    `make -j1` compiles a C helper object with `gcc -O2`, a C++ shared library
    (`libthrow.so`) with `g++ -O2 -fPIC -shared`, and a C++ executable linked
    against both with `-Wl,-rpath,.`; running it verifies normal calls and a
    C++ `std::runtime_error` thrown and unwound with RAII destructors across
    the `.so` boundary. `make -j1 -q` confirms targets are up to date, then
    `make -j2` runs two recipes locked in a two-way FIFO handshake using GNU
    make 4.4's FIFO jobserver (`--jobserver-auth=fifo:`, empty stderr), so the
    build finishes only if both run concurrently. Afterwards `mem` confirms the
    free-frame minimum since initialization stayed at or above 64 MiB through
    the build (and below the post-build free count), and the synced ext4 image
    passes `e2fsck -fn` with the build outputs present.
    """
    _require_dev_rootfs()
    disk = copy_dev_rootfs(tmp_path)
    script = tmp_path / "d2.sh"
    script.write_text(
        r"""set -eu
export PATH=/bin:/usr/bin
mkdir /d2
cd /d2

cat > helper.h <<'EOF'
int helper_add(int a, int b);
EOF

cat > helper.c <<'EOF'
#include "helper.h"
int helper_add(int a, int b) { return a + b; }
EOF

cat > lib.hpp <<'EOF'
#pragma once
int risky(int x, int *dtor_hits);
EOF

cat > lib.cpp <<'EOF'
#include "lib.hpp"
#include <stdexcept>

namespace {
struct Guard {
    int *hits;
    ~Guard() { ++(*hits); }
};
}

int risky(int x, int *dtor_hits) {
    Guard g{dtor_hits};
    if (x > 1) {
        throw std::runtime_error("too big");
    }
    return x + 10;
}
EOF

cat > main.cpp <<'EOF'
#include "lib.hpp"
#include <exception>
#include <iostream>
#include <string>

extern "C" {
#include "helper.h"
}

int main() {
    int dtor_hits = 0;
    int sum = helper_add(20, 22);
    int ok = risky(1, &dtor_hits);
    std::string msg = "uncaught";
    try {
        (void)risky(2, &dtor_hits);
    } catch (const std::exception &e) {
        msg = e.what();
    }
    std::cout << "c-helper=" << sum << "\n";
    std::cout << "ok=" << ok << "\n";
    std::cout << "caught=" << msg << "\n";
    std::cout << "dtor=" << dtor_hits << "\n";
    return (sum == 42 && ok == 11 && msg == "too big" && dtor_hits == 2) ? 0 : 1;
}
EOF

cat > Makefile <<'EOF'
.PHONY: all
all: app

helper.o: helper.c helper.h
	gcc -O2 -Wall -Wextra -c -o $@ $<

libthrow.so: lib.cpp lib.hpp
	g++ -O2 -Wall -Wextra -fPIC -shared -o $@ $<

app: main.cpp helper.o libthrow.so lib.hpp helper.h
	g++ -O2 -Wall -Wextra -o $@ main.cpp helper.o -L. -lthrow -Wl,-rpath,.
EOF

if ! make -j1 > build.log 2>&1; then
    cat build.log
    exit 11
fi
./app
make -j1 -q
printf 'uptodate=ok\n'
""",
        encoding="utf-8",
    )
    j2_script = tmp_path / "d2-j2.sh"
    j2_script.write_text(
        r"""set -eu
export PATH=/bin:/usr/bin
cd /d2
mkfifo j2.a2b j2.b2a

# Two-way FIFO handshake between recipes a and b: neither can finish unless
# GNU make 4.4 acquires its jobserver token and runs both concurrently.
cat > Makefile.j2 <<'EOF'
.PHONY: all a b
all: a b
a:
	+printf '%s\n' "$$MAKEFLAGS" > j2.flags && printf 'from-a\n' > j2.a2b && read -r got < j2.b2a && [ "$$got" = from-b ]
b:
	read -r got < j2.a2b && [ "$$got" = from-a ] && printf 'from-b\n' > j2.b2a
EOF

if ! make -j2 -f Makefile.j2 > j2.out 2> j2.err; then
    cat j2.out j2.err
    exit 12
fi
rm j2.a2b j2.b2a
if [ -s j2.err ]; then
    printf 'j2-stderr-unexpected:\n'
    cat j2.err
    exit 13
fi
case "$(cat j2.flags)" in
    *--jobserver-auth=fifo:*) ;;
    *)
        printf 'j2-no-fifo-jobserver:%s\n' "$(cat j2.flags)"
        exit 14
        ;;
esac
printf 'j2=ok\n'
""",
        encoding="utf-8",
    )
    debugfs(disk, f'write "{script}" /d2.sh', write=True)
    debugfs(disk, f'write "{j2_script}" /d2-j2.sh', write=True)
    m = boot("qemutest", memory="512M", devices=Devices(blk_image=disk, rng=True))
    m.expect(PROMPT, BOOT_TIMEOUT)

    # Generous outer timeout for TCG on a busy host (no timing ceilings).
    raw = run(m, "linux /bin/busybox ash /d2.sh", 600)
    lines = raw.splitlines()
    done = BUSYBOX_EXIT.fullmatch(lines[-1]) if lines else None
    assert done, f"no `linux: /bin/busybox exit=...` line last:\n{raw}"
    assert int(done.group(1)) == 0, raw
    assert lines[:-1] == [
        "c-helper=42",
        "ok=11",
        "caught=too big",
        "dtor=2",
        "uptodate=ok",
    ], raw
    j2_done = run_busybox(m, "ash /d2-j2.sh")
    assert j2_done.status == 0, j2_done.raw
    assert j2_done.output.splitlines() == ["j2=ok"], j2_done.raw
    assert CRASH_BEGIN not in m.output

    mem_out = run(m, "mem")
    low_match = re.search(
        r"^  frames  [\d.]+ (?:[KMG]i)?B of [\d.]+ (?:[KMG]i)?B used "
        r"\((\d+) frames of (\d+) free, 4 KiB each; low [\d.]+ (?:[KMG]i)?B, (\d+) frames\)$",
        mem_out,
        re.MULTILINE,
    )
    assert low_match, mem_out
    free_frames, owned_frames, min_free_frames = (int(g) for g in low_match.groups())
    assert min_free_frames < free_frames <= owned_frames, mem_out
    assert min_free_frames * 4096 >= 64 * 1024 * 1024, (
        f"free-frame low-water mark fell below 64 MiB: {min_free_frames} frames "
        f"({min_free_frames * 4096 / (1024 * 1024):.1f} MiB)\n{mem_out}"
    )

    assert run(m, "sync", 60) == "sync: ok\n"
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
    e2fsck_check(disk)

    assert {
        "helper.o",
        "libthrow.so",
        "app",
        "build.log",
        "j2.out",
        "j2.err",
        "j2.flags",
    } <= debugfs_names(disk, "/d2")
    build_log = debugfs(disk, "cat /d2/build.log")
    assert "gcc -O2 -Wall -Wextra -c -o helper.o helper.c" in build_log, build_log
    assert "g++ -O2 -Wall -Wextra -fPIC -shared -o libthrow.so lib.cpp" in build_log, build_log
    assert "g++ -O2 -Wall -Wextra -o app main.cpp helper.o -L. -lthrow -Wl,-rpath,." in build_log, (
        build_log
    )
    assert debugfs(disk, "cat /d2/j2.err") == ""
    assert "--jobserver-auth=fifo:" in debugfs(disk, "cat /d2/j2.flags")


def test_local_git_and_sqlite3(boot, tmp_path):
    """D3: unmodified Alpine `git` and `sqlite3` on the developer image at 512 MiB.

    `git` initializes a repository, commits on `main` and a diverged `feature`
    branch, checks `git diff` and `git checkout`, performs a three-way merge,
    checks `git log` and `git fsck --full --strict`. `sqlite3` enables WAL mode,
    verifies commit and rollback, then holds an active `BEGIN IMMEDIATE` write
    transaction in one process (synchronized through FIFOs) while a concurrent
    reader sees the pre-commit WAL snapshot and a competing writer fails with
    `database is locked` via POSIX `fcntl` locks. After committing while keeping
    the writer connected, a second process reads the committed frames from the
    non-empty `-wal` via `-shm`, then the connected writer runs
    `PRAGMA wal_checkpoint(TRUNCATE)` (`0|0|0`) and `-wal` is confirmed zero
    bytes before closing. Finally `PRAGMA integrity_check` returns `ok`, the
    synced ext4 image passes `e2fsck -fn`, and the host's `sqlite3` verifies the
    persisted database extracted with `debugfs`.
    """
    _require_dev_rootfs()
    disk = copy_dev_rootfs(tmp_path)
    script = tmp_path / "d3-git-sqlite.sh"
    script.write_text(
        r"""set -eu
export PATH=/bin:/usr/bin
export HOME=/root

# --- Part 1: local git (init, commit, diff, branch, 3-way merge, log, fsck) ---
mkdir /d3-git
cd /d3-git
git init -q -b main
git config user.name "Lumen Test"
git config user.email "test@lumen.local"

printf 'alpha\n' > a.txt
printf 'line1\nline2\nline3\n' > shared.txt
git add a.txt shared.txt
git commit -q -m "initial commit"
[ -z "$(git status --short)" ]

git checkout -q -b feature
printf 'line1\nline2\nline3-feature\n' > shared.txt
printf 'beta\n' > b.txt
git diff -- shared.txt > /tmp/git-diff.txt
grep -qx -- '-line3' /tmp/git-diff.txt
grep -qx -- '+line3-feature' /tmp/git-diff.txt
git add shared.txt b.txt
git commit -q -m "feature work"

git checkout -q main
[ ! -e b.txt ]
grep -qx 'line3' shared.txt
printf 'line1-main\nline2\nline3\n' > shared.txt
printf 'gamma\n' > c.txt
git add shared.txt c.txt
git commit -q -m "main work"

git merge -q --no-edit feature >/dev/null
[ -z "$(git status --short)" ]
git diff HEAD~1 -- b.txt > /tmp/git-merge-diff.txt
grep -qx -- '+beta' /tmp/git-merge-diff.txt
git fsck --full --strict --no-progress >/dev/null

printf 'git-count=%s\n' "$(git rev-list --count HEAD)"
git --no-pager log --format='git-log=%s'
printf 'git-shared-begin\n'
cat shared.txt
printf 'git-shared-end\n'

# --- Part 2: sqlite3 (WAL mode, commit/rollback, cross-process POSIX locks) ---
mkdir /d3-sql
cd /d3-sql
init_out=$(sqlite3 /d3-sql/app.db <<'SQL'
PRAGMA journal_mode=WAL;
CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, qty INTEGER NOT NULL);
BEGIN;
INSERT INTO items VALUES (1, 'alpha', 10);
INSERT INTO items VALUES (2, 'beta', 20);
COMMIT;
BEGIN;
INSERT INTO items VALUES (99, 'rolled-back', 999);
ROLLBACK;
SELECT COUNT(*), SUM(qty) FROM items;
SQL
)
printf 'sql-init=%s\n' "$(printf '%s\n' "$init_out" | paste -sd, -)"

# Hold an open WAL write transaction in a background sqlite3 process; FIFOs
# establish that the write lock is held before the concurrent reader and
# competing writer run, and that committed WAL frames are visible across
# processes before close-time checkpointing (no timing assumptions).
mkfifo sql-ready sql-go
cat > /d3-sql/hold.sh <<'HOLD'
#!/bin/sh
printf '%s\n' "$1" > /d3-sql/sql-ready
read -r tok < /d3-sql/sql-go
[ "$tok" = "$2" ]
HOLD
chmod 755 /d3-sql/hold.sh

sqlite3 /d3-sql/app.db > /tmp/sql-writer.out <<'SQL' &
BEGIN IMMEDIATE;
INSERT INTO items VALUES (10, 'from-writer', 100);
.shell /d3-sql/hold.sh locked commit
COMMIT;
.shell /d3-sql/hold.sh committed checkpoint
PRAGMA wal_checkpoint(TRUNCATE);
.shell /d3-sql/hold.sh checkpointed close
SQL
writer=$!

read -r ready_tok < /d3-sql/sql-ready
[ "$ready_tok" = locked ]
[ -f /d3-sql/app.db-shm ]

# WAL allows a concurrent reader to see the pre-commit snapshot while the
# writer holds the write lock.
snap=$(sqlite3 /d3-sql/app.db "SELECT COUNT(*), SUM(qty) FROM items;")
printf 'sql-wal-snapshot=%s\n' "$snap"

# A competing writer must fail immediately due to POSIX fcntl record locking.
if sqlite3 /d3-sql/app.db "PRAGMA busy_timeout=0; BEGIN IMMEDIATE; INSERT INTO items VALUES (11, 'blocked', 1); COMMIT;" > /tmp/sql-conflict.out 2> /tmp/sql-conflict.err; then
    printf 'sql-conflict=UNEXPECTED_SUCCESS\n'
    printf 'commit\n' > /d3-sql/sql-go
    read -r _ < /d3-sql/sql-ready || true
    printf 'checkpoint\n' > /d3-sql/sql-go
    read -r _ < /d3-sql/sql-ready || true
    printf 'close\n' > /d3-sql/sql-go
    wait "$writer" || true
    exit 41
fi
grep -q 'database is locked' /tmp/sql-conflict.err
printf 'sql-lock-conflict=locked\n'

# Commit while keeping the writer's connection open so committed frames sit in
# -wal and a second process reads them through the shared -shm index.
printf 'commit\n' > /d3-sql/sql-go
read -r ready_tok < /d3-sql/sql-ready
[ "$ready_tok" = committed ]
[ -s /d3-sql/app.db-wal ]
wal_live=$(sqlite3 /d3-sql/app.db "SELECT COUNT(*), SUM(qty) FROM items;")
printf 'sql-wal-committed=%s\n' "$wal_live"
[ -s /d3-sql/app.db-wal ]

# Run PRAGMA wal_checkpoint(TRUNCATE) while the writer stays connected so it
# checkpoints real WAL frames and truncates -wal to zero bytes before close.
printf 'checkpoint\n' > /d3-sql/sql-go
read -r ready_tok < /d3-sql/sql-ready
[ "$ready_tok" = checkpointed ]
[ -f /d3-sql/app.db-wal ]
[ ! -s /d3-sql/app.db-wal ]

printf 'close\n' > /d3-sql/sql-go
wait "$writer"
rm /d3-sql/sql-ready /d3-sql/sql-go /d3-sql/hold.sh

ckpt=$(cat /tmp/sql-writer.out)
case "$ckpt" in
    0\|0\|0) ;;
    *)
        printf 'sql-checkpoint-failed=%s\n' "$ckpt"
        exit 42
        ;;
esac
printf 'sql-integrity=%s\n' "$(sqlite3 /d3-sql/app.db 'PRAGMA integrity_check;')"
sqlite3 /d3-sql/app.db "SELECT id, name, qty FROM items ORDER BY id;"
""",
        encoding="utf-8",
    )
    debugfs(disk, f'write "{script}" /d3-git-sqlite.sh', write=True)
    m = boot("qemutest", memory="512M", devices=Devices(blk_image=disk, rng=True))
    m.expect(PROMPT, BOOT_TIMEOUT)

    # Generous outer timeout for TCG on a busy host (no timing ceilings).
    raw = run(m, "linux /bin/busybox ash /d3-git-sqlite.sh", 600)
    lines = raw.splitlines()
    done = BUSYBOX_EXIT.fullmatch(lines[-1]) if lines else None
    assert done, f"no `linux: /bin/busybox exit=...` line last:\n{raw}"
    assert int(done.group(1)) == 0, raw
    out = lines[:-1]
    assert out == [
        "git-count=4",
        "git-log=Merge branch 'feature'",
        "git-log=main work",
        "git-log=feature work",
        "git-log=initial commit",
        "git-shared-begin",
        "line1-main",
        "line2",
        "line3-feature",
        "git-shared-end",
        "sql-init=wal,2|30",
        "sql-wal-snapshot=2|30",
        "sql-lock-conflict=locked",
        "sql-wal-committed=3|130",
        "sql-integrity=ok",
        "1|alpha|10",
        "2|beta|20",
        "10|from-writer|100",
    ], raw
    assert CRASH_BEGIN not in m.output

    assert run(m, "sync", 60) == "sync: ok\n"
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
    e2fsck_check(disk)

    assert {".git", "a.txt", "b.txt", "c.txt", "shared.txt"} <= debugfs_names(disk, "/d3-git")
    assert debugfs(disk, "cat /d3-git/a.txt") == "alpha\n"
    assert debugfs(disk, "cat /d3-git/b.txt") == "beta\n"
    assert debugfs(disk, "cat /d3-git/c.txt") == "gamma\n"
    assert debugfs(disk, "cat /d3-git/shared.txt") == "line1-main\nline2\nline3-feature\n"
    assert debugfs(disk, "cat /d3-git/.git/HEAD") == "ref: refs/heads/main\n"

    dumped_db = tmp_path / "app.db"
    debugfs(disk, f'dump /d3-sql/app.db "{dumped_db}"')
    with sqlite3.connect(dumped_db) as conn:
        assert conn.execute("PRAGMA integrity_check;").fetchall() == [("ok",)]
        assert conn.execute("SELECT id, name, qty FROM items ORDER BY id;").fetchall() == [
            (1, "alpha", 10),
            (2, "beta", 20),
            (10, "from-writer", 100),
        ]


def test_vim_edits_a_file_over_pty(boot, tmp_path):
    """D3: unmodified Alpine `vim` editing a file over a PTY on the developer image at 512 MiB.

    `/usr/local/bin/ptyrun --script` allocates a PTY via `/dev/ptmx`, starts
    `vim -u NONE -N -c 'set ttimeoutlen=0 showmode laststatus=2 statusline=size=%{&lines}x%{&columns}'`
    on `/dev/pts/N` as a session leader with a controlling terminal, and drives
    it through the PTY master directly (avoiding `/dev/console` before C10).
    Every step waits in the PTY output stream for vim's rendered state (the
    initial file lines and `size=24x80`, the `SIGWINCH` resize redraw
    `size=30x90` after `TIOCSWINSZ`, `-- INSERT --`, the typed text, `written`)
    before sending the next keys, then waits for exit 0. Afterwards the edited
    file is verified in the guest and, after `sync` and `e2fsck -fn`, on the
    ext4 image via `debugfs`.
    """
    _require_dev_rootfs()
    disk = copy_dev_rootfs(tmp_path)
    pty_script = tmp_path / "d3-vim.pty"
    pty_script.write_text(
        r"""# Confirm vim rendered the initial file and initial 24x80 statusline before typing.
expect first line
expect second line
expect size=24x80
# Resize via TIOCSWINSZ and confirm vim handles SIGWINCH by redrawing 30x90.
winsize 30 90
expect size=30x90
# Move to the last line, open a new line below, wait for Insert mode.
send Go
expect -- INSERT --
# Type the new line and confirm it renders.
send third line from vim
expect third line from vim
# Leave Insert mode, write the file, confirm vim reports written, then quit.
send \x1b:w\r
expect written
send :q\r
wait_exit 0
""",
        encoding="utf-8",
    )
    runner = tmp_path / "d3-vim.sh"
    runner.write_text(
        r"""set -eu
export PATH=/bin:/usr/bin
export HOME=/root
export TERM=vt100

mkdir /d3-vim
printf 'first line\nsecond line\n' > /d3-vim/note.txt

/usr/local/bin/ptyrun --script /d3-vim.pty -- /usr/bin/vim -u NONE -N -c 'set ttimeoutlen=0 showmode laststatus=2 statusline=size=%{&lines}x%{&columns}' /d3-vim/note.txt

[ ! -e /d3-vim/.note.txt.swp ]
printf 'vim-file-begin\n'
cat /d3-vim/note.txt
printf 'vim-file-end\n'

# Regression check: expect must match START before a >200 KiB tail evicts it,
# and still find END across buffer evictions.
cat > /tmp/large.pty <<'PTY'
expect START
expect END
wait_exit 0
PTY
/usr/local/bin/ptyrun --script /tmp/large.pty -- /bin/sh -c 'printf START; dd if=/dev/zero bs=4096 count=50 2>/dev/null | tr "\0" x; printf END'

# Regression check: relay mode forwards piped stdin EOF via VEOF so canonical
# children finish instead of hanging.
relay_out=$(printf 'hello-relay\n' | /usr/local/bin/ptyrun /bin/cat)
case "$relay_out" in
    *hello-relay*) printf 'pty-relay-eof=ok\n' ;;
    *)
        printf 'pty-relay-eof=BAD:%s\n' "$relay_out"
        exit 51
        ;;
esac
""",
        encoding="utf-8",
    )
    debugfs(disk, f'write "{pty_script}" /d3-vim.pty', write=True)
    debugfs(disk, f'write "{runner}" /d3-vim.sh', write=True)
    m = boot("qemutest", memory="512M", devices=Devices(blk_image=disk, rng=True))
    m.expect(PROMPT, BOOT_TIMEOUT)

    # Generous outer timeout for TCG on a busy host (no timing ceilings).
    raw = run(m, "linux /bin/busybox ash /d3-vim.sh", 120)
    lines = raw.splitlines()
    done = BUSYBOX_EXIT.fullmatch(lines[-1]) if lines else None
    assert done, f"no `linux: /bin/busybox exit=...` line last:\n{raw}"
    assert int(done.group(1)) == 0, raw
    assert lines[:-1] == [
        "ok step 1 expect first line",
        "ok step 2 expect second line",
        "ok step 3 expect size=24x80",
        "ok step 4 winsize 30x90",
        "ok step 5 expect size=30x90",
        "ok step 6 send",
        "ok step 7 expect -- INSERT --",
        "ok step 8 send",
        "ok step 9 expect third line from vim",
        "ok step 10 send",
        "ok step 11 expect written",
        "ok step 12 send",
        "ok step 13 wait_exit 0",
        "vim-file-begin",
        "first line",
        "second line",
        "third line from vim",
        "vim-file-end",
        "ok step 1 expect START",
        "ok step 2 expect END",
        "ok step 3 wait_exit 0",
        "pty-relay-eof=ok",
    ], raw
    assert CRASH_BEGIN not in m.output

    assert run(m, "sync", 60) == "sync: ok\n"
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
    e2fsck_check(disk)

    assert debugfs_names(disk, "/d3-vim") == {"note.txt"}
    assert debugfs(disk, "cat /d3-vim/note.txt") == "first line\nsecond line\nthird line from vim\n"


@pytest.mark.parametrize("dev_image", [False, True], ids=["rootfs", "dev"])
def test_alpine_allocation_check_has_no_leaks(boot, tmp_path, dev_image, record_property):
    """Both shipped roots pass the writable mount check with no leaked blocks."""
    disk = copy_dev_rootfs(tmp_path) if dev_image else copy_rootfs(tmp_path)
    m = boot(
        "qemutest",
        cmdline="lumen.log=debug",
        memory="512M",
        devices=Devices(blk_image=disk, rng=True),
    )
    report = m.expect(
        r"DEBUG vfs: ext4 on DevId\(1\): allocation check: (\d+) us, 0 leaked blocks", BOOT_TIMEOUT
    )
    record_property("allocation_check_us", int(report[1]))
    m.expect(PROMPT, BOOT_TIMEOUT)
    mounts = run(m, "mount")
    assert re.search(r"^\s*/\s+ext4\s+\S+\s+rw\s+", mounts, re.MULTILINE), mounts
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


_LOG_PREFIX = r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} \d+ INFO "


def _ash_script_lines(m: Machine, path: str, timeout: float) -> list[str]:
    """Run `/bin/busybox ash <path>` over serial, assert exit 0, and return the
    output lines with the trailing `linux: /bin/busybox exit=...` line dropped."""
    raw = run(m, f"linux /bin/busybox ash {path}", timeout)
    lines = raw.splitlines()
    done = BUSYBOX_EXIT.fullmatch(lines[-1]) if lines else None
    assert done, f"no `linux: /bin/busybox exit=...` line last:\n{raw}"
    assert int(done.group(1)) == 0, raw
    return lines[:-1]


def test_apk_and_curl_https_local(boot, artifacts, tmp_path):
    """M9 D1 (#487): unmodified Alpine `apk` and `curl` over TCP and userspace TLS.

    Boots a per-test copy of the developer image at 512 MiB prepared by
    `NetFixture` (only the per-run CA, per-run apk signing key, `/etc/hosts`
    for `*.lumen.test`, loopback `/etc/resolv.conf`, and `repo.lumen.test`
    repository; no internet). Removes `/usr/bin/xxd` from the copy, verifies
    `xxd` is absent and that `apk` rejects the repository without the run's
    signing key (`UNTRUSTED signature`), then runs `apk add --no-cache xxd`
    over HTTPS from `repo.lumen.test` (verifying both TLS and the run's apk
    index signature) and confirms `/usr/bin/xxd` is vim's regular binary (not a
    busybox applet symlink) and executes cleanly. Then fetches both `/` (system
    bundle: only the run CA) and a 144,384-byte (~141 KiB) binary payload
    (explicit `--cacert`) from `https.lumen.test` with `curl`, checks the exact
    bytes, and verifies TLS rejects a hostname absent from the server
    certificate's SAN. Confirms `services.log` records each expected HTTPS
    request and a final connection with no HTTP request (curl rejects the name
    after the handshake), `sync`s, passes `e2fsck -fn`, and verifies the
    installed `xxd` binary against the pinned `.apk` and the downloaded bytes
    on ext4 via `debugfs`.
    """
    _require_dev_rootfs()

    payload = (bytes(range(256)) + b"lumen-m9-d1-https-payload\n") * 512
    assert len(payload) == 144_384
    payload_sha256 = hashlib.sha256(payload).hexdigest()

    with NetFixture(artifacts=artifacts) as net:
        xxd_version = net.versions["xxd"]
        (net.web / "payload.bin").write_bytes(payload)
        disk = net.prepare_image(tmp_path, src=BUILD_DIR / "alpine-dev.ext4")
        # Remove the pre-extracted binary so `/usr/bin/xxd` existing afterwards proves the install.
        debugfs(disk, "rm /usr/bin/xxd", write=True)

        script = tmp_path / "d1-apk-curl.sh"
        script.write_text(
            rf"""set -eu
export PATH=/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/root
mkdir /d1-net
cd /d1-net

[ ! -e /usr/bin/xxd ] || {{
    printf 'step=precondition-xxd-exists\n'
    ls -la /usr/bin/xxd 2>&1 || true
    exit 11
}}

rc=0
apk info --no-cache -e xxd > /d1-net/pre-info.log 2>&1 || rc=$?
if [ "$rc" -ne 1 ] || [ -s /d1-net/pre-info.log ]; then
    printf 'step=precondition-apk-info rc=%s\n' "$rc"
    cat /d1-net/pre-info.log
    exit 12
fi

mkdir /tmp/empty-keys
if apk add --no-cache --keys-dir /tmp/empty-keys --simulate xxd > /d1-net/apk-untrusted.log 2>&1; then
    printf 'step=apk-untrusted-succeeded\n'
    cat /d1-net/apk-untrusted.log
    exit 13
fi
grep -qi 'UNTRUSTED signature' /d1-net/apk-untrusted.log || {{
    printf 'step=apk-untrusted-missing-reason\n'
    cat /d1-net/apk-untrusted.log
    exit 14
}}
printf 'apk-untrusted=rejected\n'

apk add --no-cache xxd > /d1-net/apk.log 2>&1 || {{
    printf 'step=apk-add\n'
    cat /d1-net/apk.log
    exit 15
}}
grep -q '^OK:' /d1-net/apk.log || {{
    printf 'step=apk-add-missing-ok\n'
    cat /d1-net/apk.log
    exit 16
}}
if grep -q 'ERROR' /d1-net/apk.log; then
    printf 'step=apk-add-has-error\n'
    cat /d1-net/apk.log
    exit 17
fi

apk info --no-cache -e xxd > /d1-net/post-info.log 2>&1 || {{
    printf 'step=apk-info-installed\n'
    cat /d1-net/post-info.log
    exit 18
}}
apk_ver=$(apk info --no-cache -ev xxd 2> /d1-net/apk-ver.err) || {{
    printf 'step=apk-info-ver\n'
    cat /d1-net/apk-ver.err
    exit 19
}}
printf 'apk-ver=%s\n' "$apk_ver"

( [ -f /usr/bin/xxd ] && [ ! -L /usr/bin/xxd ] && [ -x /usr/bin/xxd ] ) || {{
    printf 'step=xxd-not-regular-file\n'
    ls -la /usr/bin/xxd 2>&1 || true
    exit 20
}}
/usr/bin/xxd -v > /d1-net/xxd-ver.log 2>&1 || {{
    printf 'step=xxd-version\n'
    cat /d1-net/xxd-ver.log
    exit 21
}}
grep -q 'by Juergen Weigert' /d1-net/xxd-ver.log || {{
    printf 'step=xxd-not-vim\n'
    cat /d1-net/xxd-ver.log
    exit 22
}}
xxd_hex=$(printf 'Lumen\n' | /usr/bin/xxd -p 2> /d1-net/xxd-hex.err) || {{
    printf 'step=xxd-hex\n'
    cat /d1-net/xxd-hex.err
    exit 23
}}
printf 'xxd-hex=%s\n' "$xxd_hex"

curl -fsS -o /d1-net/index.html https://https.lumen.test/ 2> /d1-net/curl-index.err || {{
    printf 'step=curl-index\n'
    cat /d1-net/curl-index.err
    exit 24
}}
curl -fsS --cacert /etc/ssl/certs/ca-cert-lumen-run.pem -o /d1-net/payload.bin https://https.lumen.test/payload.bin 2> /d1-net/curl-payload.err || {{
    printf 'step=curl-payload\n'
    cat /d1-net/curl-payload.err
    exit 25
}}
printf 'curl-index=%s\n' "$(cat /d1-net/index.html)"
printf 'curl-sha256=%s\n' "$(sha256sum /d1-net/payload.bin | awk '{{print $1}}')"

rc=0
curl -fsS --resolve wrong.lumen.test:443:{SERVICE_ADDRESS} -o /d1-net/wrong.out https://wrong.lumen.test/ > /d1-net/curl-wrong.log 2>&1 || rc=$?
if [ "$rc" -ne 60 ]; then
    printf 'step=curl-wrong-host rc=%s\n' "$rc"
    cat /d1-net/curl-wrong.log
    exit 26
fi
grep -qiE 'subject alt name|subject name|does not match' /d1-net/curl-wrong.log || {{
    printf 'step=curl-wrong-host-reason\n'
    cat /d1-net/curl-wrong.log
    exit 27
}}
[ ! -e /d1-net/wrong.out ] || {{
    printf 'step=curl-wrong-out-exists\n'
    ls -la /d1-net/wrong.out 2>&1 || true
    exit 28
}}
printf 'tls-reject-rc=%s\n' "$rc"
""",
            encoding="utf-8",
        )
        debugfs(disk, f'write "{script}" /d1-apk-curl.sh', write=True)

        m = boot(
            "qemutest",
            memory="512M",
            devices=Devices(blk_image=disk, services=net.services, rng=True),
        )
        try:
            m.expect(PROMPT, BOOT_TIMEOUT)
            wait_restricted_dhcp_lease(m)

            # Generous outer timeout for TCG on a busy host (no timing ceilings).
            out = _ash_script_lines(m, "/d1-apk-curl.sh", 300)
            assert out == [
                "apk-untrusted=rejected",
                f"apk-ver=xxd-{xxd_version}",
                "xxd-hex=4c756d656e0a",
                "curl-index=Lumen offline network fixture",
                f"curl-sha256={payload_sha256}",
                "tls-reject-rc=60",
            ], out
            assert CRASH_BEGIN not in m.output
            assert unexpected_warnings(m.output) == [], m.output

            assert run(m, "sync", 60) == "sync: ok\n"
            m.send_line("exit")
            assert m.wait_exit(10) == EXIT_SUCCESS
        finally:
            m.close()

        services_log = net.services_log.read_text()
        assert "service=http " not in services_log, services_log
        # Ordered HTTPS requests on the shared `https/repo` TLS listener (port 443).
        # `SimpleHTTPRequestHandler` speaks HTTP/1.0 (one request per connection),
        # so the five positive requests occupy connections 1..5 in order:
        # 1. `apk add --no-cache --keys-dir /tmp/empty-keys --simulate xxd` (index)
        # 2. `apk add --no-cache xxd` (index, strictly before package download)
        # 3. `apk add --no-cache xxd` (pinned xxd package)
        # 4. `curl https://https.lumen.test/` (system bundle, only the run CA)
        # 5. `curl --cacert ... https://https.lumen.test/payload.bin` (explicit run CA)
        # Connection 6 is a final connection with no HTTP request (`curl`
        # rejects `wrong.lumen.test` after the handshake with exit 60).
        requests = re.findall(
            rf'{_LOG_PREFIX}service=https/repo connection=(\d+) "GET (\S+) HTTP/1\.1" (\d+) -$',
            services_log,
            re.MULTILINE,
        )
        assert requests == [
            ("1", "/repo/x86_64/APKINDEX.tar.gz", "200"),
            ("2", "/repo/x86_64/APKINDEX.tar.gz", "200"),
            ("3", f"/repo/x86_64/xxd-{xxd_version}.apk", "200"),
            ("4", "/", "200"),
            ("5", "/payload.bin", "200"),
        ], services_log
        connected = re.findall(
            rf"{_LOG_PREFIX}service=https/repo connection=(\d+) connected$",
            services_log,
            re.MULTILINE,
        )
        assert connected == ["1", "2", "3", "4", "5", "6"], services_log
        assert not re.search(r'service=https/repo connection=6 "', services_log), services_log

    e2fsck_check(disk)
    xxd_stat = debugfs(disk, "stat /usr/bin/xxd")
    assert "Type: regular" in xxd_stat, xxd_stat
    dumped_xxd = tmp_path / "dumped-xxd"
    debugfs(disk, f'dump /usr/bin/xxd "{dumped_xxd}"')
    assert dumped_xxd.read_bytes() == netfix.package_member("xxd", "usr/bin/xxd")

    assert "xxd" in debugfs(disk, "cat /etc/apk/world").splitlines()
    installed = debugfs(disk, "cat /lib/apk/db/installed")
    assert f"P:xxd\nV:{xxd_version}\n" in installed, installed
    assert debugfs(disk, "cat /d1-net/index.html") == "Lumen offline network fixture\n"
    dumped_payload = tmp_path / "dumped-payload.bin"
    debugfs(disk, f'dump /d1-net/payload.bin "{dumped_payload}"')
    assert dumped_payload.read_bytes() == payload


def test_python3_asyncio_sqlite_and_c_ext(boot, artifacts, tmp_path, record_property):
    """M9 D2 (#488): unmodified Alpine `python3` asyncio, `sqlite3` and C extension build.

    Boots a per-test copy of the developer image at 512 MiB prepared by
    `NetFixture` (`restrict=on`, no internet). Runs three workloads with the
    pinned unmodified Alpine `python3` and `sqlite-libs`:
    - `asyncio`: confirms `EpollSelector` (with an open epoll fd), runs an IPv4
      loopback echo server with 4 concurrent clients (3 lines each = 12 lines,
      verified by received-bytes SHA-256 and server counts, non-blocking and
      close-on-exec accepted sockets), a 32,768-byte (32 KiB) concurrent stream
      echo with `write_eof` verified by SHA-256 and server byte count, a
      cross-thread `loop.call_soon_threadsafe` wakeup verifying a distinct
      worker thread ID, and an IPv6 (`::1`) loopback echo (3 lines verified by
      SHA-256);
    - `sqlite3`: WAL-mode database on ext4 with 1,000 inserted rows, a rolled-back
      insert verified absent, committed update (`id <= 10`) and delete
      (`id > 950`), exact count (`950`) and sum (`1,355,275`),
      `PRAGMA wal_checkpoint(TRUNCATE)` (`0,0,0`), empty/removed `-wal` on
      close, and `PRAGMA integrity_check` (`ok`);
    - C extension: confirms `lumen_cext` is absent beforehand, builds it offline
      with `python3 setup.py build_ext --inplace` (`setuptools` + `gcc` against
      `<Python.h>`), and imports it in a fresh `python3` process verifying
      arithmetic (`add`), rolling bytes checksum (`checksum`), and C-API
      `TypeError`/`ValueError` propagation.

    Measures and records (without asserting bounds on the measurements) A3's
    C-extension build footprint: `/proc/meminfo` ext4 and total page-cache page
    counts before and after the build, the build's ext4 output file pages and
    bytes under `/d2-py/cext`, `blk`'s dirty block count before `sync`, and
    `mem`'s free-frame low-water mark. Asserts zero unexpected kernel warnings,
    no fixture network traffic (`services.log` empty), `sync`, `e2fsck -fn`,
    and host-side verification of the persisted ELF x86-64 shared library and
    SQLite database via `debugfs`.
    """
    _require_dev_rootfs()

    v4_echo_transcript = b"".join(
        f"ping-{idx}-{n}\n".encode() for idx in range(4) for n in range(3)
    )
    v4_echo_sha256 = hashlib.sha256(v4_echo_transcript).hexdigest()
    v6_echo_transcript = b"".join(f"ping-9-{n}\n".encode() for n in range(3))
    v6_echo_sha256 = hashlib.sha256(v6_echo_transcript).hexdigest()
    bulk_payload = bytes(range(256)) * 128
    assert len(bulk_payload) == 32_768
    bulk_sha256 = hashlib.sha256(bulk_payload).hexdigest()
    expected_sum = sum(i * 3 for i in range(1, 951)) + 100
    assert expected_sum == 1_355_275
    expected_checksum = 0
    for b in b"Lumen-M9-D2":
        expected_checksum = (expected_checksum * 131 + b) & 0xFFFFFFFF

    with NetFixture(artifacts=artifacts) as net:
        python3_version = net.versions["python3"].split("-", 1)[0]
        sqlite_version = net.versions["sqlite-libs"].split("-", 1)[0]
        disk = net.prepare_image(tmp_path, src=BUILD_DIR / "alpine-dev.ext4")

        part1_script = tmp_path / "d2-py-net-sql.sh"
        part1_script.write_text(
            r"""set -eu
export PATH=/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/root
mkdir -p /d2-py
cd /d2-py

cat > /d2-py/run_asyncio.py <<'PY'
import asyncio
import hashlib
import os
import platform
import selectors
import threading


async def main() -> None:
    print(f"python-version={platform.python_version()}")
    loop = asyncio.get_running_loop()
    assert isinstance(loop._selector, selectors.EpollSelector), type(loop._selector)
    assert loop._selector.fileno() >= 0, loop._selector.fileno()
    print(f"asyncio-selector={type(loop._selector).__name__}")

    v4_clients = 0
    v4_lines = 0

    async def handle_v4_line(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal v4_clients, v4_lines
        v4_clients += 1
        sock = writer.get_extra_info("socket")
        assert sock is not None, sock
        fd = sock.fileno()
        assert not os.get_blocking(fd) and not os.get_inheritable(fd), fd
        peer = writer.get_extra_info("peername")
        assert peer is not None and peer[0] == "127.0.0.1", peer
        try:
            while data := await reader.readline():
                v4_lines += 1
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def line_client(host: str, port: int, idx: int) -> bytes:
        reader, writer = await asyncio.open_connection(host, port)
        chunks = []
        try:
            for n in range(3):
                msg = f"ping-{idx}-{n}\n".encode()
                writer.write(msg)
                await writer.drain()
                got = await reader.readline()
                assert got == msg, (got, msg)
                chunks.append(got)
        finally:
            writer.close()
            await writer.wait_closed()
        return b"".join(chunks)

    server = await asyncio.start_server(handle_v4_line, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        v4_results = await asyncio.gather(*(line_client("127.0.0.1", port, i) for i in range(4)))
    assert v4_clients == 4 and v4_lines == 12, (v4_clients, v4_lines)
    v4_digest = hashlib.sha256(b"".join(v4_results)).hexdigest()
    print(f"asyncio-v4-echo={v4_clients},{v4_lines},{v4_digest}")

    payload = bytes(range(256)) * 128
    bulk_server_bytes = 0

    async def handle_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal bulk_server_bytes
        try:
            while chunk := await reader.read(4096):
                bulk_server_bytes += len(chunk)
                writer.write(chunk)
                await writer.drain()
            assert writer.can_write_eof()
            writer.write_eof()
        finally:
            writer.close()
            await writer.wait_closed()

    bulk_server = await asyncio.start_server(handle_stream, "127.0.0.1", 0)
    bulk_port = bulk_server.sockets[0].getsockname()[1]
    async with bulk_server:
        reader, writer = await asyncio.open_connection("127.0.0.1", bulk_port)

        async def send_all() -> None:
            for offset in range(0, len(payload), 4096):
                writer.write(payload[offset : offset + 4096])
                await writer.drain()
            writer.write_eof()

        _, received = await asyncio.gather(send_all(), reader.read())
        writer.close()
        await writer.wait_closed()
    assert bulk_server_bytes == len(payload), (bulk_server_bytes, len(payload))
    assert received == payload, (len(received), len(payload))
    print(f"asyncio-v4-bulk={len(received)},{hashlib.sha256(received).hexdigest()}")

    main_tid = threading.get_ident()
    fut: asyncio.Future[int] = loop.create_future()
    started = threading.Event()

    def worker() -> None:
        started.wait()
        loop.call_soon_threadsafe(fut.set_result, threading.get_ident())

    thread = threading.Thread(target=worker)
    thread.start()
    loop.call_soon(started.set)
    worker_tid = await fut
    thread.join()
    assert worker_tid != main_tid, (worker_tid, main_tid)
    print("asyncio-threadsafe=ok")

    v6_clients = 0
    v6_lines = 0

    async def handle_v6_line(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal v6_clients, v6_lines
        v6_clients += 1
        peer = writer.get_extra_info("peername")
        assert peer is not None and peer[0] == "::1", peer
        try:
            while data := await reader.readline():
                v6_lines += 1
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    v6_server = await asyncio.start_server(handle_v6_line, "::1", 0)
    v6_port = v6_server.sockets[0].getsockname()[1]
    async with v6_server:
        v6_got = await line_client("::1", v6_port, 9)
    assert v6_clients == 1 and v6_lines == 3, (v6_clients, v6_lines)
    v6_digest = hashlib.sha256(v6_got).hexdigest()
    print(f"asyncio-v6-echo={v6_clients},{v6_lines},{v6_digest}")


asyncio.run(main())
PY

cat > /d2-py/run_sqlite.py <<'PY'
import os
import sqlite3

db_path = "/d2-py/app.db"
con = sqlite3.connect(db_path)
try:
    mode = con.execute("PRAGMA journal_mode=WAL;").fetchone()[0]
    assert mode == "wal", mode
    con.execute(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, val INTEGER NOT NULL)"
    )
    con.executemany(
        "INSERT INTO items (id, name, val) VALUES (?, ?, ?)",
        [(i, f"item-{i}", i * 3) for i in range(1, 1001)],
    )
    con.commit()

    con.execute("INSERT INTO items (id, name, val) VALUES (?, ?, ?)", (9999, "rolled-back", 1))
    con.rollback()
    assert con.execute("SELECT COUNT(*) FROM items WHERE id = 9999").fetchone()[0] == 0

    con.execute("UPDATE items SET val = val + 10 WHERE id <= 10")
    con.execute("DELETE FROM items WHERE id > 950")
    con.commit()

    count, total = con.execute("SELECT COUNT(*), SUM(val) FROM items").fetchone()
    assert count == 950, count
    expected_sum = sum(i * 3 for i in range(1, 951)) + 100
    assert total == expected_sum, (total, expected_sum)

    ckpt = con.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
    assert ckpt == (0, 0, 0), ckpt
    integrity = con.execute("PRAGMA integrity_check;").fetchone()[0]
    assert integrity == "ok", integrity

    print(f"sqlite-version={sqlite3.sqlite_version}")
    print(f"sqlite-wal={mode}")
    print(f"sqlite-count={count}")
    print(f"sqlite-sum={total}")
    print(f"sqlite-ckpt={','.join(str(x) for x in ckpt)}")
    print(f"sqlite-integrity={integrity}")
finally:
    con.close()

wal_path = db_path + "-wal"
assert not os.path.exists(wal_path) or os.path.getsize(wal_path) == 0, wal_path
PY

python3 /d2-py/run_asyncio.py > /tmp/d2-asyncio.out 2> /tmp/d2-asyncio.err || {
    printf 'step=python-asyncio\n'
    cat /tmp/d2-asyncio.out /tmp/d2-asyncio.err
    exit 11
}
if [ -s /tmp/d2-asyncio.err ]; then
    printf 'step=python-asyncio-stderr\n'
    cat /tmp/d2-asyncio.err
    exit 12
fi
cat /tmp/d2-asyncio.out

python3 /d2-py/run_sqlite.py > /tmp/d2-sqlite.out 2> /tmp/d2-sqlite.err || {
    printf 'step=python-sqlite\n'
    cat /tmp/d2-sqlite.out /tmp/d2-sqlite.err
    exit 13
}
if [ -s /tmp/d2-sqlite.err ]; then
    printf 'step=python-sqlite-stderr\n'
    cat /tmp/d2-sqlite.err
    exit 14
fi
cat /tmp/d2-sqlite.out
""",
            encoding="utf-8",
        )

        part2_script = tmp_path / "d2-py-cext.sh"
        part2_script.write_text(
            r"""set -eu
export PATH=/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/root
mkdir -p /d2-py/cext
cd /d2-py/cext

cat > /d2-py/cext/lumen_cext.c <<'C'
#define PY_SSIZE_T_CLEAN
#include <Python.h>

static PyObject *py_add(PyObject *self, PyObject *args) {
    (void)self;
    long a, b;
    if (!PyArg_ParseTuple(args, "ll", &a, &b)) {
        return NULL;
    }
    return PyLong_FromLong(a + b);
}

static PyObject *py_checksum(PyObject *self, PyObject *args) {
    (void)self;
    const char *buf = NULL;
    Py_ssize_t len = 0;
    if (!PyArg_ParseTuple(args, "y#", &buf, &len)) {
        return NULL;
    }
    if (len == 0) {
        PyErr_SetString(PyExc_ValueError, "empty input");
        return NULL;
    }
    unsigned long acc = 0;
    for (Py_ssize_t i = 0; i < len; ++i) {
        acc = (acc * 131UL + (unsigned char)buf[i]) & 0xffffffffUL;
    }
    return PyLong_FromUnsignedLong(acc);
}

static PyMethodDef methods[] = {
    {"add", py_add, METH_VARARGS, "add two integers"},
    {"checksum", py_checksum, METH_VARARGS, "compute a rolling checksum of bytes"},
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef mod = {
    PyModuleDef_HEAD_INIT,
    "lumen_cext",
    "Lumen M9 D2 C extension",
    -1,
    methods,
};

PyMODINIT_FUNC PyInit_lumen_cext(void) {
    return PyModule_Create(&mod);
}
C

cat > /d2-py/cext/setup.py <<'PY'
from setuptools import Extension, setup

setup(
    name="lumen_cext",
    version="0.1.0",
    ext_modules=[Extension("lumen_cext", ["lumen_cext.c"])],
)
PY

PYTHONPATH=/d2-py/cext python3 -c 'import importlib.util, sys; sys.exit(0 if importlib.util.find_spec("lumen_cext") is None else 1)' > /tmp/d2-cext-pre.log 2>&1 || {
    printf 'step=cext-precondition-already-exists\n'
    cat /tmp/d2-cext-pre.log
    exit 21
}

python3 - > /tmp/d2-cext-before.out 2> /tmp/d2-cext-before.err <<'PY' || {
def meminfo() -> dict[str, int]:
    out = {}
    with open("/proc/meminfo", encoding="utf-8") as f:
        for line in f:
            k, rest = line.split(":", 1)
            out[k] = int(rest.strip().split()[0])
    return out

m = meminfo()
ext4_pages = (m["MemAvailable"] - m["MemFree"]) // 4
total_pages = m["Cached"] // 4
print(f"cext-before-pages={ext4_pages},{total_pages}")
PY
    printf 'step=cext-meminfo-before\n'
    cat /tmp/d2-cext-before.out /tmp/d2-cext-before.err
    exit 22
}
cat /tmp/d2-cext-before.out

python3 setup.py build_ext --inplace > /tmp/d2-cext-build.log 2>&1 || {
    printf 'step=cext-build\n'
    cat /tmp/d2-cext-build.log
    exit 23
}
grep -q 'gcc' /tmp/d2-cext-build.log || {
    printf 'step=cext-build-missing-gcc\n'
    cat /tmp/d2-cext-build.log
    exit 24
}
grep -q 'lumen_cext\.c' /tmp/d2-cext-build.log || {
    printf 'step=cext-build-missing-source\n'
    cat /tmp/d2-cext-build.log
    exit 25
}

python3 - > /tmp/d2-cext-after.out 2> /tmp/d2-cext-after.err <<'PY' || {
import os

build_pages = 0
build_bytes = 0
for root, _, names in os.walk("/d2-py/cext"):
    for name in names:
        path = os.path.join(root, name)
        if root == "/d2-py/cext" and name in ("lumen_cext.c", "setup.py"):
            continue
        st = os.lstat(path)
        build_bytes += st.st_size
        build_pages += (st.st_size + 4095) // 4096

mem = {}
with open("/proc/meminfo", encoding="utf-8") as f:
    for line in f:
        k, rest = line.split(":", 1)
        mem[k] = int(rest.strip().split()[0])
ext4_pages = (mem["MemAvailable"] - mem["MemFree"]) // 4
total_pages = mem["Cached"] // 4
print(f"cext-after-pages={ext4_pages},{total_pages},{build_pages},{build_bytes}")
PY
    printf 'step=cext-meminfo-after\n'
    cat /tmp/d2-cext-after.out /tmp/d2-cext-after.err
    exit 26
}
cat /tmp/d2-cext-after.out

PYTHONPATH=/d2-py/cext python3 - > /tmp/d2-cext-verify.out 2> /tmp/d2-cext-verify.err <<'PY' || {
import os
import stat
import lumen_cext

add_pos = lumen_cext.add(20, 22)
add_neg = lumen_cext.add(-17, 5)
assert add_pos == 42 and add_neg == -12, (add_pos, add_neg)

sample = b"Lumen-M9-D2"
expected = 0
for b in sample:
    expected = (expected * 131 + b) & 0xFFFFFFFF
got = lumen_cext.checksum(sample)
assert got == expected, (got, expected)

try:
    lumen_cext.add("bad", 1)
except TypeError:
    pass
else:
    raise AssertionError("expected TypeError")

try:
    lumen_cext.checksum(b"")
except ValueError as exc:
    assert str(exc) == "empty input", str(exc)
else:
    raise AssertionError("expected ValueError")

so_path = lumen_cext.__file__
assert os.path.dirname(so_path) == "/d2-py/cext", so_path
so_st = os.lstat(so_path)
assert stat.S_ISREG(so_st.st_mode), so_st.st_mode
so_file = os.path.basename(so_path)
assert so_file.startswith("lumen_cext.") and so_file.endswith(".so"), so_file

print(f"cext-add={add_pos},{add_neg}")
print(f"cext-checksum={got}")
print("cext-errors=ok")
print(f"cext-so={so_file}")
print(f"cext-so-size={so_st.st_size}")
PY
    printf 'step=cext-import-and-call\n'
    cat /tmp/d2-cext-verify.out /tmp/d2-cext-verify.err
    exit 27
}
if [ -s /tmp/d2-cext-verify.err ]; then
    printf 'step=cext-import-stderr\n'
    cat /tmp/d2-cext-verify.err
    exit 28
fi
cat /tmp/d2-cext-verify.out
""",
            encoding="utf-8",
        )

        debugfs(disk, f'write "{part1_script}" /d2-py-net-sql.sh', write=True)
        debugfs(disk, f'write "{part2_script}" /d2-py-cext.sh', write=True)

        m = boot(
            "qemutest",
            memory="512M",
            devices=Devices(blk_image=disk, services=net.services, rng=True),
        )
        try:
            m.expect(PROMPT, BOOT_TIMEOUT)
            wait_restricted_dhcp_lease(m)

            # Generous outer timeout for TCG on a busy host (no timing ceilings).
            out1 = _ash_script_lines(m, "/d2-py-net-sql.sh", 600)
            assert out1 == [
                f"python-version={python3_version}",
                "asyncio-selector=EpollSelector",
                f"asyncio-v4-echo=4,12,{v4_echo_sha256}",
                f"asyncio-v4-bulk=32768,{bulk_sha256}",
                "asyncio-threadsafe=ok",
                f"asyncio-v6-echo=1,3,{v6_echo_sha256}",
                f"sqlite-version={sqlite_version}",
                "sqlite-wal=wal",
                "sqlite-count=950",
                f"sqlite-sum={expected_sum}",
                "sqlite-ckpt=0,0,0",
                "sqlite-integrity=ok",
            ], out1

            # Sync before building the C extension so the dirty-page measurement
            # isolates the setuptools + gcc build (A3's open measurement).
            assert run(m, "sync", 60) == "sync: ok\n"

            out2 = _ash_script_lines(m, "/d2-py-cext.sh", 600)
            assert len(out2) == 7, out2
            before_match = re.fullmatch(r"cext-before-pages=(\d+),(\d+)", out2[0])
            assert before_match, out2
            after_match = re.fullmatch(r"cext-after-pages=(\d+),(\d+),(\d+),(\d+)", out2[1])
            assert after_match, out2
            assert out2[2:5] == [
                "cext-add=42,-12",
                f"cext-checksum={expected_checksum}",
                "cext-errors=ok",
            ], out2
            so_match = re.fullmatch(r"cext-so=(lumen_cext\.[^/]+\.so)", out2[5])
            assert so_match, out2
            so_name = so_match.group(1)
            size_match = re.fullmatch(r"cext-so-size=(\d+)", out2[6])
            assert size_match, out2
            so_size = int(size_match.group(1))
            assert so_size > 0, out2

            # A3's open measurement (recorded, not asserted against bounds):
            # - `/proc/meminfo` reports `ext4_cached_pages() * 4` KiB as
            #   `MemAvailable - MemFree` (live ext4 page-cache pages: clean,
            #   dirty, and mapped) and `total_cached_pages() * 4` KiB as
            #   `Cached` (ext4 + tmpfs + detached inodes), sampled right before
            #   and right after `setup.py build_ext --inplace` (before `sync`).
            # - `cext_build_output_{pages,bytes}` sums `ceil(st_size / 4096)`
            #   and `st_size` over every build artifact created in `/d2-py/cext`.
            ext4_before, total_before = int(before_match.group(1)), int(before_match.group(2))
            ext4_after, total_after, cext_build_pages, cext_build_bytes = (
                int(g) for g in after_match.groups()
            )
            record_property("cext_ext4_cached_pages_before", ext4_before)
            record_property("cext_ext4_cached_pages_after", ext4_after)
            record_property("cext_total_cached_pages_before", total_before)
            record_property("cext_total_cached_pages_after", total_after)
            record_property("cext_build_output_pages", cext_build_pages)
            record_property("cext_build_output_bytes", cext_build_bytes)

            # `blk` dirty blocks and `mem` free-frame low-water mark (recorded,
            # not asserted against bounds).
            blk_out = run(m, "blk")
            blk_match = re.search(
                r"^\s*0\s+\S+\s+\d+\s+\S+\s+\S+\s+\S+\s+\S+\s+\d+\s+\d+\s+(\d+)\s*$",
                blk_out,
                re.MULTILINE,
            )
            assert blk_match, blk_out
            record_property("cext_blk_dirty_blocks", int(blk_match.group(1)))

            mem_out = run(m, "mem")
            low_match = re.search(
                r"^  frames  [\d.]+ (?:[KMG]i)?B of [\d.]+ (?:[KMG]i)?B used "
                r"\((\d+) frames of (\d+) free, 4 KiB each; low [\d.]+ (?:[KMG]i)?B, (\d+) frames\)$",
                mem_out,
                re.MULTILINE,
            )
            assert low_match, mem_out
            record_property("min_free_frames", int(low_match.group(3)))

            assert CRASH_BEGIN not in m.output
            assert unexpected_warnings(m.output) == [], m.output

            assert run(m, "sync", 60) == "sync: ok\n"
            m.send_line("exit")
            assert m.wait_exit(10) == EXIT_SUCCESS
        finally:
            m.close()

        # The workload runs strictly offline: no fixture service is contacted.
        assert net.services_log.read_text() == "", net.services_log.read_text()

    e2fsck_check(disk)
    assert so_name in debugfs_names(disk, "/d2-py/cext")
    so_stat = debugfs(disk, f"stat /d2-py/cext/{so_name}")
    assert "Type: regular" in so_stat, so_stat
    dumped_so = tmp_path / so_name
    debugfs(disk, f'dump /d2-py/cext/{so_name} "{dumped_so}"')
    so_bytes = dumped_so.read_bytes()
    assert len(so_bytes) == so_size, (len(so_bytes), so_size)
    assert so_bytes[:6] == b"\x7fELF\x02\x01", so_bytes[:16]
    assert struct.unpack_from("<HH", so_bytes, 16) == (3, 62), so_bytes[:20]

    db_stat = debugfs(disk, "stat /d2-py/app.db")
    assert "Type: regular" in db_stat, db_stat
    dumped_db = tmp_path / "app.db"
    debugfs(disk, f'dump /d2-py/app.db "{dumped_db}"')
    with sqlite3.connect(dumped_db) as conn:
        assert conn.execute("PRAGMA integrity_check;").fetchall() == [("ok",)]
        assert conn.execute("SELECT COUNT(*), SUM(val) FROM items;").fetchall() == [
            (950, expected_sum)
        ]
        assert conn.execute(
            "SELECT id, name, val FROM items WHERE id IN (1, 10, 11, 950) ORDER BY id;"
        ).fetchall() == [
            (1, "item-1", 13),
            (10, "item-10", 40),
            (11, "item-11", 33),
            (950, "item-950", 2850),
        ]
