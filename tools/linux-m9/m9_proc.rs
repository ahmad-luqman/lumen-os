//! `m9_proc`: M9's ring-3 checks of C7's census leftovers (`sendfile`,
//! `copy_file_range`, `getresuid`/`getresgid`, `madvise(MADV_FREE)`,
//! CPU-time clocks, and `membarrier(0x10)` registering private expedited barriers;
//! `tests/scenarios/test_linux_proc.py`, ARCHITECTURE section 15).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[macro_use]
mod common;

use core::ffi::c_int;
use core::hint::black_box;

use common::*;

const USAGE: &str = "usage: m9_proc <small-syscalls|b3-rlimit>";

const SYS_LSEEK: u64 = 8;
const SYS_PREAD64: u64 = 17;
const SYS_PWRITE64: u64 = 18;
const SYS_WRITEV: u64 = 20;
const SYS_FLOCK: u64 = 73;
const SYS_TRUNCATE: u64 = 76;
const SYS_FTRUNCATE: u64 = 77;
const SYS_CHMOD: u64 = 90;
const SYS_CHOWN: u64 = 92;
const SYS_CAPGET: u64 = 125;
const SYS_CAPSET: u64 = 126;
const SYS_STATFS: u64 = 137;
const SYS_FSTATFS: u64 = 138;
const SYS_GETTID: u64 = 186;
const SYS_CLOCK_GETRES: u64 = 229;
const SYS_WAITID: u64 = 247;
const SYS_READLINKAT: u64 = 267;
const SYS_UTIMENSAT: u64 = 280;

const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
const LOCK_UN: u64 = 8;

const ENOENT: i64 = -2;
const ESPIPE: i64 = -29;

const LINUX_CAPABILITY_VERSION_1: u32 = 0x1998_0330;
const LINUX_CAPABILITY_VERSION_2: u32 = 0x2007_1026;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const CAP_NET_RAW: u32 = 13;
const CAP_CHECKPOINT_RESTORE: u32 = 40;
const CAP_FULL_LO: u32 = 0xffff_ffff;
const CAP_FULL_HI: u32 = 0x0000_01ff;

const AT_FDCWD: u64 = (-100i64) as u64;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;
const O_NONBLOCK: u64 = 0o4000;
const O_NOFOLLOW: u64 = 0o400_000;

const P_PID: u64 = 1;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;

const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;
/// `init_net`'s usual `ns.inum` on Linux v6.12 (`PROC_DYNAMIC_FIRST`).
const INIT_NET_NS_INO: u64 = 4_026_531_840;
/// Linux `NSFS_MAGIC` (`include/uapi/linux/magic.h`).
const NSFS_MAGIC: i64 = 0x6e73_6673;

const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_ANONYMOUS: u64 = 0x20;
const MADV_NORMAL: u64 = 0;
const MADV_DONTNEED: u64 = 4;
const MADV_FREE: u64 = 8;

const AF_UNIX: u64 = 1;
const SOCK_STREAM: u64 = 1;

const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_PROCESS_CPUTIME_ID: u64 = 2;
const CLOCK_THREAD_CPUTIME_ID: u64 = 3;

const ESRCH: i64 = -3;
const EISDIR: i64 = -21;

const PAGE_SIZE: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn fill_pattern(buf: &mut [u8], seed: u8) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(13).wrapping_add(usize::from(seed))) % 251) as u8 | 1;
    }
}

fn open_path(path: &[u8], flags: u64, mode: u64) -> Result<i32, Fail> {
    let fd = ok("openat", sys(SYS_OPENAT, [AT_FDCWD, path.as_ptr() as u64, flags, mode, 0, 0]))?;
    Ok(fd as i32)
}

fn unlink_path(path: &[u8]) -> R {
    eq("unlinkat", sys(SYS_UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, 0, 0, 0, 0]), 0)
}

fn write_all(fd: i32, data: &[u8]) -> R {
    let mut off = 0;
    while off < data.len() {
        let n =
            ok("write", sys(SYS_WRITE, [fd as u64, data[off..].as_ptr() as u64, (data.len() - off) as u64, 0, 0, 0]))?
                as usize;
        ensure("write progress", n > 0, n as i64)?;
        off += n;
    }
    Ok(())
}

fn read_exact(fd: i32, dst: &mut [u8]) -> R {
    let mut off = 0;
    while off < dst.len() {
        let n =
            ok("read", sys(SYS_READ, [fd as u64, dst[off..].as_mut_ptr() as u64, (dst.len() - off) as u64, 0, 0, 0]))?
                as usize;
        ensure("read progress", n > 0, n as i64)?;
        off += n;
    }
    Ok(())
}

fn lseek(fd: i32, off: i64, whence: u64) -> Result<i64, Fail> {
    ok("lseek", sys(SYS_LSEEK, [fd as u64, off as u64, whence, 0, 0, 0]))
}

fn sendfile(out_fd: i32, in_fd: i32, offset: Option<&mut i64>, count: usize) -> i64 {
    let off_ptr = match offset {
        Some(off) => off as *mut i64 as u64,
        None => 0,
    };
    sys(SYS_SENDFILE, [out_fd as u64, in_fd as u64, off_ptr, count as u64, 0, 0])
}

fn fill_until_eagain(fd: i32, byte: u8) -> R {
    let fill = [byte; 4096];
    loop {
        let r = sys(SYS_WRITE, [fd as u64, fill.as_ptr() as u64, fill.len() as u64, 0, 0, 0]);
        if r == EAGAIN {
            return Ok(());
        }
        ensure("fill until eagain", r > 0, r)?;
    }
}

fn clock_ns(clock: u64) -> Result<i64, Fail> {
    let mut ts = Timespec::default();
    eq("clock_gettime", sys(SYS_CLOCK_GETTIME, [clock, &mut ts as *mut Timespec as u64, 0, 0, 0, 0]), 0)?;
    ensure("tv_sec >= 0", ts.tv_sec >= 0, ts.tv_sec)?;
    ensure("tv_nsec range", (0..1_000_000_000).contains(&ts.tv_nsec), ts.tv_nsec)?;
    Ok(ts.tv_sec * 1_000_000_000 + ts.tv_nsec)
}

fn check_sendfile_pipe() -> R {
    const PATH: &[u8] = b"/tmp/m9-sf-pipe\0";
    const BIG_PATH: &[u8] = b"/tmp/m9-sf-big\0";
    const LEN: usize = 6000;
    const PIPE_CAP: usize = 65536;
    const BIG_LEN: usize = 70_000;
    let mut pat = [0u8; LEN];
    fill_pattern(&mut pat, 7);

    let wfd = open_path(PATH, O_RDWR | O_CREAT | O_TRUNC, 0o644)?;
    write_all(wfd, &pat)?;
    close(wfd)?;

    let in_fd = open_path(PATH, O_RDONLY, 0)?;
    let mut p = [0i32; 2];
    eq("pipe2", sys(SYS_PIPE2, [p.as_mut_ptr() as u64, O_NONBLOCK, 0, 0, 0, 0]), 0)?;
    let (pr, pw) = (p[0], p[1]);

    // 1. Without offset: reads from and advances in_fd's offset.
    eq("sendfile pipe null off", sendfile(pw, in_fd, None, LEN), LEN as i64)?;
    eq("in_fd offset after null off", lseek(in_fd, 0, SEEK_CUR)?, LEN as i64)?;
    let mut got = [0u8; LEN];
    read_exact(pr, &mut got)?;
    ensure("pipe payload match", got == pat, 0)?;
    // At EOF: returns 0.
    eq("sendfile eof", sendfile(pw, in_fd, None, 64), 0)?;

    // 2. With explicit offset: leaves in_fd offset at LEN and updates *offset.
    let mut off: i64 = 1200;
    const SUB: usize = 4500;
    eq("sendfile pipe explicit off", sendfile(pw, in_fd, Some(&mut off), SUB), SUB as i64)?;
    eq("explicit off updated", off, 1200 + SUB as i64)?;
    eq("in_fd offset untouched", lseek(in_fd, 0, SEEK_CUR)?, LEN as i64)?;
    read_exact(pr, &mut got[..SUB])?;
    ensure("pipe explicit payload match", got[..SUB] == pat[1200..1200 + SUB], 0)?;

    // 3. Non-blocking full pipe returns -EAGAIN and leaves offset untouched.
    fill_until_eagain(pw, 0x5a)?;
    let mut stuck_off: i64 = 100;
    eq("sendfile full pipe eagain", sendfile(pw, in_fd, Some(&mut stuck_off), 512), EAGAIN)?;
    eq("eagain offset untouched", stuck_off, 100)?;

    // Drain exactly 4096 bytes, freeing one whole slot (15 remain occupied):
    // non-blocking sendfile of 6000 bytes transfers partial 4096, updates *offset,
    // and the next call returns -EAGAIN with *offset untouched.
    let mut drain = [0u8; 4096];
    read_exact(pr, &mut drain)?;
    let mut part_off: i64 = 0;
    eq("sendfile partial 4096", sendfile(pw, in_fd, Some(&mut part_off), LEN), 4096)?;
    eq("sendfile partial 4096 off", part_off, 4096)?;
    eq("sendfile after partial eagain", sendfile(pw, in_fd, Some(&mut part_off), LEN - 4096), EAGAIN)?;
    eq("sendfile after partial off untouched", part_off, 4096)?;

    // 4. Blocking pipe with no concurrent reader: > 64 KiB fills all 16 slots
    // (65536) and returns without hanging (Linux `splice_file_to_pipe`).
    let big_w = open_path(BIG_PATH, O_RDWR | O_CREAT | O_TRUNC, 0o644)?;
    let mut blk = [0u8; 4096];
    let mut written = 0usize;
    while written < BIG_LEN {
        let n = (BIG_LEN - written).min(blk.len());
        fill_pattern(&mut blk[..n], (written / 4096) as u8);
        write_all(big_w, &blk[..n])?;
        written += n;
    }
    close(big_w)?;
    let big_in = open_path(BIG_PATH, O_RDONLY, 0)?;
    let mut bp = [0i32; 2];
    eq("blocking pipe2", sys(SYS_PIPE2, [bp.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0)?;
    let (br, bw) = (bp[0], bp[1]);
    eq("sendfile blocking pipe capacity", sendfile(bw, big_in, None, BIG_LEN), PIPE_CAP as i64)?;
    eq("blocking pipe in_fd offset", lseek(big_in, 0, SEEK_CUR)?, PIPE_CAP as i64)?;
    let mut check = [0u8; 4096];
    let mut checked = 0usize;
    while checked < PIPE_CAP {
        let n = (PIPE_CAP - checked).min(check.len());
        fill_pattern(&mut blk[..n], (checked / 4096) as u8);
        read_exact(br, &mut check[..n])?;
        ensure("blocking pipe payload match", check[..n] == blk[..n], checked as i64)?;
        checked += n;
    }
    // A 100-byte prefix occupies one slot; sendfile takes 15 pages and returns without hanging.
    // Linux v6.12: fs/splice.c:971-972 caps free slots; mm/filemap.c:2851-2864 adds slots without merging.
    let prefix = [0xabu8; 100];
    write_all(bw, &prefix)?;
    eq("rewind big_in", lseek(big_in, 0, SEEK_SET)?, 0)?;
    const PART_CAP: usize = 15 * PAGE_SIZE;
    eq("sendfile blocking pipe 100+61440", sendfile(bw, big_in, None, BIG_LEN), PART_CAP as i64)?;
    eq("blocking pipe 61440 offset", lseek(big_in, 0, SEEK_CUR)?, PART_CAP as i64)?;
    let mut got_prefix = [0u8; 100];
    read_exact(br, &mut got_prefix)?;
    ensure("blocking pipe 100 prefix", got_prefix == prefix, 0)?;
    let mut checked = 0usize;
    while checked < PART_CAP {
        let n = (PART_CAP - checked).min(check.len());
        fill_pattern(&mut blk[..n], (checked / 4096) as u8);
        read_exact(br, &mut check[..n])?;
        ensure("blocking pipe 61440 payload", check[..n] == blk[..n], checked as i64)?;
        checked += n;
    }
    close(br)?;
    close(bw)?;
    close(big_in)?;
    unlink_path(BIG_PATH)?;

    // 5. Non-regular in_fd (pipe read end) -> -EINVAL.
    eq("sendfile pipe-to-pipe einval", sendfile(pw, pr, None, 16), EINVAL)?;

    close(pr)?;
    close(pw)?;
    close(in_fd)?;
    unlink_path(PATH)
}

fn check_sendfile_unix() -> R {
    const PATH: &[u8] = b"/tmp/m9-sf-unix\0";
    const LEN: usize = 6000;
    let mut pat = [0u8; LEN];
    fill_pattern(&mut pat, 19);

    let wfd = open_path(PATH, O_RDWR | O_CREAT | O_TRUNC, 0o644)?;
    write_all(wfd, &pat)?;
    close(wfd)?;

    let in_fd = open_path(PATH, O_RDONLY, 0)?;
    let mut sv = [0i32; 2];
    eq("socketpair", sys(SYS_SOCKETPAIR, [AF_UNIX, SOCK_STREAM | O_NONBLOCK, 0, sv.as_mut_ptr() as u64, 0, 0]), 0)?;
    let (s0, s1) = (sv[0], sv[1]);

    // 1. Without offset -> unix stream socket.
    eq("sendfile unix null off", sendfile(s0, in_fd, None, LEN), LEN as i64)?;
    eq("unix in_fd offset", lseek(in_fd, 0, SEEK_CUR)?, LEN as i64)?;
    let mut got = [0u8; LEN];
    read_exact(s1, &mut got)?;
    ensure("unix payload match", got == pat, 0)?;

    // 2. With explicit offset -> unix stream socket.
    let mut off: i64 = 500;
    const SUB: usize = 4800;
    eq("sendfile unix explicit off", sendfile(s0, in_fd, Some(&mut off), SUB), SUB as i64)?;
    eq("unix explicit off updated", off, 500 + SUB as i64)?;
    eq("unix in_fd offset untouched", lseek(in_fd, 0, SEEK_CUR)?, LEN as i64)?;
    read_exact(s1, &mut got[..SUB])?;
    ensure("unix explicit payload match", got[..SUB] == pat[500..500 + SUB], 0)?;

    // 3. Fill unix stream socket buffer, then non-blocking sendfile gives -EAGAIN.
    fill_until_eagain(s0, 0x33)?;
    let mut stuck: i64 = 0;
    eq("sendfile full unix eagain", sendfile(s0, in_fd, Some(&mut stuck), 1024), EAGAIN)?;
    eq("unix eagain offset untouched", stuck, 0)?;

    // 4. Blocking unix stream socketpair with a forked reader draining it:
    //    sendfile of 200 KiB (> 3x the socket buffer) keeps blocking across chunks
    //    and returns the full count (matching Linux `do_splice_direct`).
    const BIG_PATH: &[u8] = b"/tmp/m9-sf-unix-big\0";
    const BIG_LEN: usize = 200 * 1024;
    let big_w = open_path(BIG_PATH, O_RDWR | O_CREAT | O_TRUNC, 0o644)?;
    let mut blk = [0u8; 4096];
    let mut written = 0usize;
    while written < BIG_LEN {
        let n = (BIG_LEN - written).min(blk.len());
        fill_pattern(&mut blk[..n], (written / 4096) as u8);
        write_all(big_w, &blk[..n])?;
        written += n;
    }
    close(big_w)?;
    let big_in = open_path(BIG_PATH, O_RDONLY, 0)?;
    let mut bsv = [0i32; 2];
    eq("blocking socketpair", sys(SYS_SOCKETPAIR, [AF_UNIX, SOCK_STREAM, 0, bsv.as_mut_ptr() as u64, 0, 0]), 0)?;
    let (bs0, bs1) = (bsv[0], bsv[1]);
    let pid = ok("fork unix reader", sys(SYS_FORK, [0; 6]))?;
    if pid == 0 {
        let _ = sys(SYS_CLOSE, [bs0 as u64, 0, 0, 0, 0, 0]);
        let _ = sys(SYS_CLOSE, [big_in as u64, 0, 0, 0, 0, 0]);
        let mut got_blk = [0u8; 4096];
        let mut off = 0usize;
        while off < BIG_LEN {
            let n = (BIG_LEN - off).min(got_blk.len());
            fill_pattern(&mut blk[..n], (off / 4096) as u8);
            if read_exact(bs1, &mut got_blk[..n]).is_err() || got_blk[..n] != blk[..n] {
                exit_group(1);
            }
            off += n;
        }
        let _ = sys(SYS_CLOSE, [bs1 as u64, 0, 0, 0, 0, 0]);
        exit_group(0);
    }
    close(bs1)?;
    eq("sendfile blocking unix 200k", sendfile(bs0, big_in, None, BIG_LEN), BIG_LEN as i64)?;
    eq("blocking unix offset", lseek(big_in, 0, SEEK_CUR)?, BIG_LEN as i64)?;
    close(bs0)?;
    let mut status: i32 = -1;
    eq("wait4 unix reader", sys(SYS_WAIT4, [pid as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]), pid)?;
    eq("unix reader exit status", i64::from(status), 0)?;
    close(big_in)?;
    unlink_path(BIG_PATH)?;

    // 5. Non-regular in_fd (unix socket) -> -EINVAL.
    eq("sendfile sock-to-sock einval", sendfile(s0, s1, None, 16), EINVAL)?;

    close(s0)?;
    close(s1)?;
    close(in_fd)?;
    unlink_path(PATH)
}

fn check_copy_file_range() -> R {
    const SRC: &[u8] = b"/tmp/m9-cfr-src\0";
    const DST: &[u8] = b"/tmp/m9-cfr-dst\0";
    const SHM: &[u8] = b"/dev/shm/m9-cfr-shm\0";
    const TMP_DIR: &[u8] = b"/tmp\0";
    const LEN: usize = 5500;
    let mut pat = [0u8; LEN];
    fill_pattern(&mut pat, 31);

    let src = open_path(SRC, O_RDWR | O_CREAT | O_TRUNC, 0o644)?;
    let dst = open_path(DST, O_RDWR | O_CREAT | O_TRUNC, 0o644)?;
    let shm = open_path(SHM, O_RDWR | O_CREAT | O_TRUNC, 0o644)?;
    write_all(src, &pat)?;
    eq("rewind src", lseek(src, 0, SEEK_SET)?, 0)?;

    // 1. Across files on same superblock with NULL offsets.
    eq("cfr cross null", sys(SYS_COPY_FILE_RANGE, [src as u64, 0, dst as u64, 0, LEN as u64, 0]), LEN as i64)?;
    eq("cfr src pos", lseek(src, 0, SEEK_CUR)?, LEN as i64)?;
    eq("cfr dst pos", lseek(dst, 0, SEEK_CUR)?, LEN as i64)?;
    eq("rewind dst", lseek(dst, 0, SEEK_SET)?, 0)?;
    let mut got = [0u8; LEN];
    read_exact(dst, &mut got)?;
    ensure("cfr cross payload", got == pat, 0)?;

    // 2. Across files with explicit offsets (fd positions untouched).
    let mut off_in: i64 = 700;
    let mut off_out: i64 = 100;
    const SUB: usize = 4300;
    eq(
        "cfr cross explicit",
        sys(
            SYS_COPY_FILE_RANGE,
            [src as u64, &mut off_in as *mut i64 as u64, dst as u64, &mut off_out as *mut i64 as u64, SUB as u64, 0],
        ),
        SUB as i64,
    )?;
    eq("cfr off_in", off_in, 700 + SUB as i64)?;
    eq("cfr off_out", off_out, 100 + SUB as i64)?;
    eq("cfr dst seek", lseek(dst, 100, SEEK_SET)?, 100)?;
    read_exact(dst, &mut got[..SUB])?;
    ensure("cfr cross explicit payload", got[..SUB] == pat[700..700 + SUB], 0)?;

    // 3. Within one file: non-overlapping succeeds, overlapping returns -EINVAL.
    let mut in_off: i64 = 0;
    let mut out_off: i64 = LEN as i64;
    eq(
        "cfr same non-overlap",
        sys(
            SYS_COPY_FILE_RANGE,
            [src as u64, &mut in_off as *mut i64 as u64, src as u64, &mut out_off as *mut i64 as u64, LEN as u64, 0],
        ),
        LEN as i64,
    )?;
    eq("cfr same seek", lseek(src, LEN as i64, SEEK_SET)?, LEN as i64)?;
    read_exact(src, &mut got)?;
    ensure("cfr same payload", got == pat, 0)?;

    let mut ov_in: i64 = 0;
    let mut ov_out: i64 = 100;
    eq(
        "cfr overlap einval",
        sys(
            SYS_COPY_FILE_RANGE,
            [src as u64, &mut ov_in as *mut i64 as u64, src as u64, &mut ov_out as *mut i64 as u64, 500, 0],
        ),
        EINVAL,
    )?;

    // 4. Across superblocks (/tmp vs /dev/shm and / ext4 vs /tmp) -> -EXDEV.
    eq("cfr cross-sb tmp-shm exdev", sys(SYS_COPY_FILE_RANGE, [src as u64, 0, shm as u64, 0, 128, 0]), EXDEV)?;
    const EXT4_FILE: &[u8] = b"/etc/alpine-release\0";
    let ext4_fd = open_path(EXT4_FILE, O_RDONLY, 0)?;
    eq("cfr cross-sb ext4-tmp exdev", sys(SYS_COPY_FILE_RANGE, [ext4_fd as u64, 0, dst as u64, 0, 4, 0]), EXDEV)?;
    close(ext4_fd)?;

    // 5. Flags != 0 -> -EINVAL; O_APPEND out -> -EBADF; directory -> -EISDIR.
    eq("cfr flags einval", sys(SYS_COPY_FILE_RANGE, [src as u64, 0, dst as u64, 0, 10, 1]), EINVAL)?;
    let app = open_path(DST, O_WRONLY | O_APPEND, 0)?;
    eq("cfr append ebadf", sys(SYS_COPY_FILE_RANGE, [src as u64, 0, app as u64, 0, 10, 0]), EBADF)?;
    let dir = open_path(TMP_DIR, O_RDONLY, 0)?;
    eq("cfr dir eisdir", sys(SYS_COPY_FILE_RANGE, [dir as u64, 0, dst as u64, 0, 10, 0]), EISDIR)?;

    close(dir)?;
    close(app)?;
    close(shm)?;
    close(dst)?;
    close(src)?;
    unlink_path(SHM)?;
    unlink_path(DST)?;
    unlink_path(SRC)
}

fn check_getresuid_getresgid() -> R {
    let mut r: u32 = 0xdead_beef;
    let mut e: u32 = 0xdead_beef;
    let mut s: u32 = 0xdead_beef;
    eq(
        "getresuid",
        sys(SYS_GETRESUID, [&mut r as *mut u32 as u64, &mut e as *mut u32 as u64, &mut s as *mut u32 as u64, 0, 0, 0]),
        0,
    )?;
    eq("ruid", i64::from(r), 0)?;
    eq("euid", i64::from(e), 0)?;
    eq("suid", i64::from(s), 0)?;

    r = 0x1111_1111;
    e = 0x2222_2222;
    s = 0x3333_3333;
    eq(
        "getresgid",
        sys(SYS_GETRESGID, [&mut r as *mut u32 as u64, &mut e as *mut u32 as u64, &mut s as *mut u32 as u64, 0, 0, 0]),
        0,
    )?;
    eq("rgid", i64::from(r), 0)?;
    eq("egid", i64::from(e), 0)?;
    eq("sgid", i64::from(s), 0)?;

    // Faulting pointer -> -EFAULT.
    eq(
        "getresuid efault",
        sys(SYS_GETRESUID, [0, &mut e as *mut u32 as u64, &mut s as *mut u32 as u64, 0, 0, 0]),
        EFAULT,
    )?;
    eq(
        "getresgid efault",
        sys(SYS_GETRESGID, [&mut r as *mut u32 as u64, &mut e as *mut u32 as u64, 1, 0, 0, 0]),
        EFAULT,
    )
}

fn check_madvise_free() -> R {
    const PATH: &[u8] = b"/tmp/m9-madv-file\0";
    // 1. Private anonymous mapping: MADV_FREE succeeds and keeps contents.
    let va = ok(
        "mmap anon",
        sys(
            SYS_MMAP,
            [0, (2 * PAGE_SIZE) as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (-1i64) as u64, 0],
        ),
    )? as u64;
    // SAFETY: `va` is a freshly mapped 2-page writable anonymous region.
    let slice = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, 2 * PAGE_SIZE) };
    slice[0..8].copy_from_slice(b"LUMENM9!");
    slice[PAGE_SIZE..PAGE_SIZE + 8].copy_from_slice(b"KEEPPAGE");

    eq("madvise free", sys(SYS_MADVISE, [va, (2 * PAGE_SIZE) as u64, MADV_FREE, 0, 0, 0]), 0)?;
    ensure("page0 kept", &slice[0..8] == b"LUMENM9!", 0)?;
    ensure("page1 kept", &slice[PAGE_SIZE..PAGE_SIZE + 8] == b"KEEPPAGE", 0)?;

    // Zero length and NORMAL succeed; DONTNEED zeros only the advised private anon page.
    // Unaligned addresses and unknown advice still return -EINVAL.
    eq("madvise len 0", sys(SYS_MADVISE, [va, 0, MADV_FREE, 0, 0, 0]), 0)?;
    eq("madvise unaligned", sys(SYS_MADVISE, [va + 1, PAGE_SIZE as u64, MADV_FREE, 0, 0, 0]), EINVAL)?;
    eq("madvise dontneed", sys(SYS_MADVISE, [va, PAGE_SIZE as u64, MADV_DONTNEED, 0, 0, 0]), 0)?;
    ensure("dontneed page0 zero", slice[..PAGE_SIZE].iter().all(|&byte| byte == 0), 0)?;
    ensure("dontneed page1 kept", &slice[PAGE_SIZE..PAGE_SIZE + 8] == b"KEEPPAGE", 0)?;
    eq("madvise normal", sys(SYS_MADVISE, [va, PAGE_SIZE as u64, MADV_NORMAL, 0, 0, 0]), 0)?;
    eq("madvise unknown einval", sys(SYS_MADVISE, [va, PAGE_SIZE as u64, 0x7fff, 0, 0, 0]), EINVAL)?;

    // 2. Unmapped range -> -ENOMEM.
    eq("munmap page1", sys(SYS_MUNMAP, [va + PAGE_SIZE as u64, PAGE_SIZE as u64, 0, 0, 0, 0]), 0)?;
    eq("madvise partial unmapped", sys(SYS_MADVISE, [va, (2 * PAGE_SIZE) as u64, MADV_FREE, 0, 0, 0]), ENOMEM)?;
    eq("madvise unmapped", sys(SYS_MADVISE, [va + PAGE_SIZE as u64, PAGE_SIZE as u64, MADV_FREE, 0, 0, 0]), ENOMEM)?;
    eq("munmap page0", sys(SYS_MUNMAP, [va, PAGE_SIZE as u64, 0, 0, 0, 0]), 0)?;

    // 3. File mapping (private and shared) -> -EINVAL.
    let fd = open_path(PATH, O_RDWR | O_CREAT | O_TRUNC, 0o644)?;
    let page = [0x42u8; PAGE_SIZE];
    write_all(fd, &page)?;
    let f_priv =
        ok("mmap file priv", sys(SYS_MMAP, [0, PAGE_SIZE as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd as u64, 0]))?
            as u64;
    let f_sh =
        ok("mmap file shared", sys(SYS_MMAP, [0, PAGE_SIZE as u64, PROT_READ | PROT_WRITE, MAP_SHARED, fd as u64, 0]))?
            as u64;
    eq("madvise file priv einval", sys(SYS_MADVISE, [f_priv, PAGE_SIZE as u64, MADV_FREE, 0, 0, 0]), EINVAL)?;
    eq("madvise file shared einval", sys(SYS_MADVISE, [f_sh, PAGE_SIZE as u64, MADV_FREE, 0, 0, 0]), EINVAL)?;
    eq("munmap f_priv", sys(SYS_MUNMAP, [f_priv, PAGE_SIZE as u64, 0, 0, 0, 0]), 0)?;
    eq("munmap f_sh", sys(SYS_MUNMAP, [f_sh, PAGE_SIZE as u64, 0, 0, 0, 0]), 0)?;
    close(fd)?;
    unlink_path(PATH)
}

fn check_cputime_clocks() -> R {
    // clock_getres reports 1 ns for both CPU-time clocks.
    for clk in [CLOCK_PROCESS_CPUTIME_ID, CLOCK_THREAD_CPUTIME_ID] {
        let mut res = Timespec { tv_sec: -1, tv_nsec: -1 };
        eq("clock_getres", sys(SYS_CLOCK_GETRES, [clk, &mut res as *mut Timespec as u64, 0, 0, 0, 0]), 0)?;
        eq("clock_getres sec", res.tv_sec, 0)?;
        eq("clock_getres nsec", res.tv_nsec, 1)?;
        eq("clock_getres null", sys(SYS_CLOCK_GETRES, [clk, 0, 0, 0, 0, 0]), 0)?;
    }

    let proc_before = clock_ns(CLOCK_PROCESS_CPUTIME_ID)?;
    let thr_before = clock_ns(CLOCK_THREAD_CPUTIME_ID)?;
    let mono_start = clock_ns(CLOCK_MONOTONIC)?;

    // Busy-spin for several 1 ms ticks, checking a floor of at least one tick
    // (1 ms) on both clocks (never a ceiling: CLAUDE.md "Tests on a busy host").
    let mut acc: u64 = 1;
    let mut proc_after = proc_before;
    let mut thr_after = thr_before;
    while (proc_after - proc_before < 1_000_000 || thr_after - thr_before < 1_000_000)
        && (clock_ns(CLOCK_MONOTONIC)? - mono_start < 5_000_000_000)
    {
        for _ in 0..50_000 {
            acc = black_box(acc.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
        proc_after = clock_ns(CLOCK_PROCESS_CPUTIME_ID)?;
        thr_after = clock_ns(CLOCK_THREAD_CPUTIME_ID)?;
    }
    black_box(acc);
    ensure("process cputime advanced >= 1 tick", proc_after - proc_before >= 1_000_000, proc_after - proc_before)?;
    ensure("thread cputime advanced >= 1 tick", thr_after - thr_before >= 1_000_000, thr_after - thr_before)?;
    Ok(())
}

fn check_membarrier_register() -> R {
    eq("membarrier(0x10)", sys(SYS_MEMBARRIER, [0x10, 0, 0, 0, 0, 0]), 0)
}

fn capget(hdr: *mut CapHeader, data: *mut CapData) -> i64 {
    sys(SYS_CAPGET, [hdr as u64, data as u64, 0, 0, 0, 0])
}

fn capset(hdr: *mut CapHeader, data: *const CapData) -> i64 {
    sys(SYS_CAPSET, [hdr as u64, data as u64, 0, 0, 0, 0])
}

fn check_capget_capset() -> R {
    let tid = ok("gettid", sys(SYS_GETTID, [0; 6]))? as i32;

    // 1. NULL-data version probe writes VERSION_3 back and returns 0.
    let mut hdr = CapHeader { version: 0, pid: -77 };
    eq("capget null probe", capget(&mut hdr, core::ptr::null_mut()), 0)?;
    eq("capget probe version", i64::from(hdr.version), i64::from(LINUX_CAPABILITY_VERSION_3))?;
    eq("capget probe pid intact", i64::from(hdr.pid), -77)?;

    // 2. Unknown version with non-NULL data writes VERSION_3 and returns -EINVAL.
    let mut data = [CapData { effective: 0x5555_5555, permitted: 0x5555_5555, inheritable: 0x5555_5555 }; 2];
    hdr = CapHeader { version: 0xdead_beef, pid: 0 };
    eq("capget bad version", capget(&mut hdr, data.as_mut_ptr()), EINVAL)?;
    eq("capget bad version updated", i64::from(hdr.version), i64::from(LINUX_CAPABILITY_VERSION_3))?;
    ensure("capget bad version leaves data", data[0].effective == 0x5555_5555, i64::from(data[0].effective))?;

    // 3. v1 writes only data[0] (12 bytes), leaving data[1] untouched.
    data = [CapData { effective: 0xa5a5_a5a5, permitted: 0xa5a5_a5a5, inheritable: 0xa5a5_a5a5 }; 2];
    hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_1, pid: 0 };
    eq("capget v1", capget(&mut hdr, data.as_mut_ptr()), 0)?;
    ensure(
        "capget v1 data[0]",
        data[0] == CapData { effective: CAP_FULL_LO, permitted: CAP_FULL_LO, inheritable: 0 },
        i64::from(data[0].effective),
    )?;
    ensure("capget v1 data[1] untouched", data[1].effective == 0xa5a5_a5a5, i64::from(data[1].effective))?;

    // 4. v2 and v3 return 64-bit root sets (HaveCapability(CAP_NET_RAW / CAP_CHECKPOINT_RESTORE) true).
    let expected = [
        CapData { effective: CAP_FULL_LO, permitted: CAP_FULL_LO, inheritable: 0 },
        CapData { effective: CAP_FULL_HI, permitted: CAP_FULL_HI, inheritable: 0 },
    ];
    for ver in [LINUX_CAPABILITY_VERSION_2, LINUX_CAPABILITY_VERSION_3] {
        for target in [0, tid, 1] {
            data = [CapData::default(); 2];
            hdr = CapHeader { version: ver, pid: target };
            eq("capget v2/v3", capget(&mut hdr, data.as_mut_ptr()), 0)?;
            ensure("capget v2/v3 payload", data == expected, i64::from(data[1].effective))?;
        }
    }
    ensure("have CAP_NET_RAW", (data[0].effective & (1 << CAP_NET_RAW)) != 0, i64::from(data[0].effective))?;
    ensure(
        "have CAP_CHECKPOINT_RESTORE",
        (data[1].effective & (1 << (CAP_CHECKPOINT_RESTORE - 32))) != 0,
        i64::from(data[1].effective),
    )?;

    // 5. Negative pid -> -EINVAL; nonexistent pid -> -ESRCH; bad pointers -> -EFAULT.
    hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: -1 };
    eq("capget negative pid", capget(&mut hdr, data.as_mut_ptr()), EINVAL)?;
    hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 999_999 };
    eq("capget missing pid", capget(&mut hdr, data.as_mut_ptr()), ESRCH)?;
    eq("capget null hdr", capget(core::ptr::null_mut(), core::ptr::null_mut()), EFAULT)?;
    hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    eq("capget bad data", capget(&mut hdr, 1 as *mut CapData), EFAULT)?;

    // 5b. Unreaped zombie pid -> 0; once reaped -> -ESRCH.
    let child = ok("fork for zombie capget", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        // SAFETY: single-threaded child immediately after `fork`; `_exit`
        // terminates the process directly without unwinding or allocating.
        unsafe { _exit(0) };
    }
    let mut siginfo = [0u8; 128];
    eq(
        "waitid WNOWAIT for zombie",
        sys(SYS_WAITID, [P_PID, child as u64, siginfo.as_mut_ptr() as u64, WEXITED | WNOWAIT, 0, 0]),
        0,
    )?;
    data = [CapData::default(); 2];
    hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: child as i32 };
    eq("capget unreaped zombie", capget(&mut hdr, data.as_mut_ptr()), 0)?;
    ensure("capget zombie payload", data == expected, i64::from(data[1].effective))?;
    let mut status = 0i32;
    eq("wait4 reap zombie", sys(SYS_WAIT4, [child as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]), child)?;
    eq("capget reaped zombie", capget(&mut hdr, data.as_mut_ptr()), ESRCH)?;

    // 6. capset: same set accepted (gVisor SetCapability(cap, true) pattern).
    for target in [0, tid] {
        hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: target };
        eq("capset same set", capset(&mut hdr, expected.as_ptr()), 0)?;
    }

    // 7. capset: dropping a capability returns -EPERM (gVisor SetCapability(cap, false) pattern).
    let mut dropped = expected;
    dropped[0].effective &= !(1 << CAP_NET_RAW);
    hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    eq("capset drop CAP_NET_RAW", capset(&mut hdr, dropped.as_ptr()), EPERM)?;

    dropped = expected;
    dropped[1].effective &= !(1 << (CAP_CHECKPOINT_RESTORE - 32));
    eq("capset drop CAP_CHECKPOINT_RESTORE", capset(&mut hdr, dropped.as_ptr()), EPERM)?;

    // 8. capset: non-self / negative pid -> -EPERM; bad version -> writes VERSION_3 & -EINVAL; NULL data -> -EFAULT.
    for other in [1, -1] {
        hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: other };
        eq("capset other pid", capset(&mut hdr, expected.as_ptr()), EPERM)?;
    }
    hdr = CapHeader { version: 0, pid: 0 };
    eq("capset bad version null data", capset(&mut hdr, core::ptr::null()), EINVAL)?;
    eq("capset bad version updated", i64::from(hdr.version), i64::from(LINUX_CAPABILITY_VERSION_3))?;
    hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    eq("capset null data", capset(&mut hdr, core::ptr::null()), EFAULT)
}

/// Format `<prefix><decimal n><suffix>` (with `suffix` already NUL-terminated)
/// into `buf`, returning its raw pointer for Linux path syscalls.
fn proc_path(buf: &mut [u8], prefix: &[u8], mut n: u32, suffix: &[u8]) -> *const u8 {
    let mut digits = [0u8; 10];
    let mut nd = 0usize;
    if n == 0 {
        digits[0] = b'0';
        nd = 1;
    } else {
        while n > 0 {
            digits[nd] = b'0' + (n % 10) as u8;
            n /= 10;
            nd += 1;
        }
    }
    buf[..prefix.len()].copy_from_slice(prefix);
    let mut p = prefix.len();
    while nd > 0 {
        nd -= 1;
        buf[p] = digits[nd];
        p += 1;
    }
    buf[p..p + suffix.len()].copy_from_slice(suffix);
    buf.as_ptr()
}

fn check_proc_id_map_and_ns() -> R {
    const WANT_MAP: &[u8] = b"         0          0 4294967295\n";
    const WANT_NS: &[u8] = b"net:[4026531840]";

    let mut proc_dev = 0u64;
    for path in [b"/proc/self/uid_map\0".as_slice(), b"/proc/self/gid_map\0".as_slice()] {
        let fd = open_path(path, O_RDONLY, 0)?;
        let mut st = [0u8; 144];
        eq("fstat id_map", sys(SYS_FSTAT, [fd as u64, st.as_mut_ptr() as u64, 0, 0, 0, 0]), 0)?;
        proc_dev = u64::from_le_bytes(st[0..8].try_into().unwrap());
        let st_mode = u32::from_le_bytes(st[24..28].try_into().unwrap());
        eq("id_map st_mode", i64::from(st_mode), i64::from(S_IFREG | 0o644))?;
        let mut buf = [0u8; 64];
        let n =
            ok("read id_map", sys(SYS_READ, [fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]))? as usize;
        eq("id_map len", n as i64, WANT_MAP.len() as i64)?;
        ensure("id_map exact contents", &buf[..n] == WANT_MAP, n as i64)?;
        eq("id_map eof", sys(SYS_READ, [fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]), 0)?;
        close(fd)?;

        let wfd = open_path(path, O_WRONLY, 0)?;
        let payload = b"0 0 1\n";
        let page = [b' '; PAGE_SIZE];
        let zero_iov = [payload.as_ptr() as u64, 0u64];
        eq("id_map write empty EPERM", sys(SYS_WRITE, [wfd as u64, "".as_ptr() as u64, 0, 0, 0, 0]), EPERM)?;
        eq("id_map pwrite empty EPERM", sys(SYS_PWRITE64, [wfd as u64, "".as_ptr() as u64, 0, 0, 0, 0]), EPERM)?;
        eq("id_map writev empty EPERM", sys(SYS_WRITEV, [wfd as u64, 0, 0, 0, 0, 0]), EPERM)?;
        eq(
            "id_map writev zero-len iov EPERM",
            sys(SYS_WRITEV, [wfd as u64, zero_iov.as_ptr() as u64, 1, 0, 0, 0]),
            EPERM,
        )?;
        eq(
            "id_map pwrite nonzero offset EPERM",
            sys(SYS_PWRITE64, [wfd as u64, payload.as_ptr() as u64, payload.len() as u64, 1, 0, 0]),
            EPERM,
        )?;
        eq(
            "id_map write PAGE_SIZE EPERM",
            sys(SYS_WRITE, [wfd as u64, page.as_ptr() as u64, page.len() as u64, 0, 0, 0]),
            EPERM,
        )?;
        eq(
            "id_map write EPERM",
            sys(SYS_WRITE, [wfd as u64, payload.as_ptr() as u64, payload.len() as u64, 0, 0, 0]),
            EPERM,
        )?;
        eq("id_map truncate ok", sys(SYS_TRUNCATE, [path.as_ptr() as u64, 0, 0, 0, 0, 0]), 0)?;
        eq("id_map ftruncate ok", sys(SYS_FTRUNCATE, [wfd as u64, 0, 0, 0, 0, 0]), 0)?;
        eq("id_map chmod EPERM", sys(SYS_CHMOD, [path.as_ptr() as u64, 0o600, 0, 0, 0, 0]), EPERM)?;
        eq("id_map chown ok", sys(SYS_CHOWN, [path.as_ptr() as u64, 0, 0, 0, 0, 0]), 0)?;
        eq("id_map utimensat ok", sys(SYS_UTIMENSAT, [AT_FDCWD, path.as_ptr() as u64, 0, 0, 0, 0]), 0)?;
        close(wfd)?;
    }

    // Regression: zero-length writes to a regular tmpfs file still return 0.
    const ZERO_TMP: &[u8] = b"/tmp/m9-zero-write\0";
    let zfd = open_path(ZERO_TMP, O_WRONLY | O_CREAT | O_TRUNC, 0o644)?;
    let zero_iov = [ZERO_TMP.as_ptr() as u64, 0u64];
    eq("tmpfs write empty ok", sys(SYS_WRITE, [zfd as u64, "".as_ptr() as u64, 0, 0, 0, 0]), 0)?;
    eq("tmpfs pwrite empty ok", sys(SYS_PWRITE64, [zfd as u64, "".as_ptr() as u64, 0, 0, 0, 0]), 0)?;
    eq("tmpfs writev empty ok", sys(SYS_WRITEV, [zfd as u64, 0, 0, 0, 0, 0]), 0)?;
    eq("tmpfs writev zero-len iov ok", sys(SYS_WRITEV, [zfd as u64, zero_iov.as_ptr() as u64, 1, 0, 0, 0]), 0)?;
    close(zfd)?;
    unlink_path(ZERO_TMP)?;

    let ns_path = b"/proc/self/ns/net\0";
    let mut link = [0u8; 64];
    let ln = ok(
        "readlink /proc/self/ns/net",
        sys(SYS_READLINKAT, [AT_FDCWD, ns_path.as_ptr() as u64, link.as_mut_ptr() as u64, link.len() as u64, 0, 0]),
    )? as usize;
    eq("ns/net link len", ln as i64, WANT_NS.len() as i64)?;
    ensure("ns/net link target", &link[..ln] == WANT_NS, ln as i64)?;

    let ns_fd = open_path(ns_path, O_RDONLY, 0)?;
    let ns_fd2 = open_path(ns_path, O_RDONLY, 0)?;
    let mut st = [0u8; 144];
    eq("fstat ns/net", sys(SYS_FSTAT, [ns_fd as u64, st.as_mut_ptr() as u64, 0, 0, 0, 0]), 0)?;
    let st_dev = u64::from_le_bytes(st[0..8].try_into().unwrap());
    let st_ino = u64::from_le_bytes(st[8..16].try_into().unwrap());
    let st_mode = u32::from_le_bytes(st[24..28].try_into().unwrap());
    ensure("ns/net st_dev != procfs", st_dev != proc_dev, st_dev as i64)?;
    eq("ns/net st_ino", st_ino as i64, INIT_NET_NS_INO as i64)?;
    eq("ns/net st_mode", i64::from(st_mode), i64::from(S_IFREG | 0o444))?;

    // readlink(/proc/self/fd/<ns_fd>) shows `net:[4026531840]`.
    let mut fd_link_path = [0u8; 32];
    let fd_link_ptr = proc_path(&mut fd_link_path, b"/proc/self/fd/", ns_fd as u32, b"\0");
    let fln = ok(
        "readlink /proc/self/fd/ns_fd",
        sys(SYS_READLINKAT, [AT_FDCWD, fd_link_ptr as u64, link.as_mut_ptr() as u64, link.len() as u64, 0, 0]),
    )? as usize;
    eq("ns/net fd link len", fln as i64, WANT_NS.len() as i64)?;
    ensure("ns/net fd link target", &link[..fln] == WANT_NS, fln as i64)?;

    let mut buf = [0u8; 16];
    eq(
        "read ns/net EINVAL",
        sys(SYS_READ, [ns_fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]),
        EINVAL,
    )?;
    eq(
        "pread64 ns/net EINVAL",
        sys(SYS_PREAD64, [ns_fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]),
        EINVAL,
    )?;
    eq(
        "pwrite64 ns/net EBADF",
        sys(SYS_PWRITE64, [ns_fd as u64, buf.as_ptr() as u64, buf.len() as u64, 0, 0, 0]),
        EBADF,
    )?;
    eq("lseek ns/net ESPIPE", sys(SYS_LSEEK, [ns_fd as u64, 0, SEEK_CUR, 0, 0, 0]), ESPIPE)?;

    // fstatfs(ns_fd) and statfs("/proc/self/ns/net") return NSFS_MAGIC (0x6e736673).
    let mut sfs = [0i64; 15];
    eq("fstatfs ns/net", sys(SYS_FSTATFS, [ns_fd as u64, sfs.as_mut_ptr() as u64, 0, 0, 0, 0]), 0)?;
    eq("fstatfs ns/net magic", sfs[0], NSFS_MAGIC)?;
    sfs = [0i64; 15];
    eq("statfs ns/net", sys(SYS_STATFS, [ns_path.as_ptr() as u64, sfs.as_mut_ptr() as u64, 0, 0, 0, 0]), 0)?;
    eq("statfs ns/net magic", sfs[0], NSFS_MAGIC)?;

    // Shared inode identity: flock on ns_fd blocks ns_fd2.
    eq("flock ns_fd LOCK_EX", sys(SYS_FLOCK, [ns_fd as u64, LOCK_EX, 0, 0, 0, 0]), 0)?;
    eq("flock ns_fd2 EAGAIN", sys(SYS_FLOCK, [ns_fd2 as u64, LOCK_EX | LOCK_NB, 0, 0, 0, 0]), EAGAIN)?;
    eq("flock ns_fd LOCK_UN", sys(SYS_FLOCK, [ns_fd as u64, LOCK_UN, 0, 0, 0, 0]), 0)?;
    close(ns_fd2)?;
    close(ns_fd)?;

    eq("ns/net O_WRONLY EPERM", sys(SYS_OPENAT, [AT_FDCWD, ns_path.as_ptr() as u64, O_WRONLY, 0, 0, 0]), EPERM)?;
    eq(
        "ns/net O_NOFOLLOW",
        sys(SYS_OPENAT, [AT_FDCWD, ns_path.as_ptr() as u64, O_RDONLY | O_NOFOLLOW, 0, 0, 0]),
        ELOOP,
    )?;

    // Unreaped zombie: `lstat(/proc/<zombie>/ns/net)` succeeds (symlink 0777),
    // while `readlink`/`open` give `-ENOENT` (Linux `exit_task_namespaces`).
    let child = ok("fork for zombie ns/net", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        // SAFETY: single-threaded child immediately after `fork`; `_exit`
        // terminates the process directly without unwinding or allocating.
        unsafe { _exit(0) };
    }
    let mut siginfo = [0u8; 128];
    eq(
        "waitid WNOWAIT for zombie ns/net",
        sys(SYS_WAITID, [P_PID, child as u64, siginfo.as_mut_ptr() as u64, WEXITED | WNOWAIT, 0, 0]),
        0,
    )?;
    let mut zpath = [0u8; 40];
    let zptr = proc_path(&mut zpath, b"/proc/", child as u32, b"/ns/net\0");
    let mut zst = [0u8; 144];
    let r_lstat = sys(SYS_NEWFSTATAT, [AT_FDCWD, zptr as u64, zst.as_mut_ptr() as u64, AT_SYMLINK_NOFOLLOW, 0, 0]);
    let r_readlink = sys(SYS_READLINKAT, [AT_FDCWD, zptr as u64, link.as_mut_ptr() as u64, link.len() as u64, 0, 0]);
    let r_open = sys(SYS_OPENAT, [AT_FDCWD, zptr as u64, O_RDONLY, 0, 0, 0]);
    let mut status = 0i32;
    eq("wait4 reap zombie ns/net", sys(SYS_WAIT4, [child as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]), child)?;
    eq("zombie ns/net lstat ok", r_lstat, 0)?;
    let z_mode = u32::from_le_bytes(zst[24..28].try_into().unwrap());
    eq("zombie ns/net lstat mode", i64::from(z_mode), i64::from(S_IFLNK | 0o777))?;
    eq("zombie ns/net readlink ENOENT", r_readlink, ENOENT)?;
    eq("zombie ns/net open ENOENT", r_open, ENOENT)
}

const SYS_MPROTECT: u64 = 10;
const SYS_BRK: u64 = 12;
const SYS_GETRLIMIT: u64 = 97;
const SYS_GETGROUPS: u64 = 115;
const SYS_SETGROUPS: u64 = 116;
const SYS_SETRLIMIT: u64 = 160;
const SYS_PRLIMIT64: u64 = 302;

const RLIMIT_FSIZE: u64 = 1;
const RLIMIT_DATA: u64 = 2;
const RLIMIT_STACK: u64 = 3;
const RLIMIT_CORE: u64 = 4;
const RLIMIT_NOFILE: u64 = 7;
const RLIMIT_AS: u64 = 9;
const RLIM_NLIMITS: u64 = 16;

const PROT_NONE: u64 = 0;
const MAP_FIXED: u64 = 0x10;
const EFBIG: i64 = -27;
const SIGSEGV: u64 = 11;
const SIGXFSZ: u64 = 25;

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Rlimit64 {
    rlim_cur: u64,
    rlim_max: u64,
}

static XFSZ_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

extern "C" fn on_sigxfsz(sig: c_int) {
    if sig == SIGXFSZ as c_int {
        XFSZ_COUNT.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
}

fn read_statm(path: &[u8]) -> Result<[u64; 7], Fail> {
    let fd = open_path(path, O_RDONLY, 0)?;
    let mut buf = [0u8; 128];
    let n = ok("read statm", sys(SYS_READ, [fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]))? as usize;
    close(fd)?;
    ensure("statm ends with newline", n > 0 && buf[n - 1] == b'\n', n as i64)?;
    let mut out = [0u64; 7];
    let mut idx = 0usize;
    for tok in buf[..n - 1].split(|&b| b == b' ') {
        ensure("statm <= 7 fields", idx < 7, idx as i64)?;
        let Some(v) = parse_u64(tok) else {
            return Err(Fail { what: "parse statm field", got: idx as i64 });
        };
        out[idx] = v;
        idx += 1;
    }
    eq("statm field count", idx as i64, 7)?;
    Ok(out)
}

fn parse_hex(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        val = val.checked_mul(16)?.checked_add(u64::from(d))?;
    }
    Some(val)
}

fn read_data_pages() -> Result<u64, Fail> {
    let fd = open_path(b"/proc/self/maps\0", O_RDONLY, 0)?;
    let mut buf = [0u8; 8192];
    let mut len = 0usize;
    loop {
        let n = ok(
            "read maps",
            sys(SYS_READ, [fd as u64, buf[len..].as_mut_ptr() as u64, (buf.len() - len) as u64, 0, 0, 0]),
        )? as usize;
        if n == 0 {
            break;
        }
        len += n;
        if len == buf.len() {
            break;
        }
    }
    close(fd)?;
    let mut pages = 0u64;
    for line in buf[..len].split(|&b| b == b'\n') {
        if line.is_empty() || line.ends_with(b"[stack]") {
            continue;
        }
        let mut fields = line.split(|&b| b == b' ');
        let range = fields.next().unwrap_or(b"");
        let perms = fields.next().unwrap_or(b"");
        if perms.len() < 4 || perms[1] != b'w' || perms[3] != b'p' {
            continue;
        }
        let mut parts = range.split(|&b| b == b'-');
        let Some(start) = parts.next().and_then(parse_hex) else {
            return Err(Fail { what: "maps start hex", got: 0 });
        };
        let Some(end) = parts.next().and_then(parse_hex) else {
            return Err(Fail { what: "maps end hex", got: 0 });
        };
        ensure("maps end > start", end > start, 0)?;
        pages += (end - start) / PAGE_SIZE as u64;
    }
    Ok(pages)
}

fn check_rlimit_get_set_prlimit() -> R {
    // 1. getrlimit/setrlimit/prlimit64 round-trip across all 16 resources.
    for res in 0..RLIM_NLIMITS {
        let mut orig = Rlimit64::default();
        eq("getrlimit orig", sys(SYS_GETRLIMIT, [res, &mut orig as *mut Rlimit64 as u64, 0, 0, 0, 0]), 0)?;
        if res == RLIMIT_STACK {
            eq("default stack soft", orig.rlim_cur as i64, (8 * 1024 * 1024) as i64)?;
        } else if res == RLIMIT_NOFILE {
            eq("default nofile soft", orig.rlim_cur as i64, 1024)?;
        }
        // Only mutate non-enforced / safe-to-restore limits in this loop (CORE, MSGQUEUE, RTPRIO, etc.).
        if res == RLIMIT_CORE || res >= 10 {
            let next = Rlimit64 { rlim_cur: 1234 + res, rlim_max: 5678 + res };
            let mut prev = Rlimit64::default();
            eq("setrlimit", sys(SYS_SETRLIMIT, [res, &next as *const Rlimit64 as u64, 0, 0, 0, 0]), 0)?;
            eq("getrlimit after set", sys(SYS_GETRLIMIT, [res, &mut prev as *mut Rlimit64 as u64, 0, 0, 0, 0]), 0)?;
            ensure("stored limit matches", prev == next, prev.rlim_cur as i64)?;
            eq(
                "prlimit64 restore",
                sys(SYS_PRLIMIT64, [0, res, &orig as *const Rlimit64 as u64, &mut prev as *mut Rlimit64 as u64, 0, 0]),
                0,
            )?;
            ensure("prlimit64 old matches", prev == next, prev.rlim_cur as i64)?;
        }
    }

    // 2. Error cases: soft > hard -> EINVAL, bad resource -> EINVAL, NULL rlim -> EFAULT.
    let bad = Rlimit64 { rlim_cur: 200, rlim_max: 100 };
    eq("setrlimit soft>hard", sys(SYS_SETRLIMIT, [RLIMIT_CORE, &bad as *const Rlimit64 as u64, 0, 0, 0, 0]), EINVAL)?;
    eq("getrlimit bad res", sys(SYS_GETRLIMIT, [RLIM_NLIMITS, 0, 0, 0, 0, 0]), EINVAL)?;
    eq("getrlimit null", sys(SYS_GETRLIMIT, [RLIMIT_AS, 0, 0, 0, 0, 0]), EFAULT)?;
    eq("setrlimit null", sys(SYS_SETRLIMIT, [RLIMIT_AS, 0, 0, 0, 0, 0]), EFAULT)?;

    // 3. Cross-process prlimit64(child_pid) + fork inheritance.
    let mut pipe_p = [0i32; 2];
    let mut pipe_c = [0i32; 2];
    eq("pipe2 p", sys(SYS_PIPE2, [pipe_p.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0)?;
    eq("pipe2 c", sys(SYS_PIPE2, [pipe_c.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0)?;
    let child = ok("fork prlimit", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        let _ = close(pipe_p[1]);
        let _ = close(pipe_c[0]);
        let mut go = [0u8; 1];
        if sys(SYS_READ, [pipe_p[0] as u64, go.as_mut_ptr() as u64, 1, 0, 0, 0]) != 1 {
            exit_group(1);
        }
        let mut got = Rlimit64::default();
        if sys(SYS_GETRLIMIT, [RLIMIT_CORE, &mut got as *mut Rlimit64 as u64, 0, 0, 0, 0]) != 0 {
            exit_group(2);
        }
        if got != (Rlimit64 { rlim_cur: 77, rlim_max: 88 }) {
            exit_group(3);
        }
        let _ = sys(SYS_WRITE, [pipe_c[1] as u64, b"K".as_ptr() as u64, 1, 0, 0, 0]);
        exit_group(0);
    }
    close(pipe_p[0])?;
    close(pipe_c[1])?;
    let target = Rlimit64 { rlim_cur: 77, rlim_max: 88 };
    eq(
        "prlimit64 child",
        sys(SYS_PRLIMIT64, [child as u64, RLIMIT_CORE, &target as *const Rlimit64 as u64, 0, 0, 0]),
        0,
    )?;
    write_all(pipe_p[1], b"G")?;
    let mut ack = [0u8; 1];
    read_exact(pipe_c[0], &mut ack)?;
    ensure("child ack", ack[0] == b'K', i64::from(ack[0]))?;
    close(pipe_p[1])?;
    close(pipe_c[0])?;
    wait_child(child)
}

fn check_rlimit_as() -> R {
    let base = read_statm(b"/proc/self/statm\0")?;
    let mut orig = Rlimit64::default();
    eq("getrlimit AS", sys(SYS_GETRLIMIT, [RLIMIT_AS, &mut orig as *mut Rlimit64 as u64, 0, 0, 0, 0]), 0)?;
    let lim = Rlimit64 { rlim_cur: (base[0] + 4) * PAGE_SIZE as u64, rlim_max: orig.rlim_max };
    eq("setrlimit AS", sys(SYS_SETRLIMIT, [RLIMIT_AS, &lim as *const Rlimit64 as u64, 0, 0, 0, 0]), 0)?;

    let res = (|| -> R {
        let va = ok(
            "mmap 4 pages within AS",
            sys(
                SYS_MMAP,
                [0, (4 * PAGE_SIZE) as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (-1i64) as u64, 0],
            ),
        )? as u64;
        // 1 more page exceeds RLIMIT_AS -> -ENOMEM.
        eq(
            "mmap past AS ENOMEM",
            sys(SYS_MMAP, [0, PAGE_SIZE as u64, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, (-1i64) as u64, 0]),
            ENOMEM,
        )?;
        // brk growth past RLIMIT_AS returns unchanged break.
        let brk0 = ok("brk query", sys(SYS_BRK, [0; 6]))? as u64;
        eq("brk past AS unchanged", sys(SYS_BRK, [brk0 + PAGE_SIZE as u64, 0, 0, 0, 0, 0]), brk0 as i64)?;
        // MAP_FIXED replacing existing 4-page mapping stays at limit -> succeeds.
        eq(
            "mmap fixed replace within AS",
            sys(
                SYS_MMAP,
                [va, (4 * PAGE_SIZE) as u64, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, (-1i64) as u64, 0],
            ),
            va as i64,
        )?;
        eq("munmap 4 pages", sys(SYS_MUNMAP, [va, (4 * PAGE_SIZE) as u64, 0, 0, 0, 0]), 0)?;
        // Room freed -> mapping 2 pages succeeds again.
        let va2 = ok(
            "mmap after munmap",
            sys(SYS_MMAP, [0, (2 * PAGE_SIZE) as u64, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, (-1i64) as u64, 0]),
        )? as u64;
        eq("munmap va2", sys(SYS_MUNMAP, [va2, (2 * PAGE_SIZE) as u64, 0, 0, 0, 0]), 0)?;

        // Stack growth past tight RLIMIT_AS delivers SIGSEGV (Linux acct_stack_growth).
        let child = ok("fork stack-as", sys(SYS_FORK, [0; 6]))?;
        if child == 0 {
            let anchor = 0u8;
            let probe = (&anchor as *const u8 as usize).wrapping_sub(64 * PAGE_SIZE) as *mut u8;
            // SAFETY: `probe` lies inside the 8 MiB stack reservation, 256 KiB below `sp`
            // (past the 128 KiB initial expansion + 4-page RLIMIT_AS headroom); touching it
            // triggers demand stack growth which fails RLIMIT_AS with SIGSEGV.
            unsafe { core::ptr::write_volatile(probe, 1) };
            exit_group(0);
        }
        let mut status: i32 = 0;
        eq("wait4 stack-as child", sys(SYS_WAIT4, [child as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]), child)?;
        eq("child killed by SIGSEGV on stack growth", i64::from(status & 0x7f), SIGSEGV as i64)
    })();

    let _ = sys(SYS_SETRLIMIT, [RLIMIT_AS, &orig as *const Rlimit64 as u64, 0, 0, 0, 0]);
    res
}

fn check_rlimit_data() -> R {
    const PATH: &[u8] = b"/tmp/m10-b3-data\0";
    let fd = open_path(PATH, O_RDWR | O_CREAT | O_TRUNC, 0o644)?;
    let mut orig = Rlimit64::default();
    let mut restore_rlim = false;

    let res = (|| -> R {
        let zeros = [0x11u8; PAGE_SIZE];
        write_all(fd, &zeros)?;
        write_all(fd, &zeros)?;

        let base_data = read_data_pages()?;
        let statm = read_statm(b"/proc/self/statm\0")?;
        ensure("data_stack > base_data", statm[5] > base_data, statm[5] as i64)?;
        ensure("data_stack excludes stack reservation", statm[5] < base_data + 256, statm[5] as i64)?;

        eq("getrlimit DATA", sys(SYS_GETRLIMIT, [RLIMIT_DATA, &mut orig as *mut Rlimit64 as u64, 0, 0, 0, 0]), 0)?;
        let lim = Rlimit64 { rlim_cur: (base_data + 3) * PAGE_SIZE as u64, rlim_max: orig.rlim_max };
        eq("setrlimit DATA", sys(SYS_SETRLIMIT, [RLIMIT_DATA, &lim as *const Rlimit64 as u64, 0, 0, 0, 0]), 0)?;
        restore_rlim = true;

        // 2-page private writable file mapping counts as data (Linux is_data_mapping).
        let f_priv = ok(
            "mmap private file RW",
            sys(SYS_MMAP, [0, (2 * PAGE_SIZE) as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd as u64, 0]),
        )? as u64;
        // 2 more private writable anon pages would exceed 3 -> ENOMEM.
        eq(
            "mmap private anon past DATA",
            sys(
                SYS_MMAP,
                [0, (2 * PAGE_SIZE) as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (-1i64) as u64, 0],
            ),
            ENOMEM,
        )?;
        // Shared writable (anon + file) and private read-only do NOT count as data.
        let sh_anon = ok(
            "mmap shared anon RW exempt",
            sys(
                SYS_MMAP,
                [0, (4 * PAGE_SIZE) as u64, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, (-1i64) as u64, 0],
            ),
        )? as u64;
        let sh_file = ok(
            "mmap shared file RW exempt",
            sys(SYS_MMAP, [0, (2 * PAGE_SIZE) as u64, PROT_READ | PROT_WRITE, MAP_SHARED, fd as u64, 0]),
        )? as u64;
        let ro_priv = ok(
            "mmap private RO exempt",
            sys(SYS_MMAP, [0, (4 * PAGE_SIZE) as u64, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, (-1i64) as u64, 0]),
        )? as u64;
        // mprotect upgrading 4-page private RO -> RW exceeds RLIMIT_DATA (2 + 4 > 3) -> ENOMEM.
        eq(
            "mprotect private RO->RW exceeds DATA",
            sys(SYS_MPROTECT, [ro_priv, (4 * PAGE_SIZE) as u64, PROT_READ | PROT_WRITE, 0, 0, 0]),
            ENOMEM,
        )?;
        // 1-page brk growth fits (2 + 1 == 3); a second page fails (returns unchanged break).
        let brk0 = ok("brk0", sys(SYS_BRK, [0; 6]))? as u64;
        let brk1 = brk0 + PAGE_SIZE as u64;
        eq("brk +1 page fits DATA", sys(SYS_BRK, [brk1, 0, 0, 0, 0, 0]), brk1 as i64)?;
        eq("brk +2 page exceeds DATA", sys(SYS_BRK, [brk1 + PAGE_SIZE as u64, 0, 0, 0, 0, 0]), brk1 as i64)?;
        eq("brk restore", sys(SYS_BRK, [brk0, 0, 0, 0, 0, 0]), brk0 as i64)?;

        eq("munmap f_priv", sys(SYS_MUNMAP, [f_priv, (2 * PAGE_SIZE) as u64, 0, 0, 0, 0]), 0)?;
        eq("munmap sh_anon", sys(SYS_MUNMAP, [sh_anon, (4 * PAGE_SIZE) as u64, 0, 0, 0, 0]), 0)?;
        eq("munmap sh_file", sys(SYS_MUNMAP, [sh_file, (2 * PAGE_SIZE) as u64, 0, 0, 0, 0]), 0)?;
        eq("munmap ro_priv", sys(SYS_MUNMAP, [ro_priv, (4 * PAGE_SIZE) as u64, 0, 0, 0, 0]), 0)
    })();

    if restore_rlim {
        let _ = sys(SYS_SETRLIMIT, [RLIMIT_DATA, &orig as *const Rlimit64 as u64, 0, 0, 0, 0]);
    }
    let _ = close(fd);
    let _ = unlink_path(PATH);
    res
}

fn check_rlimit_fsize() -> R {
    const PATH: &[u8] = b"/tmp/m10-b3-fsize\0";
    let fd = open_path(PATH, O_RDWR | O_CREAT | O_TRUNC, 0o644)?;
    let mut orig = Rlimit64::default();
    eq("getrlimit FSIZE", sys(SYS_GETRLIMIT, [RLIMIT_FSIZE, &mut orig as *mut Rlimit64 as u64, 0, 0, 0, 0]), 0)?;
    XFSZ_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
    install_handler(SIGXFSZ, on_sigxfsz, 0)?;

    let lim = Rlimit64 { rlim_cur: 100, rlim_max: orig.rlim_max };
    eq("setrlimit FSIZE=100", sys(SYS_SETRLIMIT, [RLIMIT_FSIZE, &lim as *const Rlimit64 as u64, 0, 0, 0, 0]), 0)?;

    let res = (|| -> R {
        let data = [b'Z'; 80];
        // Write 60 bytes -> ok, 0 SIGXFSZ.
        eq("write 60", sys(SYS_WRITE, [fd as u64, data.as_ptr() as u64, 60, 0, 0, 0]), 60)?;
        // Write 60 bytes crossing 100 -> short write 40, 0 SIGXFSZ.
        eq("write crossing 100 -> 40", sys(SYS_WRITE, [fd as u64, data.as_ptr() as u64, 60, 0, 0, 0]), 40)?;
        eq("no SIGXFSZ on short write", XFSZ_COUNT.load(core::sync::atomic::Ordering::SeqCst) as i64, 0)?;
        // Write 10 bytes at 100 -> -EFBIG + SIGXFSZ.
        eq("write at 100 EFBIG", sys(SYS_WRITE, [fd as u64, data.as_ptr() as u64, 10, 0, 0, 0]), EFBIG)?;
        eq("SIGXFSZ #1", XFSZ_COUNT.load(core::sync::atomic::Ordering::SeqCst) as i64, 1)?;

        // writev crossing boundary across two iovecs -> short write, no extra SIGXFSZ.
        eq("lseek 70", lseek(fd, 70, SEEK_SET)?, 70)?;
        let iov = [Iovec::of(&data[..30]), Iovec::of(&data[..20])];
        eq("writev [30,20] at 70 -> 30", sys(SYS_WRITEV, [fd as u64, iov.as_ptr() as u64, 2, 0, 0, 0]), 30)?;
        eq("no extra SIGXFSZ on writev", XFSZ_COUNT.load(core::sync::atomic::Ordering::SeqCst) as i64, 1)?;
        eq("writev at 100 EFBIG", sys(SYS_WRITEV, [fd as u64, iov.as_ptr() as u64, 2, 0, 0, 0]), EFBIG)?;
        eq("SIGXFSZ #2", XFSZ_COUNT.load(core::sync::atomic::Ordering::SeqCst) as i64, 2)?;

        // pwrite64 crossing and at limit.
        eq("pwrite64 crossing", sys(SYS_PWRITE64, [fd as u64, data.as_ptr() as u64, 30, 85, 0, 0]), 15)?;
        eq("no extra SIGXFSZ on pwrite64", XFSZ_COUNT.load(core::sync::atomic::Ordering::SeqCst) as i64, 2)?;
        eq("pwrite64 at limit EFBIG", sys(SYS_PWRITE64, [fd as u64, data.as_ptr() as u64, 10, 100, 0, 0]), EFBIG)?;
        eq("SIGXFSZ #3", XFSZ_COUNT.load(core::sync::atomic::Ordering::SeqCst) as i64, 3)?;

        // ftruncate / truncate: exact limit OK, past limit -EFBIG + SIGXFSZ, shrink OK.
        eq("ftruncate 100", sys(SYS_FTRUNCATE, [fd as u64, 100, 0, 0, 0, 0]), 0)?;
        eq("ftruncate 101 EFBIG", sys(SYS_FTRUNCATE, [fd as u64, 101, 0, 0, 0, 0]), EFBIG)?;
        eq("SIGXFSZ #4", XFSZ_COUNT.load(core::sync::atomic::Ordering::SeqCst) as i64, 4)?;
        eq("truncate 120 EFBIG", sys(SYS_TRUNCATE, [PATH.as_ptr() as u64, 120, 0, 0, 0, 0]), EFBIG)?;
        eq("SIGXFSZ #5", XFSZ_COUNT.load(core::sync::atomic::Ordering::SeqCst) as i64, 5)?;
        let low = Rlimit64 { rlim_cur: 20, rlim_max: orig.rlim_max };
        eq("setrlimit FSIZE=20", sys(SYS_SETRLIMIT, [RLIMIT_FSIZE, &low as *const Rlimit64 as u64, 0, 0, 0, 0]), 0)?;
        eq("ftruncate shrink 100->50 ok", sys(SYS_FTRUNCATE, [fd as u64, 50, 0, 0, 0, 0]), 0)?;
        eq("no SIGXFSZ on shrink", XFSZ_COUNT.load(core::sync::atomic::Ordering::SeqCst) as i64, 5)?;

        // Forked child with default SIGXFSZ disposition is terminated by signal 25.
        let child = ok("fork sigxfsz default", sys(SYS_FORK, [0; 6]))?;
        if child == 0 {
            let _ = restore_default(SIGXFSZ);
            let _ = sys(SYS_PWRITE64, [fd as u64, data.as_ptr() as u64, 10, 20, 0, 0]);
            exit_group(0);
        }
        let mut status: i32 = 0;
        eq("wait4 sigxfsz child", sys(SYS_WAIT4, [child as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]), child)?;
        eq("child killed by SIGXFSZ", i64::from(status & 0x7f), SIGXFSZ as i64)
    })();

    let _ = sys(SYS_SETRLIMIT, [RLIMIT_FSIZE, &orig as *const Rlimit64 as u64, 0, 0, 0, 0]);
    let _ = restore_default(SIGXFSZ);
    let _ = close(fd);
    let _ = unlink_path(PATH);
    res
}

fn check_proc_statm() -> R {
    const PATH: &[u8] = b"/tmp/m10-b3-statm\0";
    let base = read_statm(b"/proc/self/statm\0")?;
    eq("statm lib==0", base[4] as i64, 0)?;
    eq("statm dt==0", base[6] as i64, 0)?;
    ensure("statm text > 0", base[3] > 0 && base[3] < base[0], base[3] as i64)?;
    ensure("statm stack reservation not over-charged", base[0] < 1024, base[0] as i64)?;
    ensure("statm data_stack > 0", base[5] > 0, base[5] as i64)?;
    ensure("statm shared <= resident <= size", base[2] <= base[1] && base[1] <= base[0], base[1] as i64)?;

    // Map 4 private writable pages, touch 2, mprotect(PROT_NONE) -> resident stays +2.
    let va = ok(
        "mmap 4 anon",
        sys(
            SYS_MMAP,
            [0, (4 * PAGE_SIZE) as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (-1i64) as u64, 0],
        ),
    )? as u64;
    let m1 = read_statm(b"/proc/self/statm\0")?;
    eq("statm size +4", m1[0] as i64, (base[0] + 4) as i64)?;
    eq("statm data_stack +4", m1[5] as i64, (base[5] + 4) as i64)?;
    // SAFETY: `va` is a freshly mapped 4-page writable anonymous region.
    unsafe {
        core::ptr::write_volatile(va as *mut u8, 1);
        core::ptr::write_volatile((va + PAGE_SIZE as u64) as *mut u8, 2);
    }
    let m2 = read_statm(b"/proc/self/statm\0")?;
    ensure("statm resident grew by >=2", m2[1] >= m1[1] + 2, (m2[1] - m1[1]) as i64)?;
    eq("mprotect PROT_NONE", sys(SYS_MPROTECT, [va, (2 * PAGE_SIZE) as u64, PROT_NONE, 0, 0, 0]), 0)?;
    let m3 = read_statm(b"/proc/self/statm\0")?;
    eq("PROT_NONE keeps resident", m3[1] as i64, m2[1] as i64)?;

    // Shared file mapping: touching 1 page raises shared and resident by 1.
    let fd = open_path(PATH, O_RDWR | O_CREAT | O_TRUNC, 0o644)?;
    let page = [0x33u8; PAGE_SIZE];
    write_all(fd, &page)?;
    let fva = ok("mmap shared file", sys(SYS_MMAP, [0, PAGE_SIZE as u64, PROT_READ, MAP_SHARED, fd as u64, 0]))? as u64;
    // SAFETY: `fva` is a readable 1-page mapping of a 4096-byte file.
    let b = unsafe { core::ptr::read_volatile(fva as *const u8) };
    eq("shared file byte", i64::from(b), 0x33)?;
    let m4 = read_statm(b"/proc/self/statm\0")?;
    eq("shared file resident +1", m4[1] as i64, (m3[1] + 1) as i64)?;
    eq("shared file shared +1", m4[2] as i64, (m3[2] + 1) as i64)?;

    eq("munmap file", sys(SYS_MUNMAP, [fva, PAGE_SIZE as u64, 0, 0, 0, 0]), 0)?;
    eq("munmap anon", sys(SYS_MUNMAP, [va, (4 * PAGE_SIZE) as u64, 0, 0, 0, 0]), 0)?;
    close(fd)?;
    unlink_path(PATH)?;

    // Zombie /proc/<child>/statm reports all zeros.
    let child = ok("fork zombie statm", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        exit_group(0);
    }
    let mut siginfo = [0u8; 128];
    eq(
        "waitid WNOWAIT zombie statm",
        sys(SYS_WAITID, [P_PID, child as u64, siginfo.as_mut_ptr() as u64, WEXITED | WNOWAIT, 0, 0]),
        0,
    )?;
    let mut zpath = [0u8; 40];
    let zptr = proc_path(&mut zpath, b"/proc/", child as u32, b"/statm\0");
    let zlen = zpath.iter().position(|&c| c == 0).unwrap() + 1;
    let _ = zptr;
    let zstatm = read_statm(&zpath[..zlen])?;
    wait_child(child)?;
    ensure("zombie statm all zeros", zstatm == [0; 7], zstatm[0] as i64)
}

fn check_groups() -> R {
    eq("initial getgroups(0)", sys(SYS_GETGROUPS, [0, 0, 0, 0, 0, 0]), 0)?;
    let gids: [u32; 3] = [42, 7, 100];
    eq("setgroups", sys(SYS_SETGROUPS, [3, gids.as_ptr() as u64, 0, 0, 0, 0]), 0)?;
    eq("getgroups(0)==3", sys(SYS_GETGROUPS, [0, 0, 0, 0, 0, 0]), 3)?;
    let mut out = [0u32; 4];
    eq("getgroups too small", sys(SYS_GETGROUPS, [2, out.as_mut_ptr() as u64, 0, 0, 0, 0]), EINVAL)?;
    eq("getgroups(4)", sys(SYS_GETGROUPS, [4, out.as_mut_ptr() as u64, 0, 0, 0, 0]), 3)?;
    ensure("groups sorted", out[..3] == [7, 42, 100], i64::from(out[0]))?;
    let invalid = [u32::MAX];
    eq("setgroups -1 gid EINVAL", sys(SYS_SETGROUPS, [1, invalid.as_ptr() as u64, 0, 0, 0, 0]), EINVAL)?;
    eq("setgroups negative EINVAL", sys(SYS_SETGROUPS, [(-1i32) as u32 as u64, 0, 0, 0, 0, 0]), EINVAL)?;

    // Fork inherits groups.
    let child = ok("fork groups", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        let mut cg = [0u32; 4];
        let n = sys(SYS_GETGROUPS, [4, cg.as_mut_ptr() as u64, 0, 0, 0, 0]);
        if n != 3 || cg[..3] != [7, 42, 100] {
            exit_group(1);
        }
        exit_group(0);
    }
    wait_child(child)?;
    eq("setgroups clear", sys(SYS_SETGROUPS, [0, 0, 0, 0, 0, 0]), 0)?;
    eq("getgroups cleared", sys(SYS_GETGROUPS, [0, 0, 0, 0, 0, 0]), 0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn main(argc: c_int, argv: *const *const u8) -> c_int {
    // SAFETY: the C runtime passes `argc` NUL-terminated strings in `argv`.
    let (args, n) = unsafe { common::args(argc, argv) };
    if n < 2 {
        say!("{USAGE}");
        return common::USAGE_EXIT;
    }
    match args[1] {
        b"small-syscalls" => run_checks(&[
            ("sendfile-pipe", &check_sendfile_pipe),
            ("sendfile-unix", &check_sendfile_unix),
            ("copy-file-range", &check_copy_file_range),
            ("getresuid-getresgid", &check_getresuid_getresgid),
            ("madvise-free", &check_madvise_free),
            ("cputime-clocks", &check_cputime_clocks),
            ("membarrier-register", &check_membarrier_register),
            ("capget-capset", &check_capget_capset),
            ("proc-id-map-ns", &check_proc_id_map_and_ns),
        ]),
        b"b3-rlimit" => run_checks(&[
            ("rlimit-get-set-prlimit", &check_rlimit_get_set_prlimit),
            ("rlimit-as", &check_rlimit_as),
            ("rlimit-data", &check_rlimit_data),
            ("rlimit-fsize", &check_rlimit_fsize),
            ("proc-statm", &check_proc_statm),
            ("groups", &check_groups),
        ]),
        _ => {
            say!("{USAGE}");
            common::USAGE_EXIT
        }
    }
}
