//! The ktests of `mmap` of descriptors, `msync` and `/proc/<pid>/maps`'
//! file columns, each run as a process (`in_test_process`), on `/tmp`
//! (tmpfs, device 0:2) and on fresh ext4 volumes
//! (`vfs::page_cache::ktest_files`, not mounted: their files get a
//! descriptor through `fd::ktest_install`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use lumen_vfs::{OpenFlags, VfsInode};
use lumen_vm::PAGE_SIZE;

use super::super::at::Fd;
use super::super::fd::{KtestTmpFile, ktest_failed_at, ktest_install, ktest_open, ktest_unlink, sys_close};
use super::super::neg_errno;
use super::{sys_madvise, sys_mmap, sys_mprotect, sys_msync, sys_munmap};
use crate::linux::process::{KTEST_USER_LEN, KTEST_USER_VA, in_test_process};
use crate::linux::{errno, general};
use crate::user::{copy_from_user, copy_to_user};
use crate::vfs::ktest_maps_line as named;
use crate::vfs::page_cache::ktest_files::{self, Ext4Volume, file, read};
use crate::{kassert, kassert_eq};

const P: u64 = PAGE_SIZE;
const READ: u64 = general::PROT_READ as u64;
const RW: u64 = (general::PROT_READ | general::PROT_WRITE) as u64;
const SHARED: u64 = general::MAP_SHARED as u64;
const PRIVATE: u64 = general::MAP_PRIVATE as u64;
const FIXED: u64 = general::MAP_FIXED as u64;
const NOREPLACE: u64 = general::MAP_FIXED_NOREPLACE as u64;
const MS_SYNC: i32 = general::MS_SYNC as i32;
const MS_ASYNC: i32 = general::MS_ASYNC as i32;
const MS_INVALIDATE: i32 = general::MS_INVALIDATE as i32;

type Inode = Arc<dyn VfsInode>;

/// `-errno` as a syscall returns it.
fn e(n: u32) -> u64 {
    neg_errno(n)
}

/// A descriptor as `mmap`'s `fd` register holds it.
fn raw(fd: Fd) -> u64 {
    fd.raw() as u32 as u64
}

/// `mmap(addr, len, prot, flags, fd, off)`'s return as an address, or why not.
fn map_at(addr: u64, len: u64, prot: u64, flags: u64, fd: Fd, off: u64) -> Result<u64, &'static str> {
    let va = sys_mmap(addr, len, prot, flags, raw(fd), off);
    if va > u64::MAX - 4095 {
        crate::ktest::diag(format_args!("mmap gave -{}", va.wrapping_neg()));
        return Err("mmap failed");
    }
    Ok(va)
}

/// [`map_at`] wherever the kernel places it.
fn map(len: u64, prot: u64, flags: u64, fd: Fd, off: u64) -> Result<u64, &'static str> {
    map_at(0, len, prot, flags, fd, off)
}

/// The inode descriptor `fd` has open.
fn inode_of(fd: Fd) -> Result<Inode, &'static str> {
    Ok(Arc::clone(fd.file().map_err(|_| "fd")?.inode()))
}

/// Two pages of `ktest_files::pattern` (no zero byte).
fn pattern(seed: u8) -> Vec<u8> {
    ktest_files::pattern(2 * P as usize, seed)
}

/// The current process's `/proc/self/maps`, read through the VFS.
fn maps() -> Result<String, &'static str> {
    let maps = crate::vfs::resolve_path_from_root("/proc/self/maps").map_err(|_| "resolve maps")?;
    String::from_utf8(read(&maps, 0, 64 * 1024)?).map_err(|_| "maps not UTF-8")
}

/// The line of `maps` for the mapping at `va`.
fn line(maps: &str, va: u64) -> Result<&str, &'static str> {
    let start = format!("{va:08x}-");
    maps.lines().find(|l| l.starts_with(&start)).ok_or("no maps line at the mapping")
}

/// The bytes of `name` in the root of a read-only mount of what `vol`'s
/// disk holds now (device `0:minor`), `len` of them.
fn on_disk(vol: &Ext4Volume, minor: u32, name: &str, len: usize) -> Result<Vec<u8>, &'static str> {
    let root = vol.mount_device_copy_ro(minor)?;
    read(&root.lookup(name.as_bytes()).map_err(|_| "lookup on the disk")?, 0, len)
}

crate::ktest!(
    fn mem_mmap_shared_fd_stores_reach_the_disk_through_msync() {
        // `MAP_SHARED` of a descriptor open for reading and writing: stores
        // through the mapping are what the VFS's read path reads, and
        // `msync(MS_SYNC)` writes them to the disk itself (read back from
        // the device's bytes, not through the block cache), where after
        // `MS_ASYNC` and `MS_INVALIDATE` it still holds the old bytes. The
        // third page is a hole (no block on the disk until the writeback
        // allocates one); a second file is mapped right after the first,
        // and one range over both, starting a page below them, writes both
        // back and is `ENOMEM` for that page.
        let vol = Arc::new(Ext4Volume::new(230)?);
        let mut original = pattern(3);
        let f = file(&vol.root, "shared.bin", &original)?;
        f.truncate(3 * P).map_err(|_| "truncate")?;
        let g = file(&vol.root, "other.bin", &pattern(4)[..P as usize])?;
        f.sync(false).and_then(|()| g.sync(false)).map_err(|_| "sync")?;
        original.resize(3 * P as usize, 0);
        let mut expected = original.clone();
        expected[10..24].copy_from_slice(b"through-memory");
        expected[P as usize + 7..P as usize + 18].copy_from_slice(b"second-page");
        expected[2 * P as usize + 1..2 * P as usize + 12].copy_from_slice(b"in-the-hole");
        let mut other = pattern(4)[..P as usize].to_vec();
        other[..5].copy_from_slice(b"other");
        let (vol2, f2, g2) = (Arc::clone(&vol), Arc::clone(&f), Arc::clone(&g));
        in_test_process(move |_| {
            let fd = ktest_install(&f2, b"/ext4/shared.bin", OpenFlags::O_RDWR)?;
            let gd = ktest_install(&g2, b"/ext4/other.bin", OpenFlags::O_RDWR)?;
            // Four pages: three of the file, one of the other right after.
            let at = sys_mmap(0, 4 * P, 0, PRIVATE | general::MAP_ANONYMOUS as u64, 0, 0);
            kassert_eq!(map_at(at, 3 * P, RW, SHARED | FIXED, fd, 0)?, at);
            kassert_eq!(map_at(at + 3 * P, P, RW, SHARED | FIXED, gd, 0)?, at + 3 * P);
            copy_to_user(at + 10, b"through-memory").map_err(|_| "store")?;
            copy_to_user(at + P + 7, b"second-page").map_err(|_| "store 2")?;
            copy_to_user(at + 2 * P + 1, b"in-the-hole").map_err(|_| "store 3")?;
            copy_to_user(at + 3 * P, b"other").map_err(|_| "store 4")?;
            kassert!(read(&f2, 0, 3 * P as usize)? == expected);
            kassert_eq!(sys_msync(at, 4 * P, MS_ASYNC), 0);
            kassert_eq!(sys_msync(at, 4 * P, MS_INVALIDATE), 0);
            kassert!(on_disk(&vol2, 231, "shared.bin", 3 * P as usize)? == original);
            kassert_eq!(sys_msync(at - P, 5 * P, MS_SYNC | MS_INVALIDATE), e(errno::ENOMEM));
            kassert!(on_disk(&vol2, 232, "shared.bin", 3 * P as usize)? == expected);
            kassert!(on_disk(&vol2, 233, "other.bin", P as usize)? == other);
            kassert_eq!(sys_munmap(at, 4 * P), 0);
            Ok::<(), &'static str>(())
        })??;

        // On `/tmp` (tmpfs: nothing to write back; `msync` is still 0), from
        // a file offset of one page.
        in_test_process(|_| {
            let tmp = KtestTmpFile::new(b"/tmp/mem-ktest-shared", &pattern(9))?;
            let va = map(P, RW, SHARED, tmp.fd(), P)?;
            copy_to_user(va, b"tmpfs-store").map_err(|_| "store")?;
            kassert_eq!(sys_msync(va, P, MS_SYNC), 0);
            kassert_eq!(read(tmp.inode(), P, 11)?, b"tmpfs-store");
            kassert_eq!(sys_munmap(va, P), 0);
            Ok::<(), &'static str>(())
        })?
    }
);

crate::ktest!(
    fn mem_msync_returns_a_writeback_error_before_enomem() {
        // With the disk's writes failing, `msync(MS_SYNC)` over a mapping
        // and a hole below it returns the writeback's `EIO`, not `ENOMEM`.
        // The failed write made the volume read-only (`errors=remount-ro`,
        // #349): with the disk's writes working again, `msync` still writes
        // nothing (`EIO`) and the disk keeps its old bytes, and no new
        // mapping of the file can write it.
        let vol = Arc::new(Ext4Volume::new(236)?);
        let f = file(&vol.root, "failing.bin", &pattern(6)[..P as usize])?;
        f.sync(false).map_err(|_| "sync")?;
        let expected = pattern(6)[..P as usize].to_vec();
        let (vol2, f2) = (Arc::clone(&vol), Arc::clone(&f));
        let (failed, retried) = in_test_process(move |_| {
            let fd = ktest_install(&f2, b"/ext4/failing.bin", OpenFlags::O_RDWR)?;
            let va = map(P, RW, SHARED, fd, 0)?;
            copy_to_user(va + 20, b"retried!").map_err(|_| "store")?;
            vol2.fail_writes(true);
            let failed = sys_msync(va - P, 2 * P, MS_SYNC);
            vol2.fail_writes(false);
            let retried = sys_msync(va, P, MS_SYNC);
            // On the read-only volume, through the same `O_RDWR` descriptor:
            // a new shared writable mapping is `EROFS`; a shared read-only
            // one maps but `mprotect` can't make it writable (`EACCES`, no
            // `VM_MAYWRITE`); a private one is writable as ever.
            kassert_eq!(sys_mmap(0, P, RW, SHARED, raw(fd), 0), e(errno::EROFS));
            let shared_ro = map(P, READ, SHARED, fd, 0)?;
            kassert_eq!(sys_mprotect(shared_ro, P, RW), e(errno::EACCES));
            kassert_eq!(sys_munmap(shared_ro, P), 0);
            let private = map(P, RW, PRIVATE, fd, 0)?;
            copy_to_user(private, b"private").map_err(|_| "private store")?;
            kassert_eq!(sys_munmap(private, P), 0);
            // Nor does `mprotect` refuse write access to a private one.
            let private_ro = map(P, READ, PRIVATE, fd, 0)?;
            kassert_eq!(sys_mprotect(private_ro, P, RW), 0);
            copy_to_user(private_ro, b"private").map_err(|_| "private store after mprotect")?;
            kassert_eq!(sys_munmap(private_ro, P), 0);
            kassert_eq!(sys_munmap(va, P), 0);
            Ok::<_, &'static str>((failed, retried))
        })??;
        kassert_eq!(failed, e(errno::EIO));
        kassert_eq!(retried, e(errno::EIO));
        kassert!(on_disk(&vol, 237, "failing.bin", P as usize)? == expected);
        Ok(())
    }
);

crate::ktest!(
    fn mem_msync_writes_nothing_back_for_a_shared_mapping_made_read_only() {
        // A `MAP_SHARED` mapping through a descriptor open only for reading
        // can't store to the file (Linux clears its `VM_SHARED`), so
        // `msync(MS_SYNC)` writes nothing back for it: another writer's
        // dirty page in the file, which a writeback would fail on here (the
        // disk's writes failing), doesn't fail this `msync`.
        let vol = Arc::new(Ext4Volume::new(238)?);
        let f = file(&vol.root, "read-only.bin", &pattern(4)[..P as usize])?;
        f.sync(false).map_err(|_| "sync")?;
        let (vol2, f2) = (Arc::clone(&vol), Arc::clone(&f));
        let synced = in_test_process(move |_| {
            let fd = ktest_install(&f2, b"/ext4/read-only.bin", OpenFlags::O_RDONLY)?;
            let va = map(P, READ, SHARED, fd, 0)?;
            f2.write_at(5, b"another writer").map_err(|_| "write")?;
            vol2.fail_writes(true);
            let synced = sys_msync(va, P, MS_SYNC);
            vol2.fail_writes(false);
            kassert_eq!(sys_munmap(va, P), 0);
            Ok::<_, &'static str>(synced)
        })??;
        kassert_eq!(synced, 0);
        Ok(())
    }
);

crate::ktest!(
    fn mem_mmap_private_fd_copies_on_write_and_leaves_the_file_alone() {
        // `MAP_PRIVATE` of a descriptor open only for reading may still be
        // written: the store lands in a private copy, the file keeps its
        // bytes (an `msync(MS_SYNC)` of the range writes nothing either,
        // to the cache or the disk), and a shared mapping of the same page
        // doesn't see it.
        let vol = Ext4Volume::new(234)?;
        let original = pattern(5);
        let f = file(&vol.root, "private.bin", &original)?;
        let mapped = Arc::clone(&f);
        let copy = original.clone();
        in_test_process(move |_| {
            let fd = ktest_install(&mapped, b"/ext4/private.bin", OpenFlags::O_RDONLY)?;
            let va = map(2 * P, RW, PRIVATE, fd, 0)?;
            let shared = map(P, READ, SHARED, fd, 0)?;
            copy_to_user(va + 3, b"private").map_err(|_| "store")?;
            let mut seen = [0u8; 7];
            copy_from_user(&mut seen, va + 3).map_err(|_| "load")?;
            kassert_eq!(&seen, b"private");
            kassert_eq!(sys_msync(va, 2 * P, MS_SYNC), 0);
            kassert_eq!(read(&mapped, 0, copy.len())?, copy);
            copy_from_user(&mut seen, shared + 3).map_err(|_| "load shared")?;
            kassert_eq!(&seen[..], &copy[3..10]);
            kassert_eq!(sys_munmap(va, 2 * P), 0);
            kassert_eq!(sys_munmap(shared, P), 0);
            Ok::<(), &'static str>(())
        })??;
        f.sync(false).map_err(|_| "sync")?;
        kassert!(on_disk(&vol, 235, "private.bin", original.len())? == original);
        Ok(())
    }
);

crate::ktest!(
    fn mem_open_trunc_unmaps_the_callers_pages() {
        // `open(O_TRUNC)` of a file the caller maps, shared and private,
        // both faulted in (the private one copied on write): the truncate
        // drops the cache's pages, and the open unmaps the caller's, so a
        // later touch is a bus error (`EFAULT` for a kernel copy), not the
        // old bytes or a store to a page the file no longer has. A reopen
        // without `O_TRUNC` first unmaps nothing: the private copy keeps
        // its bytes and the shared page still reads the file.
        in_test_process(|_| {
            let tmp = KtestTmpFile::new(b"/tmp/mem-ktest-trunc", &pattern(8))?;
            let (path, fd) = (tmp.path(), tmp.fd());
            let shared = map(2 * P, RW, SHARED, fd, 0)?;
            let private = map(2 * P, RW, PRIVATE, fd, 0)?;
            let mut seen = [0u8; 4];
            copy_from_user(&mut seen, shared + P).map_err(|_| "fault in")?;
            copy_to_user(private + 8, b"copy").map_err(|_| "copy on write")?;
            let _reopened = ktest_open(3, path, OpenFlags::O_RDWR)?;
            copy_from_user(&mut seen, private + 8).map_err(|_| "the private page is gone")?;
            kassert_eq!(&seen, b"copy");
            copy_from_user(&mut seen, shared + P).map_err(|_| "the shared page is gone")?;
            kassert_eq!(&seen[..], &pattern(8)[P as usize..P as usize + 4]);
            let again = ktest_open(3, path, OpenFlags::O_RDWR | OpenFlags::O_TRUNC)?;
            kassert!(copy_from_user(&mut seen, shared + P).is_err());
            kassert!(copy_to_user(shared, b"lost").is_err());
            kassert!(copy_from_user(&mut seen, private + 8).is_err());
            kassert_eq!(inode_of(again)?.stat().map(|m| m.size), Ok(0));
            kassert_eq!(sys_munmap(shared, 2 * P), 0);
            kassert_eq!(sys_munmap(private, 2 * P), 0);
            Ok::<(), &'static str>(())
        })?
    }
);

crate::ktest!(
    fn mem_open_path_with_o_trunc_leaves_the_file_and_its_mappings_alone() {
        // `open(O_PATH | O_TRUNC)` doesn't truncate (`O_PATH` opens no
        // file for I/O), so it unmaps nothing: a private copy-on-write page
        // keeps its bytes, a shared page stays mapped, and the file its size.
        in_test_process(|_| {
            let tmp = KtestTmpFile::new(b"/tmp/mem-ktest-path-trunc", &pattern(9))?;
            let (path, fd, inode) = (tmp.path(), tmp.fd(), tmp.inode());
            let private = map(2 * P, RW, PRIVATE, fd, 0)?;
            let shared = map(2 * P, READ, SHARED, fd, 0)?;
            copy_to_user(private + 8, b"private!").map_err(|_| "copy on write")?;
            let mut seen = [0u8; 8];
            copy_from_user(&mut seen, shared + P).map_err(|_| "fault in")?;
            let _path_fd = ktest_open(3, path, OpenFlags::O_PATH | OpenFlags::O_TRUNC)?;
            kassert_eq!(inode.stat().map(|m| m.size), Ok(2 * P));
            copy_from_user(&mut seen, private + 8).map_err(|_| "the private page is gone")?;
            kassert_eq!(&seen, b"private!");
            copy_from_user(&mut seen, shared + P).map_err(|_| "the shared page is gone")?;
            kassert_eq!(&seen[..], &pattern(9)[P as usize..P as usize + 8]);
            kassert_eq!(sys_munmap(private, 2 * P), 0);
            kassert_eq!(sys_munmap(shared, 2 * P), 0);
            Ok::<(), &'static str>(())
        })?
    }
);

crate::ktest!(
    fn mem_mmap_fd_outlives_close_and_unlink() {
        // The mapping holds the file open: with its descriptor closed and its
        // name unlinked, stores and loads through it still reach the file,
        // `/proc/self/maps` shows its path ` (deleted)`, and `munmap` gives
        // the last reference back.
        in_test_process(|_| {
            let tmp = KtestTmpFile::new(b"/tmp/mem-ktest-gone", &pattern(7))?;
            let (path, fd, inode) = (tmp.path(), tmp.fd(), Arc::clone(tmp.inode()));
            let va = map(P, RW, SHARED, fd, 0)?;
            kassert_eq!(sys_close(fd), 0);
            kassert_eq!(inode.open_count(), 1); // the mapping's
            ktest_unlink(path).map_err(|e| ktest_failed_at("unlink", path, e))?;
            kassert!(crate::vfs::resolve_path_from_root("/tmp/mem-ktest-gone").is_err());
            copy_to_user(va + 100, b"after-unlink").map_err(|_| "store")?;
            let mut seen = [0u8; 12];
            copy_from_user(&mut seen, va + 100).map_err(|_| "load")?;
            kassert_eq!(&seen, b"after-unlink");
            kassert_eq!(read(&inode, 100, 12)?, b"after-unlink");
            let maps = maps()?;
            kassert!(line(&maps, va)?.ends_with(" /tmp/mem-ktest-gone (deleted)"));
            kassert_eq!(sys_munmap(va, P), 0);
            drop(tmp);
            kassert_eq!(inode.open_count(), 0);
            Ok::<(), &'static str>(())
        })?
    }
);

crate::ktest!(
    fn mem_mmap_fd_refuses_with_linuxs_errnos() {
        in_test_process(|_| {
            let tmp = KtestTmpFile::new(b"/tmp/mem-ktest-errnos", &pattern(1))?;
            let (path, rw) = (tmp.path(), tmp.fd());
            let ro = ktest_open(3, path, OpenFlags::O_RDONLY)?;
            let wo = ktest_open(3, path, OpenFlags::O_WRONLY)?;
            // EBADF: not open, or O_PATH.
            kassert_eq!(sys_mmap(0, P, READ, PRIVATE, 99, 0), e(errno::EBADF));
            let opath = ktest_open(3, path, OpenFlags::O_PATH)?;
            kassert_eq!(sys_mmap(0, P, READ, PRIVATE, raw(opath), 0), e(errno::EBADF));
            // EINVAL: an offset not page-aligned (before the descriptor is
            // looked at), no length, MAP_HUGETLB, a map type other than
            // shared or private.
            kassert_eq!(sys_mmap(0, P, READ, PRIVATE, 99, 0x123), e(errno::EINVAL));
            kassert_eq!(sys_mmap(0, 0, READ, PRIVATE, raw(ro), 0), e(errno::EINVAL));
            kassert_eq!(sys_mmap(0, P, READ, PRIVATE | general::MAP_HUGETLB as u64, raw(ro), 0), e(errno::EINVAL));
            kassert_eq!(sys_mmap(0, P, READ, 0, raw(ro), 0), e(errno::EINVAL));
            kassert_eq!(sys_mmap(0, P, READ, 0xf, raw(ro), 0), e(errno::EINVAL));
            // ENOMEM: a length whose page rounding overflows; EOVERFLOW: an
            // end in the file past i64::MAX (and past 2^64).
            kassert_eq!(sys_mmap(0, u64::MAX, READ, PRIVATE, raw(ro), 0), e(errno::ENOMEM));
            kassert_eq!(sys_mmap(0, 2 * P, READ, PRIVATE, raw(ro), !0xfff_u64), e(errno::EOVERFLOW));
            kassert_eq!(sys_mmap(0, P, READ, PRIVATE, raw(ro), 1 << 63), e(errno::EOVERFLOW));
            kassert_eq!(sys_mmap(0, 2 * P, READ, PRIVATE, raw(ro), (1 << 63) - P), e(errno::EOVERFLOW));
            // MAP_SHARED_VALIDATE refuses flags it doesn't know, MAP_SYNC
            // and MAP_FIXED_NOREPLACE (outside Linux's LEGACY_MAP_MASK);
            // MAP_SHARED ignores them.
            let validate = general::MAP_SHARED_VALIDATE as u64;
            let unknown = 0x20_0000;
            kassert_eq!(sys_mmap(0, P, READ, validate | unknown, raw(ro), 0), e(errno::EOPNOTSUPP));
            kassert_eq!(sys_mmap(0, P, READ, validate | general::MAP_SYNC as u64, raw(ro), 0), e(errno::EOPNOTSUPP));
            kassert_eq!(sys_mmap(0x7000_0000_0000, P, READ, validate | NOREPLACE, raw(ro), 0), e(errno::EOPNOTSUPP));
            let ignored = map(P, READ, SHARED | unknown | general::MAP_SYNC as u64, ro, 0)?;
            kassert_eq!(sys_munmap(ignored, P), 0);
            let validated = map(P, READ, validate | general::MAP_POPULATE as u64, ro, 0)?;
            kassert_eq!(sys_munmap(validated, P), 0);
            // EACCES: a descriptor not open for reading, and a shared
            // writable mapping of one not open for writing; `mprotect`
            // then can't add PROT_WRITE to a shared read-only one. A
            // private one can be written whatever the descriptor.
            kassert_eq!(sys_mmap(0, P, READ, PRIVATE, raw(wo), 0), e(errno::EACCES));
            kassert_eq!(sys_mmap(0, P, RW, SHARED, raw(wo), 0), e(errno::EACCES));
            kassert_eq!(sys_mmap(0, P, RW, SHARED, raw(ro), 0), e(errno::EACCES));
            kassert_eq!(sys_mmap(0, P, RW, validate, raw(ro), 0), e(errno::EACCES));
            let shared_ro = map(P, READ, SHARED, ro, 0)?;
            kassert_eq!(sys_mprotect(shared_ro, P, RW), e(errno::EACCES));
            kassert_eq!(sys_munmap(shared_ro, P), 0);
            let shared_rw = map(P, READ, SHARED, rw, 0)?;
            kassert_eq!(sys_mprotect(shared_rw, P, RW), 0);
            kassert_eq!(sys_munmap(shared_rw, P), 0);
            let private = map(P, RW, PRIVATE, ro, 0)?;
            kassert_eq!(sys_munmap(private, P), 0);
            // ENODEV: a directory, the console (fd 0), /dev/null.
            let dir = ktest_open(3, b"/tmp", OpenFlags::O_RDONLY)?;
            kassert_eq!(sys_mmap(0, P, READ, PRIVATE, raw(dir), 0), e(errno::ENODEV));
            // ... after the access checks, as Linux's order has them.
            kassert_eq!(sys_mmap(0, P, RW, SHARED, raw(dir), 0), e(errno::EACCES));
            kassert_eq!(sys_mmap(0, P, READ, PRIVATE, 0, 0), e(errno::ENODEV));
            let null = ktest_open(3, b"/dev/null", OpenFlags::O_RDWR)?;
            kassert_eq!(sys_mmap(0, P, READ, SHARED, raw(null), 0), e(errno::ENODEV));
            // MAP_GROWSDOWN on a file: EINVAL (Linux's `vma_flags_can_grow`).
            kassert_eq!(sys_mmap(0, P, READ, PRIVATE | general::MAP_GROWSDOWN as u64, raw(ro), 0), e(errno::EINVAL));
            // Placement as the anonymous path's: MAP_FIXED_NOREPLACE over a
            // mapping is EEXIST, MAP_FIXED and a free MAP_FIXED_NOREPLACE
            // take the address.
            kassert_eq!(sys_mmap(KTEST_USER_VA, P, READ, PRIVATE | NOREPLACE, raw(ro), 0), e(errno::EEXIST));
            let fixed_at = 0x7000_0000_0000;
            kassert_eq!(sys_mmap(fixed_at, P, READ, PRIVATE | FIXED, raw(ro), P), fixed_at);
            kassert_eq!(sys_mmap(fixed_at + P, P, READ, PRIVATE | NOREPLACE, raw(ro), 0), fixed_at + P);
            kassert_eq!(sys_munmap(fixed_at, 2 * P), 0);
            // The anonymous path is as it was: `fd` and `off` ignored.
            let va = sys_mmap(0, P, RW, PRIVATE | general::MAP_ANONYMOUS as u64, 99, 0x123);
            kassert!(va < u64::MAX - 4095);
            kassert_eq!(sys_munmap(va, P), 0);
            Ok::<(), &'static str>(())
        })?
    }
);

crate::ktest!(
    fn mem_mmap_dev_zero_is_anonymous_memory() {
        // `/dev/zero` maps zero-filled anonymous memory, private or shared,
        // writable through a read-only descriptor when private, placed as
        // asked, at an offset past i64::MAX (below 2^64, as a device's may
        // be); its maps line names no file.
        in_test_process(|_| {
            let zero = ktest_open(3, b"/dev/zero", OpenFlags::O_RDONLY)?;
            let va = map(2 * P, RW, PRIVATE, zero, 0)?;
            let mut seen = [0xffu8; 16];
            copy_from_user(&mut seen, va + P).map_err(|_| "load")?;
            kassert_eq!(seen, [0u8; 16]);
            copy_to_user(va, b"zero-page").map_err(|_| "store")?;
            let maps = maps()?;
            kassert!(line(&maps, va)?.ends_with(" rw-p 00000000 00:00 0"));
            kassert_eq!(sys_munmap(va, 2 * P), 0);
            // Placement: over the test's own memory, MAP_FIXED_NOREPLACE is
            // EEXIST; MAP_FIXED takes the address it is given.
            kassert_eq!(sys_mmap(KTEST_USER_VA, P, RW, PRIVATE | NOREPLACE, raw(zero), 0), e(errno::EEXIST));
            let at = 0x7000_0000_0000;
            kassert_eq!(sys_mmap(at, P, RW, PRIVATE | FIXED, raw(zero), 0), at);
            kassert_eq!(sys_munmap(at, P), 0);
            // A device's offset may pass i64::MAX (not 2^64).
            let high = map(P, READ, PRIVATE, zero, 1 << 63)?;
            kassert_eq!(sys_munmap(high, P), 0);
            // Shared and writable needs the descriptor open for writing.
            kassert_eq!(sys_mmap(0, P, RW, SHARED, raw(zero), 0), e(errno::EACCES));
            let zero_rw = ktest_open(3, b"/dev/zero", OpenFlags::O_RDWR)?;
            let shared = map(P, RW, SHARED, zero_rw, 0)?;
            copy_to_user(shared, b"shared-zero").map_err(|_| "store shared")?;
            let parent = crate::sched::current_address_space().ok_or("current space")?;
            let child = parent.fork_copy().map_err(|_| "fork dev zero")?;
            let parent_leaf = crate::mm::user_vm::file_vm_leaf(&parent, shared).ok_or("parent zero leaf")?;
            let child_leaf = crate::mm::user_vm::file_vm_leaf(&child, shared).ok_or("child zero leaf")?;
            kassert_eq!(child_leaf.phys, parent_leaf.phys);
            kassert!(parent_leaf.writable && child_leaf.writable);
            kassert!(!parent_leaf.shared && !child_leaf.shared);
            // The shared object holds one reference, alongside both leaves.
            kassert_eq!(crate::mm::frame::user_count(child_leaf.phys), 3);
            kassert!(line(&parent.format_maps_text(), shared)?.ends_with(" rw-s 00000000 00:00 0"));
            drop(child);
            // Child exit leaves the shared object's reference and the parent leaf.
            kassert_eq!(crate::mm::frame::user_count(parent_leaf.phys), 2);
            kassert_eq!(sys_munmap(shared, P), 0);
            kassert_eq!(crate::mm::frame::user_count(parent_leaf.phys), 0);
            kassert!(!crate::mm::frame::is_allocated(parent_leaf.phys));
            Ok::<(), &'static str>(())
        })?
    }
);

crate::ktest!(
    fn mem_msync_checks_its_arguments_and_the_range() {
        in_test_process(|_| {
            let (at, len) = (KTEST_USER_VA, KTEST_USER_LEN);
            let unmapped = 0x7100_0000_0000;
            // EINVAL: an unknown flag, an address not page-aligned, MS_ASYNC with MS_SYNC.
            kassert_eq!(sys_msync(at, len, 8), e(errno::EINVAL));
            kassert_eq!(sys_msync(at + 1, len, MS_SYNC), e(errno::EINVAL));
            kassert_eq!(sys_msync(at, len, MS_ASYNC | MS_SYNC), e(errno::EINVAL));
            // ENOMEM: an end past 2^64; then a range wholly or partly unmapped.
            kassert_eq!(sys_msync(!0xfff_u64, 2 * P, MS_SYNC), e(errno::ENOMEM));
            kassert_eq!(sys_msync(unmapped, P, MS_SYNC), e(errno::ENOMEM));
            kassert_eq!(sys_msync(at, len + P, MS_SYNC), e(errno::ENOMEM));
            kassert_eq!(sys_msync(at - P, 2 * P, MS_ASYNC), e(errno::ENOMEM));
            // An empty range is 0, mapped or not; an anonymous one is 0,
            // its length rounded up to a page.
            kassert_eq!(sys_msync(unmapped, 0, MS_SYNC), 0);
            kassert_eq!(sys_msync(unmapped, u64::MAX, MS_SYNC), 0); // rounds to 0, as Linux's
            kassert_eq!(sys_msync(at, len - 100, MS_SYNC), 0);
            kassert_eq!(sys_msync(at, len, MS_ASYNC), 0);
            kassert_eq!(sys_msync(at, len, 0), 0);
            Ok::<(), &'static str>(())
        })?
    }
);

crate::ktest!(
    fn mem_dispatch_takes_mmap_and_msync_registers_in_order() {
        // Through `dispatch`, each argument in its own register (garbage
        // above an `int`'s 32 bits where Linux reads one), so an arm
        // passing them out of order, or not dispatching them, can't pass:
        // `mmap(addr, len, prot, flags, fd, off)` from rdi, rsi, rdx, r10,
        // r8, r9 places the file's second page where asked; `msync(addr,
        // len, flags)` from rdi, rsi, rdx writes it back (swapped, the
        // flags would be an unaligned address or the address an unknown
        // flag: `EINVAL`).
        use crate::arch::syscall::SyscallFrame;
        in_test_process(|_| {
            let call = |nr: u32, args: [u64; 6]| {
                let [rdi, rsi, rdx, r10, r8, r9] = args;
                let mut frame =
                    SyscallFrame { rax: u64::from(nr), rdi, rsi, rdx, r10, r8, r9, ..SyscallFrame::default() };
                let _ = super::super::dispatch(&mut frame);
                frame.rax
            };
            let high = 0xdead_beef_0000_0000u64;
            let tmp = KtestTmpFile::new(b"/tmp/mem-ktest-dispatch", &pattern(2))?;
            let (fd, inode) = (tmp.fd(), tmp.inode());
            let at = 0x7000_0000_0000;
            kassert_eq!(call(general::__NR_mmap, [at, P, RW, SHARED | FIXED, high | raw(fd), P]), at);
            let mut seen = [0u8; 8];
            copy_from_user(&mut seen, at).map_err(|_| "load")?;
            kassert_eq!(&seen[..], &pattern(2)[P as usize..P as usize + 8]);
            copy_to_user(at, b"syscall!").map_err(|_| "store")?;
            kassert_eq!(call(general::__NR_msync, [at, P, high | u64::from(general::MS_SYNC), 0, 0, 0]), 0);
            kassert_eq!(read(inode, P, 8)?, b"syscall!");
            kassert_eq!(call(general::__NR_msync, [at, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_msync, [at + 1, P, 0, 0, 0, 0]), e(errno::EINVAL));
            kassert_eq!(call(general::__NR_munmap, [at, P, 0, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_msync, [at, P, u64::from(general::MS_SYNC), 0, 0, 0]), e(errno::ENOMEM));
            Ok::<(), &'static str>(())
        })?
    }
);

crate::ktest!(
    fn mem_proc_maps_names_mapped_files_and_the_executable() {
        // A file mapping's line shows the file's device (major:minor, hex),
        // inode number and path after 73 characters; an executable loaded
        // from a file names its segments' lines after it, at their file
        // offsets, its `.bss` past the file's bytes anonymous.
        in_test_process(|_| {
            let tmp = KtestTmpFile::new(b"/tmp/mem-ktest-maps", &pattern(2))?;
            let ino = tmp.inode().stat().map_err(|_| "stat")?.ino;
            let va = map(P, RW, SHARED, tmp.fd(), P)?;
            let maps = maps()?;
            let line = line(&maps, va)?;
            let fields = format!("{va:08x}-{:08x} rw-s 00001000 00:02 {ino}", va + P);
            kassert_eq!(format!("{line}\n"), named(&fields, "/tmp/mem-ktest-maps"));
            kassert_eq!(line.find('/'), Some(73));
            kassert_eq!(sys_munmap(va, P), 0);
            Ok::<(), &'static str>(())
        })??;

        // `build_relro_test_elf`'s text at 0x401000 (file offset 0x1000),
        // its rodata and data sharing page 0x402000 (file offset 0x2000),
        // and a .bss page at 0x403000. Anonymous memory mapped over the text
        // (`MAP_FIXED`) isn't named after the file; the data page beside it
        // still is, until it is unmapped: memory mapped there again
        // (`MAP_FIXED_NOREPLACE`, replacing nothing) isn't named either.
        let relro = load_and_list("mem-ktest-exe", &crate::mm::user_vm::build_relro_test_elf(), |space| {
            let anon = u64::from(general::MAP_ANONYMOUS | general::MAP_PRIVATE | general::MAP_FIXED);
            let replaced =
                space.mmap_anon(0x40_1000, P, lumen_vm::Prot::READ, anon, crate::mm::user_vm::MapLock::UNLIMITED);
            let after = space.format_maps_text();
            let noreplace = u64::from(general::MAP_ANONYMOUS | general::MAP_PRIVATE | general::MAP_FIXED_NOREPLACE);
            let unmapped = space.munmap(0x40_2000, P);
            // Read and exec, so it coalesces with neither neighbour.
            let again = space.mmap_anon(
                0x40_2000,
                P,
                lumen_vm::Prot::READ | lumen_vm::Prot::EXEC,
                noreplace,
                crate::mm::user_vm::MapLock::UNLIMITED,
            );
            (replaced, after, unmapped.and(again), space.format_maps_text())
        })?;
        let (maps, ino, (replaced, after, again, last)) = relro;
        let at = |fields: &str| named(&format!("{fields} 00:02 {ino}"), "/tmp/mem-ktest-exe");
        let text = at("00401000-00402000 r-xp 00001000");
        let data = at("00402000-00403000 rw-p 00002000");
        if !(maps.contains(&text) && maps.contains(&data) && maps.contains("00403000-00404000 rw-p 00000000 00:00 0\n"))
        {
            crate::ktest::diag(format_args!("maps:\n{maps}"));
            return Err("the executable's lines don't name it");
        }
        kassert_eq!(replaced, Ok(0x40_1000));
        if !(after.contains("00401000-00402000 r--p 00000000 00:00 0\n") && after.contains(&data)) {
            crate::ktest::diag(format_args!("maps after MAP_FIXED over the text:\n{after}"));
            return Err("a mapping over the executable's text is named after it");
        }
        kassert_eq!(again, Ok(0x40_2000));
        if !last.contains("00402000-00403000 r-xp 00000000 00:00 0\n") {
            crate::ktest::diag(format_args!("maps after munmap and a new mapping over the data:\n{last}"));
            return Err("a mapping where the executable's data was unmapped is named after it");
        }

        // A segment starting mid-page, its first page its own: its line
        // shows the offset of that page in the file (0x2000), not the
        // segment's (0x2100).
        use lumen_elf::loader::{ET_EXEC, PF_R, PF_W, PF_X, PT_LOAD};
        let mid = crate::user::build_elf_with_phdrs(
            ET_EXEC,
            0x40_1000,
            &[
                (PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 0x20, 0x20),
                (PT_LOAD, PF_R | PF_W, 0x2100, 0x40_3100, 0x100, 0x100),
            ],
            0x3000,
            &[(0x1000, &[0x90, 0x90, 0x90, 0xc3])],
        );
        let (maps, ino, ()) = load_and_list("mem-ktest-mid", &mid, |_| ())?;
        let data = named(&format!("00403000-00404000 rw-p 00002000 00:02 {ino}"), "/tmp/mem-ktest-mid");
        if !maps.contains(&data) {
            crate::ktest::diag(format_args!("maps:\n{maps}"));
            return Err("a mid-page segment's line has the wrong offset");
        }
        Ok(())
    }
);

/// Write `image` to `/tmp/<name>` (mode 0o755), load it with
/// `Exec::from_path`, and hand back its maps listing, its inode number and
/// what `then` makes of the loaded space (torn down after); the file is
/// gone again either way.
fn load_and_list<T>(
    name: &str,
    image: &[u8],
    then: impl FnOnce(&Arc<crate::mm::user_vm::AddressSpace>) -> T,
) -> Result<(String, u64, T), &'static str> {
    let tmp = crate::vfs::resolve_path_from_root("/tmp").map_err(|_| "/tmp")?;
    let exe = tmp.create(name.as_bytes(), lumen_vfs::NewInode::root(0o755)).map_err(|_| "create")?;
    let written = exe.write_at(0, image);
    let loaded = crate::linux::exec::Exec::from_path(&format!("/tmp/{name}"))
        .map_err(|_| "Exec::from_path")
        .and_then(|e| e.load(&[b"/x"], &[], b"/x").map_err(|_| "load"));
    let ino = exe.ino();
    let listed = loaded.map(|(space, _)| {
        let space = Arc::new(space);
        let maps = space.format_maps_text();
        let made = then(&space);
        space.teardown();
        (maps, made)
    });
    let unlinked = tmp.unlink(name.as_bytes());
    kassert_eq!(written, Ok(image.len()));
    kassert!(unlinked.is_ok());
    let (maps, made) = listed?;
    Ok((maps, ino, made))
}

crate::ktest!(
    fn mem_madvise_free_checks_alignment_range_and_backing() {
        const MADV_FREE: i32 = general::MADV_FREE as i32;
        const ANON: u64 = general::MAP_ANONYMOUS as u64;
        in_test_process(|_| {
            // Private anonymous 3-page mapping: populate, punch a middle hole later.
            let va = sys_mmap(0, 3 * P, RW, PRIVATE | ANON, u64::MAX, 0);
            kassert!(va < (1u64 << 47));
            copy_to_user(va, b"keep-me-page0").map_err(|_| "write p0")?;
            copy_to_user(va + 2 * P, b"keep-me-page2").map_err(|_| "write p2")?;

            // MADV_FREE on private anonymous (full and non-page-aligned len) succeeds and keeps pages.
            kassert_eq!(sys_madvise(va, 3 * P, MADV_FREE), 0);
            kassert_eq!(sys_madvise(va, 1, MADV_FREE), 0);
            let mut buf = [0u8; 13];
            copy_from_user(&mut buf, va).map_err(|_| "read p0")?;
            kassert_eq!(&buf, b"keep-me-page0");
            copy_from_user(&mut buf, va + 2 * P).map_err(|_| "read p2")?;
            kassert_eq!(&buf, b"keep-me-page2");

            // len == 0 returns 0 even on unmapped page-aligned addr, but checks advice & alignment first.
            let unmapped = va + 16 * P;
            kassert_eq!(sys_madvise(unmapped, 0, MADV_FREE), 0);
            kassert_eq!(sys_madvise(va + 1, 0, MADV_FREE), e(errno::EINVAL));
            kassert_eq!(sys_madvise(va, 0, general::MADV_DONTNEED as i32), 0);
            kassert_eq!(sys_madvise(va, P, general::MADV_NORMAL as i32), 0);
            kassert_eq!(sys_madvise(va, P, -1), e(errno::EINVAL));

            // Rounding or end overflow -> EINVAL.
            kassert_eq!(sys_madvise(va, u64::MAX, MADV_FREE), e(errno::EINVAL));
            kassert_eq!(sys_madvise(u64::MAX - P + 1, 2 * P, MADV_FREE), e(errno::EINVAL));

            // Unmapped range and gap in the middle -> ENOMEM.
            kassert_eq!(sys_madvise(unmapped, P, MADV_FREE), e(errno::ENOMEM));
            kassert_eq!(sys_munmap(va + P, P), 0);
            kassert_eq!(sys_madvise(va, 3 * P, MADV_FREE), e(errno::ENOMEM));
            kassert_eq!(sys_madvise(va, 2 * P, MADV_FREE), e(errno::ENOMEM));
            kassert_eq!(sys_madvise(va + P, 2 * P, MADV_FREE), e(errno::ENOMEM));
            kassert_eq!(sys_madvise(va, P, MADV_FREE), 0);
            kassert_eq!(sys_madvise(va + 2 * P, P, MADV_FREE), 0);

            // Shared anonymous mapping -> EINVAL (Linux vma_is_anonymous is false for shmem).
            let sh_anon = sys_mmap(0, P, RW, SHARED | ANON, u64::MAX, 0);
            kassert!(sh_anon < (1u64 << 47));
            kassert_eq!(sys_madvise(sh_anon, P, MADV_FREE), e(errno::EINVAL));
            kassert_eq!(sys_munmap(sh_anon, P), 0);

            // File mappings (private and shared) -> EINVAL, even after a hole (madvise_walk_vmas).
            let tmp = KtestTmpFile::new(b"/tmp/mem-ktest-madvise", &pattern(11))?;
            let f_priv = map(P, RW, PRIVATE, tmp.fd(), 0)?;
            let f_sh = map(P, RW, SHARED, tmp.fd(), 0)?;
            kassert_eq!(sys_madvise(f_priv, P, MADV_FREE), e(errno::EINVAL));
            kassert_eq!(sys_madvise(f_sh, P, MADV_FREE), e(errno::EINVAL));
            // Map file at va + 2*P? Use FIXED_NOREPLACE right after the middle hole at va + P!
            let f_after_hole = sys_mmap(va + 2 * P, P, RW, PRIVATE | general::MAP_FIXED as u64, raw(tmp.fd()), 0);
            kassert_eq!(f_after_hole, va + 2 * P);
            kassert_eq!(sys_madvise(va, 3 * P, MADV_FREE), e(errno::EINVAL));

            kassert_eq!(sys_munmap(f_priv, P), 0);
            kassert_eq!(sys_munmap(f_sh, P), 0);
            kassert_eq!(sys_munmap(va, 3 * P), 0);
            Ok::<(), &'static str>(())
        })?
    }
);

crate::ktest!(
    fn mem_locked_syscalls_and_invalidate() {
        use super::{sys_mlock, sys_mlock2, sys_mlockall, sys_munlock, sys_munlockall};
        in_test_process(|_| {
            let space = crate::sched::current_address_space().ok_or("space")?;
            let va = sys_mmap(0, P, RW, PRIVATE | u64::from(general::MAP_ANONYMOUS | general::MAP_LOCKED), u64::MAX, 0);
            kassert!(va < (1u64 << 47));
            kassert_eq!(space.vm_status().locked_bytes, P);
            kassert_eq!(sys_msync(va, P, MS_INVALIDATE), e(errno::EBUSY));
            kassert_eq!(sys_msync(va, P, MS_SYNC | MS_INVALIDATE), e(errno::EBUSY));
            kassert_eq!(sys_msync(va, 0, MS_INVALIDATE), 0);
            kassert_eq!(sys_munlock(va, P), 0);
            kassert_eq!(sys_msync(va, P, MS_INVALIDATE), 0);
            kassert_eq!(sys_mprotect(va, P, 0), 0);
            kassert_eq!(sys_mlock(va, P), e(errno::ENOMEM));
            kassert_eq!(sys_mlock2(va, P, general::MLOCK_ONFAULT), 0);
            kassert_eq!(space.vm_status().locked_bytes, P);
            kassert_eq!(sys_mlock(u64::MAX, 2), e(errno::EINVAL));
            kassert_eq!(sys_munlock(u64::MAX, 2), e(errno::EINVAL));
            kassert_eq!(sys_mlock2(va, P, !general::MLOCK_ONFAULT), e(errno::EINVAL));
            kassert_eq!(sys_mlockall(general::MCL_ONFAULT), e(errno::EINVAL));
            kassert_eq!(sys_mlockall(general::MCL_CURRENT), 0);
            kassert!(space.vm_status().locked_bytes > 0);
            kassert_eq!(sys_munlockall(), 0);
            kassert_eq!(space.vm_status().locked_bytes, 0);
            for advice in [general::MADV_WIPEONFORK, general::MADV_KEEPONFORK] {
                kassert_eq!(sys_madvise(va, P, advice as i32), e(errno::EINVAL));
                kassert_eq!(sys_madvise(va, 0, advice as i32), e(errno::EINVAL));
            }
            kassert_eq!(sys_munmap(va, P), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mem_mremap_as_limit_and_root_memlock_bypass() {
        use super::{sys_mlock, sys_mlockall, sys_mremap, sys_munlock, sys_munlockall};
        use crate::linux::process::{Rlimit, RlimitKind, current_process};
        in_test_process(|_| {
            let process = current_process();
            let space = crate::sched::current_address_space().ok_or("space")?;
            let va = sys_mmap(0, P, RW, PRIVATE | u64::from(general::MAP_ANONYMOUS), u64::MAX, 0);
            kassert!((lumen_vm::USER_MIN..lumen_vm::USER_MAX).contains(&va));
            copy_to_user(va, b"kept").map_err(|_| "populate")?;
            let size = space.statm().size * P;
            process.rlimit(RlimitKind::As, Some(Rlimit::new(size, u64::MAX).unwrap())).map_err(|_| "AS limit")?;
            kassert_eq!(sys_mremap(va, P, 2 * P, u64::from(general::MREMAP_MAYMOVE), 0), e(errno::ENOMEM));
            kassert_eq!(space.statm().size * P, size);
            let mut kept = [0; 4];
            copy_from_user(&mut kept, va).map_err(|_| "original mapping")?;
            kassert_eq!(&kept, b"kept");
            process.rlimit(RlimitKind::As, Some(Rlimit::INFINITY)).map_err(|_| "restore AS")?;
            // Root retains CAP_IPC_LOCK even after lowering the stored soft limit.
            for soft in [P / 2, 0] {
                process
                    .rlimit(RlimitKind::Memlock, Some(Rlimit::new(soft, u64::MAX).unwrap()))
                    .map_err(|_| "memlock limit")?;
                kassert_eq!(super::memlock_limit(), soft);
                kassert_eq!(sys_mlock(va, P), 0);
                kassert_eq!(space.vm_status().locked_bytes, P);
                kassert_eq!(sys_munlock(va, P), 0);
                kassert_eq!(sys_mlockall(general::MCL_FUTURE), 0);
                let future =
                    sys_mmap(0, P, RW, PRIVATE | u64::from(general::MAP_ANONYMOUS | general::MAP_LOCKED), u64::MAX, 0);
                kassert!((lumen_vm::USER_MIN..lumen_vm::USER_MAX).contains(&future));
                kassert_eq!(space.vm_status().locked_bytes, P);
                kassert_eq!(sys_munlockall(), 0);
                kassert_eq!(sys_munmap(future, P), 0);
            }
            kassert_eq!(sys_munmap(va, P), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mem_memfd_create_validation_and_proc_fd() {
        // #597: memfd_create argument/flag validation (incl. MFD_NOEXEC_SEAL and
        // MFD_EXEC), st_nlink == 0, fstatfs TMPFS_MAGIC, /proc/self/fd naming and
        // reopen (sharing inode/seals and preserving `/memfd:<name> (deleted)`),
        // F_ADD_SEALS/F_GET_SEALS ordering across memfd, tmpfs, ext4, dir, pipe,
        // O_PATH, and Linux v6.12 2 MiB large-folio F_SEAL_GROW across write,
        // writev, pwrite64, sendfile, copy_file_range, and O_APPEND.
        use super::super::at::{self, Dirfd};
        use super::super::fd::{
            ktest_open, ktest_user_path, sys_fstat, sys_lseek, sys_openat, sys_read, sys_write, sys_writev,
        };
        use super::super::io::{sys_copy_file_range, sys_pwrite64, sys_sendfile};
        use super::super::lock::sys_fcntl;
        use super::super::meta::{sys_fchmod, sys_ftruncate};
        use super::super::ns::sys_readlinkat;
        use super::super::pipe::sys_pipe2;
        use super::super::sys::sys_fstatfs;
        use super::sys_memfd_create;
        use crate::linux::process::current_cloexec;
        use crate::vfs::tmpfs;

        let ext4_vol = Arc::new(Ext4Volume::new(235)?);
        let ext4_file = file(&ext4_vol.root, "ext4.bin", b"disk")?;
        let ext4_file2 = Arc::clone(&ext4_file);

        in_test_process(move |_| {
            let base_quota = tmpfs::memfd_used_bytes();

            // Invalid flags (and MFD_NOEXEC_SEAL | MFD_EXEC together) rejected
            // before user pointer dereference.
            for bad_flags in [
                general::MFD_HUGETLB,
                general::MFD_HUGETLB | general::MFD_HUGE_2MB,
                general::MFD_NOEXEC_SEAL | general::MFD_EXEC,
                1 << 20,
            ] {
                kassert_eq!(sys_memfd_create(at::reg(0), bad_flags), e(errno::EINVAL));
            }
            // Faulting / NULL name pointer -> -EFAULT.
            kassert_eq!(sys_memfd_create(at::reg(0), 0), e(errno::EFAULT));

            // 250-byte name -> -EINVAL; 249-byte name -> succeeds.
            let name_buf = KTEST_USER_VA + 4096;
            let mut too_long = alloc::vec![b'x'; 250];
            too_long.push(0);
            copy_to_user(name_buf, &too_long).map_err(|_| "copy 250")?;
            kassert_eq!(sys_memfd_create(at::reg(name_buf), 0), e(errno::EINVAL));

            let mut max_name = alloc::vec![b'y'; 249];
            max_name.push(0);
            copy_to_user(name_buf, &max_name).map_err(|_| "copy 249")?;
            let fd_max = sys_memfd_create(at::reg(name_buf), general::MFD_CLOEXEC);
            kassert!(fd_max < lumen_vfs::MAX_FDS as u64);
            let fd_max: Fd = at::reg(fd_max);
            kassert_eq!(current_cloexec(fd_max.raw()), Ok(true));
            kassert_eq!(sys_fcntl(fd_max, general::F_GETFD, 0), u64::from(general::FD_CLOEXEC));
            kassert_eq!(sys_fcntl(fd_max, general::F_GETFL, 0), u64::from(OpenFlags::O_RDWR));
            kassert_eq!(sys_fcntl(fd_max, general::F_GET_SEALS, 0), u64::from(general::F_SEAL_SEAL));
            kassert_eq!(sys_fcntl(fd_max, general::F_ADD_SEALS, u64::from(general::F_SEAL_SHRINK)), e(errno::EPERM));
            let stat_va = KTEST_USER_VA + 10240;
            let read_stat = |fd: Fd| -> Result<general::stat, &'static str> {
                kassert_eq!(sys_fstat(fd, at::reg(stat_va)), 0);
                let mut raw = [0u8; size_of::<general::stat>()];
                copy_from_user(&mut raw, stat_va).map_err(|_| "copy stat")?;
                // SAFETY: `general::stat` is a 144-byte C POD struct with valid bit patterns.
                Ok(unsafe { core::ptr::read_unaligned(raw.as_ptr().cast::<general::stat>()) })
            };
            let st_max = read_stat(fd_max)?;
            kassert_eq!((st_max.st_mode & 0o7777, st_max.st_nlink, st_max.st_size), (0o777, 0, 0));
            kassert_eq!(sys_close(fd_max), 0);

            // MFD_NOEXEC_SEAL (without MFD_ALLOW_SEALING): mode 0o666, nlink 0,
            // preset F_SEAL_EXEC, allows further sealing, blocks exec chmod.
            let noexec_name = ktest_user_path(1, b"noexec")?;
            let noexec_fd: Fd = at::reg(sys_memfd_create(noexec_name, general::MFD_NOEXEC_SEAL));
            kassert!(noexec_fd.raw() >= 3);
            let st_noexec = read_stat(noexec_fd)?;
            kassert_eq!((st_noexec.st_mode & 0o7777, st_noexec.st_nlink), (0o666, 0));
            kassert_eq!(sys_fcntl(noexec_fd, general::F_GET_SEALS, 0), u64::from(general::F_SEAL_EXEC));
            kassert_eq!(sys_fchmod(noexec_fd, at::reg(0o777)), e(errno::EPERM));
            kassert_eq!(sys_fchmod(noexec_fd, at::reg(0o600)), 0);
            kassert_eq!(read_stat(noexec_fd)?.st_mode & 0o7777, 0o600);
            kassert_eq!(sys_fcntl(noexec_fd, general::F_ADD_SEALS, u64::from(general::F_SEAL_SHRINK)), 0);
            kassert_eq!(
                sys_fcntl(noexec_fd, general::F_GET_SEALS, 0),
                u64::from(general::F_SEAL_EXEC | general::F_SEAL_SHRINK)
            );
            kassert_eq!(sys_close(noexec_fd), 0);

            // MFD_EXEC: mode 0o777; preset F_SEAL_SEAL unless MFD_ALLOW_SEALING is also set.
            let exec_locked: Fd = at::reg(sys_memfd_create(noexec_name, general::MFD_EXEC));
            kassert!(exec_locked.raw() >= 3);
            kassert_eq!(read_stat(exec_locked)?.st_mode & 0o7777, 0o777);
            kassert_eq!(sys_fcntl(exec_locked, general::F_GET_SEALS, 0), u64::from(general::F_SEAL_SEAL));
            kassert_eq!(sys_close(exec_locked), 0);
            let exec_open: Fd = at::reg(sys_memfd_create(noexec_name, general::MFD_EXEC | general::MFD_ALLOW_SEALING));
            kassert!(exec_open.raw() >= 3);
            kassert_eq!(read_stat(exec_open)?.st_mode & 0o7777, 0o777);
            kassert_eq!(sys_fcntl(exec_open, general::F_GET_SEALS, 0), 0);
            kassert_eq!(sys_close(exec_open), 0);

            // fstatfs on a memfd returns TMPFS_MAGIC with zero block/file counts
            // (matching Linux v6.12 `shmem_statfs` on the SB_KERNMOUNT internal shm mount).
            let sfs_va = KTEST_USER_VA + 10752;
            let read_statfs = |fd: Fd| -> Result<[u64; 15], &'static str> {
                kassert_eq!(sys_fstatfs(fd, at::reg(sfs_va)), 0);
                let mut raw = [0u8; 15 * 8];
                copy_from_user(&mut raw, sfs_va).map_err(|_| "copy statfs")?;
                let mut words = [0u64; 15];
                for (dst, chunk) in words.iter_mut().zip(raw.as_chunks::<8>().0) {
                    *dst = u64::from_ne_bytes(*chunk);
                }
                Ok(words)
            };
            {
                let sfd: Fd = at::reg(sys_memfd_create(noexec_name, 0));
                kassert!(sfd.raw() >= 3);
                let before = read_statfs(sfd)?;
                kassert_eq!(before[0], lumen_vfs::fs::StatFs::TMPFS);
                kassert_eq!(before[1], P);
                kassert_eq!(&before[2..7], &[0, 0, 0, 0, 0]);
                let page_va = KTEST_USER_VA + 6144;
                copy_to_user(page_va, &[0x5a; 4096]).map_err(|_| "copy page")?;
                kassert_eq!(sys_write(sfd, at::reg(page_va), 4096), 4096);
                let after = read_statfs(sfd)?;
                kassert_eq!(after[0], lumen_vfs::fs::StatFs::TMPFS);
                kassert_eq!(&after[2..7], &[0, 0, 0, 0, 0]);
                kassert_eq!(sys_close(sfd), 0);
            }

            // Empty name and name containing '/' both succeed and report `/memfd:<name> (deleted)`.
            let readlink_buf = KTEST_USER_VA + 5120;
            let readlink_fd = |fd: Fd| -> Result<Vec<u8>, &'static str> {
                let p = ktest_user_path(0, format!("/proc/self/fd/{}", fd.raw()).as_bytes())?;
                let n = sys_readlinkat(Dirfd::Cwd, p, at::reg(readlink_buf), 512);
                kassert!(n < 512);
                let mut out = alloc::vec![0u8; n as usize];
                copy_from_user(&mut out, readlink_buf).map_err(|_| "copy readlink")?;
                Ok(out)
            };

            for (label, expected) in
                [(&b""[..], &b"/memfd: (deleted)"[..]), (&b"dir/sub"[..], &b"/memfd:dir/sub (deleted)"[..])]
            {
                let name_ptr = ktest_user_path(1, label)?;
                let fd: Fd = at::reg(sys_memfd_create(name_ptr, general::MFD_ALLOW_SEALING));
                kassert!(fd.raw() >= 3);
                kassert_eq!(current_cloexec(fd.raw()), Ok(false));
                kassert_eq!(readlink_fd(fd)?.as_slice(), expected);
                kassert_eq!(sys_close(fd), 0);
            }

            // Reopen via `/proc/self/fd/<fd>`: shares data and seals, keeps `/memfd:<name> (deleted)`,
            // O_RDONLY cannot F_ADD_SEALS (-EPERM, checked before -EINVAL on bad bits) but can
            // F_GET_SEALS, O_TRUNC respects F_SEAL_SHRINK (> 0 -> -EPERM; == 0 -> succeeds).
            let name_ptr = ktest_user_path(1, b"shared-memfd")?;
            let fd: Fd = at::reg(sys_memfd_create(name_ptr, general::MFD_ALLOW_SEALING));
            kassert!(fd.raw() >= 3);
            let proc_path = ktest_user_path(2, format!("/proc/self/fd/{}", fd.raw()).as_bytes())?;
            // O_TRUNC at size 0 under F_SEAL_SHRINK succeeds (no shrink occurs).
            kassert_eq!(sys_fcntl(fd, general::F_ADD_SEALS, u64::from(general::F_SEAL_SHRINK)), 0);
            let trunc_zero: Fd = at::reg(sys_openat(
                Dirfd::Cwd,
                proc_path,
                OpenFlags::from_bits(OpenFlags::O_RDWR | OpenFlags::O_TRUNC),
                at::reg(0),
            ));
            kassert!(trunc_zero.raw() >= 3);
            kassert_eq!(sys_close(trunc_zero), 0);

            let data_ptr = KTEST_USER_VA + 6144;
            copy_to_user(data_ptr, b"hello memfd").map_err(|_| "copy data")?;
            kassert_eq!(sys_write(fd, at::reg(data_ptr), 11), 11);

            let ro: Fd =
                at::reg(sys_openat(Dirfd::Cwd, proc_path, OpenFlags::from_bits(OpenFlags::O_RDONLY), at::reg(0)));
            kassert!(ro.raw() >= 3);
            kassert_eq!(readlink_fd(ro)?.as_slice(), b"/memfd:shared-memfd (deleted)");
            let mut got = [0u8; 11];
            let read_buf = KTEST_USER_VA + 8192;
            kassert_eq!(sys_read(ro, at::reg(read_buf), 11), 11);
            copy_from_user(&mut got, read_buf).map_err(|_| "copy read")?;
            kassert_eq!(&got, b"hello memfd");
            kassert_eq!(sys_fcntl(ro, general::F_GET_SEALS, 0), u64::from(general::F_SEAL_SHRINK));
            kassert_eq!(sys_fcntl(ro, general::F_ADD_SEALS, u64::from(general::F_SEAL_GROW)), e(errno::EPERM));
            // FMODE_WRITE (-EPERM) is checked before unknown seal bits (-EINVAL).
            kassert_eq!(sys_fcntl(ro, general::F_ADD_SEALS, 1 << 20), e(errno::EPERM));
            // O_TRUNC through /proc/self/fd fails with -EPERM under F_SEAL_SHRINK when size > 0.
            kassert_eq!(
                sys_openat(
                    Dirfd::Cwd,
                    proc_path,
                    OpenFlags::from_bits(OpenFlags::O_RDWR | OpenFlags::O_TRUNC),
                    at::reg(0)
                ),
                e(errno::EPERM)
            );
            // Unknown seal bit is validated (-EINVAL) before the F_SEAL_SEAL check (-EPERM).
            kassert_eq!(sys_fcntl(fd, general::F_ADD_SEALS, u64::from(general::F_SEAL_SEAL)), 0);
            kassert_eq!(sys_fcntl(fd, general::F_ADD_SEALS, 1 << 20), e(errno::EINVAL));
            kassert_eq!(sys_fcntl(fd, general::F_ADD_SEALS, 0), e(errno::EPERM));
            kassert_eq!(sys_close(ro), 0);
            kassert_eq!(sys_close(fd), 0);

            // Regular /tmp file reports preset F_SEAL_SEAL; ext4, dir, pipe, O_PATH reject.
            let tmp = KtestTmpFile::new(b"/tmp/memfd-ktest-reg", b"x")?;
            kassert_eq!(sys_fcntl(tmp.fd(), general::F_GET_SEALS, 0), u64::from(general::F_SEAL_SEAL));
            kassert_eq!(sys_fcntl(tmp.fd(), general::F_ADD_SEALS, u64::from(general::F_SEAL_SHRINK)), e(errno::EPERM));
            kassert_eq!(sys_fcntl(tmp.fd(), general::F_ADD_SEALS, 1 << 20), e(errno::EINVAL));

            let tmp_dir = ktest_open(4, b"/tmp", OpenFlags::O_RDONLY | OpenFlags::O_DIRECTORY)?;
            kassert_eq!(sys_fcntl(tmp_dir, general::F_GET_SEALS, 0), e(errno::EINVAL));
            kassert_eq!(sys_fcntl(tmp_dir, general::F_ADD_SEALS, 0), e(errno::EPERM));
            kassert_eq!(sys_close(tmp_dir), 0);

            let opath = ktest_open(5, b"/tmp/memfd-ktest-reg", OpenFlags::O_PATH)?;
            kassert_eq!(sys_fcntl(opath, general::F_GET_SEALS, 0), e(errno::EBADF));
            kassert_eq!(sys_fcntl(opath, general::F_ADD_SEALS, 0), e(errno::EBADF));
            kassert_eq!(sys_close(opath), 0);

            let ext4_fd = ktest_install(&ext4_file2, b"/ext4/ext4.bin", OpenFlags::O_RDWR)?;
            kassert_eq!(sys_fcntl(ext4_fd, general::F_GET_SEALS, 0), e(errno::EINVAL));
            kassert_eq!(sys_fcntl(ext4_fd, general::F_ADD_SEALS, u64::from(general::F_SEAL_SHRINK)), e(errno::EINVAL));
            kassert_eq!(sys_close(ext4_fd), 0);

            let pipe_fds = KTEST_USER_VA + 12288;
            kassert_eq!(sys_pipe2(at::reg(pipe_fds), OpenFlags(0)), 0);
            let mut pfds = [0u8; 8];
            copy_from_user(&mut pfds, pipe_fds).map_err(|_| "copy pipe fds")?;
            let rfd: Fd = at::reg(i32::from_le_bytes(pfds[0..4].try_into().unwrap()) as u64);
            let wfd: Fd = at::reg(i32::from_le_bytes(pfds[4..8].try_into().unwrap()) as u64);
            kassert_eq!(sys_fcntl(rfd, general::F_GET_SEALS, 0), e(errno::EINVAL));
            kassert_eq!(sys_fcntl(wfd, general::F_ADD_SEALS, u64::from(general::F_SEAL_SHRINK)), e(errno::EINVAL));
            kassert_eq!(sys_close(rfd), 0);
            kassert_eq!(sys_close(wfd), 0);
            drop(tmp);

            // Linux v6.12 2 MiB large-folio F_SEAL_GROW table across pwrite64,
            // write, writev, sendfile, copy_file_range, and O_APPEND.
            const FOLIO: u64 = tmpfs::SHMEM_MAX_FOLIO_SIZE; // 2 MiB = 2_097_152
            const FOUR_MIB: u64 = 2 * FOLIO;
            let big_va = sys_mmap(0, FOUR_MIB, READ, PRIVATE | u64::from(general::MAP_ANONYMOUS), u64::MAX, 0);
            kassert!(big_va < (1u64 << 47));

            // Source memfd of 4 MiB (sparse, zero frames allocated) for sendfile & copy_file_range.
            let src_name = ktest_user_path(1, b"grow-src")?;
            let src_fd: Fd = at::reg(sys_memfd_create(src_name, 0));
            kassert!(src_fd.raw() >= 3);
            kassert_eq!(sys_ftruncate(src_fd, FOUR_MIB), 0);

            let gname = ktest_user_path(2, b"grow-table")?;
            let cases: &[(u64, u64, u64, Result<u64, u32>)] = &[
                (4196, 0, 8192, Err(errno::EPERM)),
                (12388, 0, 16384, Err(errno::EPERM)),
                (FOLIO + 100, 0, FOUR_MIB, Ok(FOLIO)),
                (FOLIO + 100, 4096, FOUR_MIB, Ok(FOLIO - 4096)),
            ];
            let iov_va = KTEST_USER_VA + 12288;
            let off_in_va = KTEST_USER_VA + 12352;
            let off_out_va = KTEST_USER_VA + 12360;
            for &(file_size, off, len, expected) in cases {
                let want = match expected {
                    Ok(n) => n,
                    Err(code) => e(code),
                };
                let gfd: Fd = at::reg(sys_memfd_create(gname, general::MFD_ALLOW_SEALING));
                kassert!(gfd.raw() >= 3);
                kassert_eq!(sys_ftruncate(gfd, file_size), 0);
                kassert_eq!(sys_fcntl(gfd, general::F_ADD_SEALS, u64::from(general::F_SEAL_GROW)), 0);

                // pwrite64
                kassert_eq!(sys_pwrite64(gfd, at::reg(big_va), len, off), want);
                // write
                kassert_eq!(sys_lseek(gfd, off, general::SEEK_SET), off);
                kassert_eq!(sys_write(gfd, at::reg(big_va), len), want);
                // writev (split across two iovecs so the whole request spans both)
                let split = 2048u64;
                let mut iovs = [0u8; 32];
                iovs[0..8].copy_from_slice(&big_va.to_ne_bytes());
                iovs[8..16].copy_from_slice(&split.to_ne_bytes());
                iovs[16..24].copy_from_slice(&(big_va + split).to_ne_bytes());
                iovs[24..32].copy_from_slice(&(len - split).to_ne_bytes());
                copy_to_user(iov_va, &iovs).map_err(|_| "copy iovs")?;
                kassert_eq!(sys_lseek(gfd, off, general::SEEK_SET), off);
                kassert_eq!(sys_writev(gfd, at::reg(iov_va), 2), want);
                // sendfile
                copy_to_user(off_in_va, &0i64.to_ne_bytes()).map_err(|_| "copy sf off")?;
                kassert_eq!(sys_lseek(gfd, off, general::SEEK_SET), off);
                kassert_eq!(sys_sendfile(gfd, src_fd, at::reg(off_in_va), len), want);
                // copy_file_range (same DevId::MEMFD superblock)
                copy_to_user(off_in_va, &0i64.to_ne_bytes()).map_err(|_| "copy cfr in")?;
                copy_to_user(off_out_va, &(off as i64).to_ne_bytes()).map_err(|_| "copy cfr out")?;
                kassert_eq!(sys_copy_file_range(src_fd, at::reg(off_in_va), gfd, at::reg(off_out_va), len, 0), want);
                kassert_eq!(read_stat(gfd)?.st_size as u64, file_size);
                kassert_eq!(sys_close(gfd), 0);
            }

            // Linux v6.12 `do_splice_direct` 64 KiB round + source-EOF clamp for
            // `sendfile` and `copy_file_range` under `F_SEAL_GROW`.
            let splice_cases: &[(u64, u64, u64, u64)] = &[
                (96 * 1024, 128 * 1024, 128 * 1024, 65_536),
                (100_000, FOUR_MIB, 200_000, 65_536),
                (4196, 4096, 8192, 4096),
                (8 * 1024, 8 * 1024, 1024 * 1024, 8192),
            ];
            for &(dst_size, src_size, req_len, want) in splice_cases {
                let sfd: Fd = at::reg(sys_memfd_create(src_name, 0));
                kassert!(sfd.raw() >= 3);
                kassert_eq!(sys_ftruncate(sfd, src_size), 0);
                let dfd: Fd = at::reg(sys_memfd_create(gname, general::MFD_ALLOW_SEALING));
                kassert!(dfd.raw() >= 3);
                kassert_eq!(sys_ftruncate(dfd, dst_size), 0);
                kassert_eq!(sys_fcntl(dfd, general::F_ADD_SEALS, u64::from(general::F_SEAL_GROW)), 0);

                copy_to_user(off_in_va, &0i64.to_ne_bytes()).map_err(|_| "copy sf off")?;
                kassert_eq!(sys_lseek(dfd, 0, general::SEEK_SET), 0);
                kassert_eq!(sys_sendfile(dfd, sfd, at::reg(off_in_va), req_len), want);

                copy_to_user(off_in_va, &0i64.to_ne_bytes()).map_err(|_| "copy cfr in")?;
                copy_to_user(off_out_va, &0i64.to_ne_bytes()).map_err(|_| "copy cfr out")?;
                kassert_eq!(sys_copy_file_range(sfd, at::reg(off_in_va), dfd, at::reg(off_out_va), req_len, 0), want);
                kassert_eq!(read_stat(dfd)?.st_size as u64, dst_size);
                kassert_eq!(sys_close(dfd), 0);
                kassert_eq!(sys_close(sfd), 0);
            }

            // Unaligned offset straddling the 2 MiB boundary + O_APPEND under F_SEAL_GROW.
            {
                let gfd: Fd = at::reg(sys_memfd_create(gname, general::MFD_ALLOW_SEALING));
                kassert!(gfd.raw() >= 3);
                kassert_eq!(sys_ftruncate(gfd, FOLIO + 100), 0);
                let fill = [0x11u8; 100];
                let fill_va = KTEST_USER_VA + 6144;
                copy_to_user(fill_va, &fill).map_err(|_| "copy fill")?;
                kassert_eq!(sys_pwrite64(gfd, at::reg(fill_va), 100, FOLIO), 100);
                kassert_eq!(sys_fcntl(gfd, general::F_ADD_SEALS, u64::from(general::F_SEAL_GROW)), 0);
                kassert_eq!(sys_lseek(gfd, FOLIO - 2000, general::SEEK_SET), FOLIO - 2000);
                kassert_eq!(sys_write(gfd, at::reg(big_va), 4096), 2000);
                kassert_eq!(sys_lseek(gfd, 0, general::SEEK_CUR), FOLIO);
                // O_APPEND write and pwrite64 both fail with -EPERM under F_SEAL_GROW.
                let gproc = ktest_user_path(3, format!("/proc/self/fd/{}", gfd.raw()).as_bytes())?;
                let app: Fd = at::reg(sys_openat(
                    Dirfd::Cwd,
                    gproc,
                    OpenFlags::from_bits(OpenFlags::O_RDWR | OpenFlags::O_APPEND),
                    at::reg(0),
                ));
                kassert!(app.raw() >= 3);
                kassert_eq!(sys_write(app, at::reg(fill_va), 16), e(errno::EPERM));
                kassert_eq!(sys_pwrite64(app, at::reg(fill_va), 16, 0), e(errno::EPERM));
                kassert_eq!(sys_close(app), 0);
                kassert_eq!(sys_close(gfd), 0);
            }
            kassert_eq!(sys_close(src_fd), 0);
            kassert_eq!(sys_munmap(big_va, FOUR_MIB), 0);

            // All memfds closed: internal memfd quota returns to baseline.
            kassert_eq!(tmpfs::memfd_used_bytes(), base_quota);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mem_memfd_seals_mmap_mprotect_and_future_write() {
        // #597: F_SEAL_WRITE requires writable_vmas == 0 (even read-only shared
        // mappings of a writable fd block it with -EBUSY, with no partial seal
        // applied; O_RDONLY reopen shared mappings do NOT block it), strips
        // may_write on post-seal shared mappings so mprotect gives -EACCES and
        // they do not block a subsequent F_SEAL_WRITE, keeps MAP_PRIVATE
        // writable; F_SEAL_FUTURE_WRITE allows existing mappings, blocks
        // writes/MADV_REMOVE/new writable mappings; F_SEAL_EXEC expands on exec
        // memfds (blocked by writable mappings) and stays standalone on non-exec.
        use super::super::at::{self, Dirfd};
        use super::super::fd::{ktest_user_path, sys_lseek, sys_openat, sys_read, sys_write};
        use super::super::lock::sys_fcntl;
        use super::super::meta::{sys_fchmod, sys_ftruncate};
        use super::sys_memfd_create;

        in_test_process(|_| {
            let name_ptr = ktest_user_path(0, b"seal-mmap")?;
            let fd: Fd = at::reg(sys_memfd_create(name_ptr, general::MFD_ALLOW_SEALING));
            kassert!(fd.raw() >= 3);
            kassert_eq!(sys_ftruncate(fd, 2 * P), 0);

            // A read-only MAP_SHARED mapping from an O_RDWR memfd still has may_write
            // and blocks F_SEAL_WRITE with -EBUSY (and must not partially apply F_SEAL_SHRINK).
            let ro_shared = map(P, READ, SHARED, fd, 0)?;
            let priv_rw = map(P, RW, PRIVATE, fd, 0)?;
            kassert_eq!(
                sys_fcntl(fd, general::F_ADD_SEALS, u64::from(general::F_SEAL_SHRINK | general::F_SEAL_WRITE)),
                e(errno::EBUSY)
            );
            kassert_eq!(sys_fcntl(fd, general::F_GET_SEALS, 0), 0);
            // mprotect(PROT_NONE) does not drop may_write -> still -EBUSY.
            kassert_eq!(sys_mprotect(ro_shared, P, 0), 0);
            kassert_eq!(sys_fcntl(fd, general::F_ADD_SEALS, u64::from(general::F_SEAL_WRITE)), e(errno::EBUSY));
            // Unmapping the shared mapping lets F_SEAL_WRITE succeed even with MAP_PRIVATE RW alive.
            kassert_eq!(sys_munmap(ro_shared, P), 0);
            kassert_eq!(sys_fcntl(fd, general::F_ADD_SEALS, u64::from(general::F_SEAL_WRITE)), 0);
            kassert_eq!(sys_munmap(priv_rw, P), 0);

            // After F_SEAL_WRITE: MAP_SHARED|PROT_WRITE -> -EPERM; MAP_SHARED|PROT_READ
            // succeeds with may_write cleared so mprotect(PROT_WRITE) -> -EACCES.
            kassert_eq!(sys_mmap(0, P, RW, SHARED, raw(fd), 0), e(errno::EPERM));
            let post_ro = map(P, READ, SHARED, fd, 0)?;
            kassert!(line(&maps()?, post_ro)?.ends_with("/memfd:seal-mmap (deleted)"));
            kassert_eq!(sys_mprotect(post_ro, P, RW), e(errno::EACCES));
            // MAP_PRIVATE|PROT_WRITE still succeeds (CoW).
            let post_priv = map(P, RW, PRIVATE, fd, 0)?;
            copy_to_user(post_priv, b"cow").map_err(|_| "cow store")?;
            let mut back = [0u8; 3];
            copy_from_user(&mut back, post_ro).map_err(|_| "read shared")?;
            kassert_eq!(&back, &[0, 0, 0]);
            kassert_eq!(sys_munmap(post_priv, P), 0);
            kassert_eq!(sys_munmap(post_ro, P), 0);
            kassert_eq!(sys_close(fd), 0);

            // A MAP_SHARED mapping through an O_RDONLY reopen does NOT block F_SEAL_WRITE.
            let ro_name = ktest_user_path(1, b"ro-reopen-map")?;
            let rw_fd: Fd = at::reg(sys_memfd_create(ro_name, general::MFD_ALLOW_SEALING));
            kassert!(rw_fd.raw() >= 3);
            kassert_eq!(sys_ftruncate(rw_fd, P), 0);
            let proc_path = ktest_user_path(2, format!("/proc/self/fd/{}", rw_fd.raw()).as_bytes())?;
            let ro_fd: Fd =
                at::reg(sys_openat(Dirfd::Cwd, proc_path, OpenFlags::from_bits(OpenFlags::O_RDONLY), at::reg(0)));
            kassert!(ro_fd.raw() >= 3);
            let ro_reopen_map = map(P, READ, SHARED, ro_fd, 0)?;
            kassert_eq!(sys_fcntl(rw_fd, general::F_ADD_SEALS, u64::from(general::F_SEAL_WRITE)), 0);
            kassert_eq!(sys_mprotect(ro_reopen_map, P, RW), e(errno::EACCES));
            kassert_eq!(sys_munmap(ro_reopen_map, P), 0);
            kassert_eq!(sys_close(ro_fd), 0);
            kassert_eq!(sys_close(rw_fd), 0);

            // F_SEAL_FUTURE_WRITE: succeeds with existing shared mappings, keeps them
            // usable (incl. mprotect on pre-seal mapping), blocks writes, MADV_REMOVE,
            // and new writable shared mappings (stripping may_write on new RO ones).
            let fname = ktest_user_path(1, b"future-wr")?;
            let ffd: Fd = at::reg(sys_memfd_create(fname, general::MFD_ALLOW_SEALING));
            kassert!(ffd.raw() >= 3);
            kassert_eq!(sys_ftruncate(ffd, P), 0);
            let pre_rw = map(P, RW, SHARED, ffd, 0)?;
            let pre_ro = map(P, READ, SHARED, ffd, 0)?;
            kassert_eq!(sys_fcntl(ffd, general::F_ADD_SEALS, u64::from(general::F_SEAL_FUTURE_WRITE)), 0);

            // Pre-seal mappings stay writable and upgradable.
            copy_to_user(pre_rw, b"live").map_err(|_| "store pre_rw")?;
            kassert_eq!(sys_mprotect(pre_ro, P, RW), 0);
            copy_to_user(pre_ro + 4, b"ok").map_err(|_| "store pre_ro")?;
            let rbuf = KTEST_USER_VA + 8192;
            kassert_eq!(sys_lseek(ffd, 0, general::SEEK_SET), 0);
            kassert_eq!(sys_read(ffd, at::reg(rbuf), 6), 6);
            let mut seen = [0u8; 6];
            copy_from_user(&mut seen, rbuf).map_err(|_| "readback")?;
            kassert_eq!(&seen, b"liveok");

            // Writes and MADV_REMOVE are blocked with -EPERM (data preserved).
            kassert_eq!(sys_write(ffd, at::reg(rbuf), 4), e(errno::EPERM));
            kassert_eq!(sys_madvise(pre_rw, P, general::MADV_REMOVE as i32), e(errno::EPERM));
            copy_from_user(&mut seen, pre_rw).map_err(|_| "preserved")?;
            kassert_eq!(&seen, b"liveok");

            // New shared mappings cannot write now or via later mprotect.
            kassert_eq!(sys_mmap(0, P, RW, SHARED, raw(ffd), 0), e(errno::EPERM));
            let post_ro = map(P, READ, SHARED, ffd, 0)?;
            kassert_eq!(sys_mprotect(post_ro, P, RW), e(errno::EACCES));

            // Once pre-seal mappings are unmapped, the stripped post-seal RO shared
            // mapping (and the earlier refused RW mmap) must NOT block F_SEAL_WRITE.
            kassert_eq!(sys_munmap(pre_ro, P), 0);
            kassert_eq!(sys_munmap(pre_rw, P), 0);
            kassert_eq!(sys_fcntl(ffd, general::F_ADD_SEALS, u64::from(general::F_SEAL_WRITE)), 0);
            kassert_eq!(sys_munmap(post_ro, P), 0);
            kassert_eq!(sys_close(ffd), 0);

            // F_SEAL_EXEC on executable (0o777) memfd: Linux v6.12 checks
            // `writable_vmas` only when the caller explicitly passes `F_SEAL_WRITE`
            // (so `F_SEAL_EXEC | F_SEAL_WRITE` returns -EBUSY while mapped), and
            // expands `F_SEAL_EXEC` to `SHRINK|GROW|WRITE|FUTURE_WRITE` after that
            // check (so plain `F_SEAL_EXEC` succeeds even with a live writable map).
            // On non-exec (0o666) memfd it adds only `F_SEAL_EXEC`.
            let ename = ktest_user_path(1, b"exec-mmap")?;
            let efd: Fd = at::reg(sys_memfd_create(ename, general::MFD_ALLOW_SEALING));
            kassert!(efd.raw() >= 3);
            kassert_eq!(sys_ftruncate(efd, P), 0);
            let emap = map(P, RW, SHARED, efd, 0)?;
            kassert_eq!(
                sys_fcntl(efd, general::F_ADD_SEALS, u64::from(general::F_SEAL_EXEC | general::F_SEAL_WRITE)),
                e(errno::EBUSY)
            );
            kassert_eq!(sys_fcntl(efd, general::F_GET_SEALS, 0), 0);
            kassert_eq!(sys_fcntl(efd, general::F_ADD_SEALS, u64::from(general::F_SEAL_EXEC)), 0);
            let all_exec_seals = general::F_SEAL_EXEC
                | general::F_SEAL_SHRINK
                | general::F_SEAL_GROW
                | general::F_SEAL_WRITE
                | general::F_SEAL_FUTURE_WRITE;
            kassert_eq!(sys_fcntl(efd, general::F_GET_SEALS, 0), u64::from(all_exec_seals));
            kassert_eq!(sys_fchmod(efd, at::reg(0o666)), e(errno::EPERM));
            kassert_eq!(sys_fchmod(efd, at::reg(0o755)), 0);
            kassert_eq!(sys_munmap(emap, P), 0);
            kassert_eq!(sys_close(efd), 0);

            let nefd: Fd = at::reg(sys_memfd_create(ename, general::MFD_ALLOW_SEALING));
            kassert!(nefd.raw() >= 3);
            kassert_eq!(sys_ftruncate(nefd, P), 0);
            kassert_eq!(sys_fchmod(nefd, at::reg(0o666)), 0);
            let nemap = map(P, RW, SHARED, nefd, 0)?;
            kassert_eq!(sys_fcntl(nefd, general::F_ADD_SEALS, u64::from(general::F_SEAL_EXEC)), 0);
            kassert_eq!(sys_fcntl(nefd, general::F_GET_SEALS, 0), u64::from(general::F_SEAL_EXEC));
            kassert_eq!(sys_fchmod(nefd, at::reg(0o766)), e(errno::EPERM));
            kassert_eq!(sys_munmap(nemap, P), 0);
            kassert_eq!(sys_close(nefd), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mem_memfd_mmap_blocks_seal_write_deterministically() {
        // #597: deterministic seam after `try_add_writable_mapping` returns
        // `Writable` and before `map_locked`/`sync_writable_vmas`: calling
        // `add_seals(WRITE)` inside the seam must return `Err(Busy)`, then
        // `mmap` succeeds with seals still `NONE`; if `map_locked` fails, the
        // tentative count rolls back to 0 so `add_seals(WRITE)` succeeds.
        use crate::mm::user_vm::{AddressSpace, MapLock, MappedFile, Sharing, UserVmError};
        use crate::vfs::tmpfs::{self, MemfdSealing, Seals};
        use lumen_vfs::{OpenFile, VfsError};
        use lumen_vm::{MapPlace, Prot};

        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let inode = tmpfs::new_memfd(b"det-race", MemfdSealing::AllowSealing).map_err(|_| "new_memfd")?;
        inode.truncate(P).map_err(|_| "truncate")?;
        let path = tmpfs::memfd_path(&*inode).ok_or("memfd_path")?;
        let of = OpenFile::<crate::vfs::KernelVfsLock<u64>>::new_unchecked_flags(
            Arc::clone(&inode),
            path,
            OpenFlags::from_bits(OpenFlags::O_RDWR),
        )
        .map_err(|_| "openfile")?;

        // 1. Success path: seal attempt inside the seam sees Busy; mmap lands and seals stay NONE.
        let mut hook_res = None;
        let va = space
            .mmap_file_with_seal_hook(
                MapPlace::Hint(None),
                P,
                Prot::READ | Prot::WRITE,
                MappedFile::of(&of, true),
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
                || {
                    hook_res = Some(tmpfs::add_seals(&*inode, Seals::WRITE));
                },
            )
            .map_err(|_| "mmap_file_with_seal_hook")?;
        kassert_eq!(hook_res, Some(Err(VfsError::Busy)));
        kassert_eq!(tmpfs::get_seals(&*inode), Ok(Seals::NONE));
        let tmp = tmpfs::as_tmpfs(&*inode).ok_or("TmpfsInode")?;
        kassert_eq!(tmp.mappers().writable_vmas(), 1);

        // 2. Failure rollback path: collide via FixedNoReplace on `va` after
        // `try_add_writable_mapping` raises the tentative count; unmap `va` first
        // and place an anonymous mapping at `va` so `writable_vmas` starts at 0.
        space.munmap(va, P).map_err(|_| "munmap")?;
        kassert_eq!(tmp.mappers().writable_vmas(), 0);
        let blocker = space
            .mmap_anon(
                va,
                P,
                Prot::READ,
                u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS | general::MAP_FIXED_NOREPLACE),
                MapLock::UNLIMITED,
            )
            .map_err(|_| "blocker")?;
        let mut rollback_hook_res = None;
        let failed = space.mmap_file_with_seal_hook(
            MapPlace::FixedNoReplace(blocker),
            P,
            Prot::READ | Prot::WRITE,
            MappedFile::of(&of, true),
            0,
            Sharing::Shared,
            MapLock::UNLIMITED,
            || {
                rollback_hook_res = Some(tmpfs::add_seals(&*inode, Seals::WRITE));
            },
        );
        kassert_eq!(failed, Err(UserVmError::Vm(lumen_vm::VmError::Exists)));
        kassert_eq!(rollback_hook_res, Some(Err(VfsError::Busy)));
        kassert_eq!(tmp.mappers().writable_vmas(), 0);
        kassert_eq!(tmpfs::add_seals(&*inode, Seals::WRITE), Ok(()));

        // 3. Strip path: under F_SEAL_FUTURE_WRITE (no WRITE seal yet, writable_vmas == 0),
        // a read-only MAP_SHARED mapping on an O_RDWR fd takes MmapSeal::StripMayWrite
        // without raising writable_vmas, so a concurrent F_ADD_SEALS(F_SEAL_WRITE)
        // inside the seam returns Ok (not a transient Busy) and mprotect(PROT_WRITE)
        // on the resulting stripped mapping fails with Access (-EACCES).
        let inode2 = tmpfs::new_memfd(b"det-strip", MemfdSealing::AllowSealing).map_err(|_| "new_memfd2")?;
        inode2.truncate(P).map_err(|_| "truncate2")?;
        tmpfs::add_seals(&*inode2, Seals::FUTURE_WRITE).map_err(|_| "future write")?;
        let path2 = tmpfs::memfd_path(&*inode2).ok_or("memfd_path2")?;
        let of2 = OpenFile::<crate::vfs::KernelVfsLock<u64>>::new_unchecked_flags(
            Arc::clone(&inode2),
            path2,
            OpenFlags::from_bits(OpenFlags::O_RDWR),
        )
        .map_err(|_| "openfile2")?;
        let mut strip_hook_res = None;
        let strip_va = space
            .mmap_file_with_seal_hook(
                MapPlace::Hint(None),
                P,
                Prot::READ,
                MappedFile::of(&of2, true),
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
                || {
                    strip_hook_res = Some(tmpfs::add_seals(&*inode2, Seals::WRITE));
                },
            )
            .map_err(|_| "strip mmap")?;
        kassert_eq!(strip_hook_res, Some(Ok(())));
        kassert_eq!(tmpfs::get_seals(&*inode2), Ok(Seals::FUTURE_WRITE.union(Seals::WRITE)));
        let tmp2 = tmpfs::as_tmpfs(&*inode2).ok_or("TmpfsInode2")?;
        kassert_eq!(tmp2.mappers().writable_vmas(), 0);
        kassert_eq!(
            space.mprotect(strip_va, P, Prot::READ | Prot::WRITE),
            Err(UserVmError::Vm(lumen_vm::VmError::Access))
        );
        space.teardown();
        Ok(())
    }
);

crate::ktest!(
    fn mem_large_write_stops_on_fatal_signal() {
        // #597: with regular-file writes capped at MAX_RW_COUNT, multi-chunk
        // writes (`write_chunks_from_user`, `write`, `pwrite64`, `sendfile`,
        // `copy_file_range`) check for a pending fatal signal per chunk and
        // stop after the first chunk (partial count) or return `-EINTR` if
        // nothing was written yet.
        use super::super::at;
        use super::super::fd::{FILE_CHUNK, ktest_user_path, sys_write, write_chunks_from_user};
        use super::super::io::{sys_copy_file_range, sys_pwrite64, sys_sendfile};
        use super::super::meta::sys_ftruncate;
        use super::sys_memfd_create;
        use crate::linux::process::send_current_process_signal;
        use lumen_signal::Signal;

        in_test_process(|_| {
            let big_va = sys_mmap(0, 16 * P, READ, PRIVATE | u64::from(general::MAP_ANONYMOUS), u64::MAX, 0);
            kassert!(big_va < (1u64 << 47));

            // 1. A SIGKILL delivered during chunk 0 stops a 64 KiB write after
            //    the first 4 KiB chunk (returning partial count `FILE_CHUNK`).
            let mut chunks = 0usize;
            let partial_res = write_chunks_from_user(big_va, 16 * FILE_CHUNK, |_done, chunk| {
                chunks += 1;
                if chunks == 1 {
                    send_current_process_signal(Signal::KILL);
                }
                Ok(chunk.len())
            });
            kassert_eq!(partial_res, Ok(FILE_CHUNK as u64));
            kassert_eq!(chunks, 1);

            // 2. With SIGKILL already pending, `write`, `pwrite64`, `sendfile`,
            //    and `copy_file_range` return `-EINTR` without moving bytes.
            let name = ktest_user_path(0, b"kill-write")?;
            let src: Fd = at::reg(sys_memfd_create(name, 0));
            let dst: Fd = at::reg(sys_memfd_create(name, 0));
            kassert!(src.raw() >= 3 && dst.raw() >= 3);
            kassert_eq!(sys_ftruncate(src, 16 * P), 0);
            kassert_eq!(sys_write(dst, at::reg(big_va), 16 * P), e(errno::EINTR));
            kassert_eq!(sys_pwrite64(dst, at::reg(big_va), 16 * P, 0), e(errno::EINTR));
            let off_in = KTEST_USER_VA + 8192;
            let off_out = KTEST_USER_VA + 8200;
            copy_to_user(off_in, &0i64.to_ne_bytes()).map_err(|_| "copy off_in")?;
            copy_to_user(off_out, &0i64.to_ne_bytes()).map_err(|_| "copy off_out")?;
            kassert_eq!(sys_sendfile(dst, src, at::reg(off_in), 16 * P), e(errno::EINTR));
            kassert_eq!(sys_copy_file_range(src, at::reg(off_in), dst, at::reg(off_out), 16 * P, 0), e(errno::EINTR));

            kassert_eq!(sys_close(dst), 0);
            kassert_eq!(sys_close(src), 0);
            kassert_eq!(sys_munmap(big_va, 16 * P), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mem_memfd_seal_write_races_mmap_atomically() {
        // #597: SMP smoke test for concurrent mmap(MAP_SHARED|PROT_WRITE) and
        // F_ADD_SEALS(F_SEAL_WRITE) on the same memfd (never both succeed; see
        // `mem_memfd_mmap_blocks_seal_write_deterministically` for the
        // deterministic seam check).
        use crate::mm::user_vm::{AddressSpace, MapLock, MappedFile, Sharing};
        use crate::sched;
        use crate::vfs::tmpfs::{self, MemfdSealing, Seals};
        use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
        use lumen_vfs::OpenFile;
        use lumen_vm::{MapPlace, Prot};

        const ROUNDS: usize = 64;
        let here = crate::arch::cpu_index();
        let peer =
            (0..crate::arch::MAX_CPUS).find(|&c| c != here && crate::smp::online_lapic_id(c).is_some()).unwrap_or(here);
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);

        for round in 0..ROUNDS {
            let inode = tmpfs::new_memfd(b"race", MemfdSealing::AllowSealing).map_err(|_| "new_memfd")?;
            inode.truncate(P).map_err(|_| "truncate")?;
            let path = tmpfs::memfd_path(&*inode).ok_or("memfd_path")?;
            let of = OpenFile::<crate::vfs::KernelVfsLock<u64>>::new_unchecked_flags(
                Arc::clone(&inode),
                path,
                OpenFlags::from_bits(OpenFlags::O_RDWR),
            )
            .map_err(|_| "openfile")?;
            let mf = MappedFile::of(&of, true);

            let ready = AtomicBool::new(false);
            let go = AtomicBool::new(false);
            let seal_outcome = AtomicU8::new(0); // 1 = Ok, 2 = Busy
            let inode_b = Arc::clone(&inode);
            let same_cpu = peer == here;

            let map_res = sched::scope(|s| -> Result<Result<u64, crate::mm::user_vm::UserVmError>, &'static str> {
                s.spawn_on(peer, "memfd-seal", || {
                    ready.store(true, Ordering::Release);
                    while !go.load(Ordering::Acquire) {
                        if same_cpu {
                            sched::yield_now();
                        } else {
                            core::hint::spin_loop();
                        }
                    }
                    let res = match tmpfs::add_seals(&*inode_b, Seals::WRITE) {
                        Ok(()) => 1,
                        Err(lumen_vfs::VfsError::Busy) => 2,
                        Err(_) => 3,
                    };
                    seal_outcome.store(res, Ordering::Release);
                })
                .map_err(|_| "spawn memfd-seal")?;
                while !ready.load(Ordering::Acquire) {
                    if same_cpu {
                        sched::yield_now();
                    } else {
                        core::hint::spin_loop();
                    }
                }
                go.store(true, Ordering::Release);
                if round & 1 == 1 {
                    sched::yield_now();
                }
                Ok(space.mmap_file(
                    MapPlace::Hint(None),
                    P,
                    Prot::READ | Prot::WRITE,
                    mf,
                    0,
                    Sharing::Shared,
                    MapLock::UNLIMITED,
                ))
            })
            .map_err(|_| "scope")??;

            let sealed = seal_outcome.load(Ordering::Acquire);
            kassert!(sealed == 1 || sealed == 2);
            match (map_res, sealed) {
                (Ok(va), 2) => {
                    // mmap won; F_SEAL_WRITE returned EBUSY and did not apply.
                    kassert_eq!(tmpfs::get_seals(&*inode), Ok(Seals::NONE));
                    space.munmap(va, P).map_err(|_| "munmap")?;
                }
                (Err(crate::mm::user_vm::UserVmError::Permission), 1) => {
                    // F_SEAL_WRITE won; mmap returned EPERM without raising writable_vmas.
                    kassert_eq!(tmpfs::get_seals(&*inode), Ok(Seals::WRITE));
                }
                (Ok(va), 1) => {
                    let _ = space.munmap(va, P);
                    return Err("mmap and F_SEAL_WRITE both succeeded");
                }
                (Err(_), 2) => {
                    return Err("mmap failed with non-seal error while F_SEAL_WRITE returned EBUSY");
                }
                _ => return Err("unexpected race outcome"),
            }
            let tmp = tmpfs::as_tmpfs(&*inode).ok_or("TmpfsInode")?;
            kassert_eq!(tmp.mappers().writable_vmas(), 0);
        }
        space.teardown();
        Ok(())
    }
);
