//! Flat, immutable files backed by reserved Limine modules. Only read
//! copies leave bootfs, including for exec. No module owns a cache page.
use crate::linux::modules::BootModule;
use crate::sync::SleepMutex;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use lumen_vfs::{
    AdvisoryLocks, DevId, DirEntry, FileSystem, Ino, InodeType, Metadata, SetTime, VfsError, VfsInode, next_lock_id,
    pseudo::fill_readdir,
};

const DEV: DevId = DevId::makedev(0, 12);
pub(super) struct Bootfs(Arc<Node>);

impl Bootfs {
    /// Reject a broken set as a unit, before devfs exposes a mountpoint.
    pub(super) fn new(modules: impl IntoIterator<Item = Result<BootModule, &'static str>>) -> Option<Arc<Self>> {
        match Self::parse(modules) {
            Ok(files) if files.is_empty() => None,
            Ok(files) => Some(Arc::new(Self(Node::new(1, 0o500, Contents::Directory(files))))),
            Err(why) => {
                log::warn!(target: "bootfs", "{why}, no /dev/boot");
                None
            }
        }
    }

    fn parse(modules: impl IntoIterator<Item = Result<BootModule, &'static str>>) -> Result<Files, &'static str> {
        let mut files = Files::new();
        for module in modules {
            let BootModule { name, bytes } = module?;
            let (mode, name) =
                name.strip_prefix("bootfs:").and_then(|s| s.split_once(':')).ok_or("invalid module tag")?;
            let mode = match mode {
                "0500" => 0o500,
                "0400" => 0o400,
                _ => return Err("invalid module mode"),
            };
            if !(1..=255).contains(&name.len())
                || matches!(name, "." | "..")
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err("invalid module name");
            }
            if files.iter().any(|(seen, _)| *seen == name) {
                return Err("duplicate module name");
            }
            files.push((name, Node::new(files.len() as u64 + 2, mode, Contents::File(bytes))));
        }
        Ok(files)
    }
}

impl FileSystem for Bootfs {
    fn dev_id(&self) -> DevId {
        DEV
    }
    fn name(&self) -> &'static str {
        "bootfs"
    }
    fn root_inode(&self) -> Arc<dyn VfsInode> {
        self.0.clone()
    }
    fn sync(&self) -> Result<(), VfsError> {
        Ok(())
    }
    fn read_only(&self) -> bool {
        true
    }
}

type Files = Vec<(&'static str, Arc<Node>)>;
enum Contents {
    Directory(Files),
    File(&'static [u8]),
}

struct Node {
    ino: Ino,
    mode: u16,
    contents: Contents,
    this: Weak<Node>,
    lock_id: u64,
    opens: AtomicU32,
    locks: SleepMutex<AdvisoryLocks>,
}

impl Node {
    fn new(ino: Ino, mode: u16, contents: Contents) -> Arc<Self> {
        Arc::new_cyclic(|this| Self {
            ino,
            mode,
            contents,
            this: this.clone(),
            lock_id: next_lock_id(),
            opens: AtomicU32::new(0),
            locks: SleepMutex::new(AdvisoryLocks::new()),
        })
    }
}

impl VfsInode for Node {
    fn lock_id(&self) -> u64 {
        self.lock_id
    }
    fn dev_id(&self) -> DevId {
        DEV
    }
    fn ino(&self) -> Ino {
        self.ino
    }
    fn inode_type(&self) -> InodeType {
        match self.contents {
            Contents::Directory(_) => InodeType::Dir,
            Contents::File(_) => InodeType::File,
        }
    }
    fn open_count(&self) -> u32 {
        self.opens.load(Ordering::Acquire)
    }
    fn inc_open_count(&self) {
        self.opens.fetch_add(1, Ordering::AcqRel);
    }
    fn dec_open_count(&self) -> u32 {
        self.opens.fetch_sub(1, Ordering::AcqRel) - 1
    }
    fn with_locks_mut(&self, f: &mut dyn FnMut(&mut AdvisoryLocks)) -> Result<(), VfsError> {
        f(&mut self.locks.lock());
        Ok(())
    }
    fn stat(&self) -> Result<Metadata, VfsError> {
        let (size, nlink) = match self.contents {
            Contents::Directory(_) => (0, 2),
            Contents::File(bytes) => (bytes.len() as u64, 1),
        };
        Ok(Metadata {
            dev: DEV,
            ino: self.ino,
            inode_type: self.inode_type(),
            mode: self.mode,
            nlink,
            uid: 0,
            gid: 0,
            rdev: DevId::makedev(0, 0),
            size,
            blksize: 4096,
            blocks: size.div_ceil(512),
            atime: Default::default(),
            mtime: Default::default(),
            ctime: Default::default(),
        })
    }
    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn VfsInode>, VfsError> {
        let Contents::Directory(files) = &self.contents else { return Err(VfsError::NotDir) };
        if matches!(name, b"." | b"..") {
            return Ok(self.this.upgrade().ok_or(VfsError::NoEnt)?);
        }
        let (_, file) = files.iter().find(|(n, _)| n.as_bytes() == name).ok_or(VfsError::NoEnt)?;
        Ok(file.clone())
    }
    fn readdir(&self, cursor: u64, out: &mut Vec<DirEntry>, max: usize) -> Result<(), VfsError> {
        let Contents::Directory(files) = &self.contents else { return Err(VfsError::NotDir) };
        let entries = [(1, InodeType::Dir, "."), (1, InodeType::Dir, "..")]
            .into_iter()
            .chain(files.iter().map(|(name, node)| (node.ino, InodeType::File, *name)));
        fill_readdir(out, cursor, max, (0..).zip(entries));
        Ok(())
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let Contents::File(data) = self.contents else { return Err(VfsError::IsDir) };
        let tail = data.get(offset as usize..).unwrap_or_default();
        let n = tail.len().min(buf.len());
        buf[..n].copy_from_slice(&tail[..n]);
        Ok(n)
    }
    fn read_page(&self, index: u64, buf: &mut [u8; 4096]) -> Result<usize, VfsError> {
        let n = self.read_at(index.checked_mul(4096).ok_or(VfsError::Inval)?, buf)?;
        buf[n..].fill(0);
        Ok(n)
    }
    lumen_vfs::fixed_namespace_ops!();
    fn readlink(&self) -> Result<Vec<u8>, VfsError> {
        Err(VfsError::Inval)
    }
    fn write_at(&self, _: u64, _: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::RoFs)
    }
    fn write_page(&self, _: u64, _: &[u8]) -> Result<(), VfsError> {
        Err(VfsError::RoFs)
    }
    fn truncate(&self, _: u64) -> Result<(), VfsError> {
        Err(VfsError::RoFs)
    }
    fn set_mode(&self, _: u16) -> Result<(), VfsError> {
        Err(VfsError::RoFs)
    }
    fn set_owner(&self, _: Option<u32>, _: Option<u32>) -> Result<(), VfsError> {
        Err(VfsError::RoFs)
    }
    fn set_times(&self, _: SetTime, _: SetTime) -> Result<(), VfsError> {
        Err(VfsError::RoFs)
    }
    fn sync(&self, _: bool) -> Result<(), VfsError> {
        Ok(())
    }
}

#[cfg(feature = "ktest")]
static FIXTURES: [BootModule; 3] = [
    BootModule { name: "bootfs:0500:Run-1_a.b", bytes: b"program" },
    BootModule {
        name: "bootfs:0400:data",
        bytes: &{
            let mut bytes = [0x55; 4100];
            bytes[4096] = 0xaa;
            bytes
        },
    },
    BootModule { name: "bootfs:0400:empty", bytes: b"" },
];

crate::ktest!(
    fn boot_module_names() {
        use crate::{kassert, kassert_eq, klog, linux::modules};
        kassert!(Bootfs::new([]).is_none());
        kassert!(super::devfs::Devfs::for_boot(false).root_inode().lookup(b"boot").is_err());
        kassert!(super::devfs::Devfs::for_boot(true).root_inode().lookup(b"boot").is_ok());
        let fs = Bootfs::new(FIXTURES.map(Ok)).ok_or("valid modules")?;
        let root = fs.root_inode();
        let stat = root.stat().map_err(|_| "stat root")?;
        kassert_eq!((stat.ino, stat.mode, stat.uid, stat.gid, stat.inode_type), (1, 0o500, 0, 0, InodeType::Dir));
        let mut entries = Vec::new();
        root.readdir(0, &mut entries, 3).map_err(|_| "list")?;
        kassert_eq!(entries.len(), 3);
        root.readdir(entries[2].next_cursor, &mut entries, 10).map_err(|_| "resume")?;
        kassert_eq!(entries.len(), 5);
        for (i, (name, mode, size)) in
            [(".", 0o500, 0), ("..", 0o500, 0), ("Run-1_a.b", 0o500, 7), ("data", 0o400, 4100), ("empty", 0o400, 0)]
                .into_iter()
                .enumerate()
        {
            let inode = root.lookup(name.as_bytes()).map_err(|_| "lookup")?;
            let st = inode.stat().map_err(|_| "stat")?;
            kassert_eq!((st.uid, st.gid, st.mode, st.size), (0, 0, mode, size));
            kassert_eq!((st.dev, st.ino, st.inode_type), (DEV, i.max(1) as u64, entries[i].inode_type));
            kassert_eq!(entries[i].name.as_slice(), name.as_bytes());
            kassert_eq!(entries[i].ino, st.ino);
            kassert!(Arc::ptr_eq(&inode, &root.lookup(name.as_bytes()).map_err(|_| "repeat")?));
        }
        let long = concat!(
            "bootfs:0400:",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        kassert!(Bootfs::new([Ok(BootModule { name: &long[..long.len() - 1], bytes: b"" })]).is_some());
        let mut log = alloc::vec![0; klog::RING_BYTES];
        let record = |raw| modules::tagged_record(raw, Ok(b""));
        for (bad, why) in [
            (record(b"bootfs:0400:."), "invalid module name"),
            (record(b"bootfs:0400:.."), "invalid module name"),
            (record(b"bootfs:0400:"), "invalid module name"),
            (record(long.as_bytes()), "invalid module name"),
            (record(b"bootfs:0400:a/b"), "invalid module name"),
            (record(b"bootfs:0400:a:b"), "invalid module name"),
            (record(b"bootfs:0400:\xc3\xa9"), "invalid module name"),
            (record(b"bootfs:0400:\xff"), "invalid module encoding"),
            (record(b"bootfs:0400:Run-1_a.b"), "duplicate module name"),
            (record(b"bootfs:500:x"), "invalid module mode"),
            (record(b"bootfs:0600:x"), "invalid module mode"),
            (record(b"bootfs:0400"), "invalid module tag"),
            (modules::checked_len(0, 1).map(|_| FIXTURES[1]), "invalid module range"),
            (modules::checked_len(u64::MAX, 2).map(|_| FIXTURES[1]), "invalid module range"),
            (modules::checked_len(1, u64::MAX).map(|_| FIXTURES[1]), "invalid module range"),
        ] {
            let (_, mark) = klog::with_line_lock(|| klog::copy_recent(&mut []));
            kassert!(Bootfs::new([Ok(FIXTURES[0]), bad]).is_none());
            let (n, written) = klog::with_line_lock(|| klog::copy_recent(&mut log));
            let start = n.checked_sub((written - mark) as usize).ok_or("lost log")?;
            let text = core::str::from_utf8(&log[start..n]).map_err(|_| "encoding")?;
            let mut warnings = text.lines().filter_map(|line| line.split_once("WARN  bootfs: ").map(|p| p.1));
            kassert_eq!(warnings.next(), Some(alloc::format!("{why}, no /dev/boot").as_str()));
            kassert_eq!(warnings.count(), 0);
        }
        Ok(())
    }
);

crate::ktest!(
    fn boot_module_reads() {
        use super::page_cache;
        use crate::{
            kassert, kassert_eq,
            mm::{self, frame, paging},
        };
        use lumen_mm::{PhysFrame, VirtAddr};
        let source_frames = || -> Result<Vec<PhysFrame>, &'static str> {
            let mut frames = Vec::new();
            for m in FIXTURES {
                if m.bytes.is_empty() {
                    continue;
                }
                let start = m.bytes.as_ptr() as u64;
                for page in ((start & !4095)..start + m.bytes.len() as u64).step_by(4096) {
                    let p = paging::translate(VirtAddr::new(page).ok_or("address")?).ok_or("mapping")?;
                    let frame = PhysFrame::from_u64(p.as_u64()).ok_or("alignment")?;
                    kassert!(!frame::is_allocated(frame));
                    frames.push(frame);
                }
            }
            Ok(frames)
        };
        let reserved = source_frames()?;
        let before = FIXTURES.map(|m| m.bytes.to_vec());
        {
            let fs = Bootfs::new(FIXTURES.map(Ok)).ok_or("modules")?;
            let root = fs.root_inode();
            let data = root.lookup(b"data").map_err(|_| "data")?;
            let empty = root.lookup(b"empty").map_err(|_| "empty")?;
            let mut buf = [7; 8];
            kassert_eq!(empty.read_at(0, &mut buf), Ok(0));
            kassert_eq!(data.read_at(u64::MAX, &mut buf), Ok(0));
            kassert_eq!(data.read_at(4094, &mut buf), Ok(6));
            kassert_eq!(buf, [0x55, 0x55, 0xaa, 0x55, 0x55, 0x55, 7, 7]);
            let copy = frame::alloc_owned().ok_or("copy")?;
            kassert!(frame::is_allocated(copy.frame()) && !reserved.contains(&copy.frame()));
            let ptr = mm::phys_to_virt(copy.frame().start()).as_mut_ptr::<[u8; 4096]>();
            // SAFETY: copy exclusively owns the disjoint 4 KiB HHDM page.
            let page = unsafe {
                ptr.write([7; 4096]);
                &mut *ptr
            };
            kassert_eq!(data.read_page(0, page), Ok(4096));
            kassert!(page.iter().all(|&b| b == 0x55));
            kassert_eq!(data.read_page(1, page), Ok(4));
            kassert_eq!(&page[..4], &[0xaa, 0x55, 0x55, 0x55]);
            kassert!(page[4..].iter().all(|&b| b == 0));
            kassert_eq!(empty.read_page(0, page), Ok(0));
            kassert!(page.iter().all(|&b| b == 0));
            kassert_eq!(data.read_page(1 << 52, page), Err(VfsError::Inval));
            kassert!(!page_cache::mappable(&*data));
            kassert_eq!(page_cache::mmap_page(&data, 0).err(), Some(VfsError::NoDev));
        }
        kassert_eq!(source_frames()?, reserved);
        for (m, bytes) in FIXTURES.into_iter().zip(before) {
            kassert_eq!(m.bytes, bytes.as_slice());
        }
        Ok(())
    }
);

crate::ktest!(
    fn boot_module_read_only() {
        use crate::{
            kassert, kassert_eq,
            linux::{errno, process::KernelFile},
            mm::user_vm::{AddressSpace, MapLock, MappedFile, Sharing, UserVmError},
        };
        use lumen_vm::{MapPlace, Prot};
        let fs = Bootfs::new(FIXTURES.map(Ok)).ok_or("modules")?;
        kassert!(fs.read_only());
        let root = fs.root_inode();
        let f = root.lookup(b"data").map_err(|_| "data")?;
        kassert_eq!(root.create(b"x", lumen_vfs::NewInode::root(0o600)).err(), Some(VfsError::RoFs));
        kassert_eq!(root.unlink(b"data"), Err(VfsError::RoFs));
        kassert_eq!(f.write_at(0, b"x"), Err(VfsError::RoFs));
        kassert_eq!(f.write_page(0, b"x"), Err(VfsError::RoFs));
        kassert_eq!(f.truncate(0), Err(VfsError::RoFs));
        kassert_eq!(f.set_mode(0o777), Err(VfsError::RoFs));
        kassert_eq!(f.set_owner(Some(1), None), Err(VfsError::RoFs));
        kassert_eq!(f.set_times(SetTime::Now, SetTime::Now), Err(VfsError::RoFs));
        let file =
            KernelFile::new_unchecked_flags(f, Arc::from(&b"/dev/boot/data"[..]), lumen_vfs::OpenFlags::from_bits(0))
                .map_err(|_| "open")?;
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let results = [Sharing::Private, Sharing::Shared].map(|sharing| {
            space
                .mmap_file(
                    MapPlace::Hint(None),
                    4096,
                    Prot::READ,
                    MappedFile::of(&file, false),
                    0,
                    sharing,
                    MapLock::UNLIMITED,
                )
                .map_err(UserVmError::to_errno)
        });
        space.teardown();
        kassert_eq!(results, [Err(errno::ENODEV); 2]);
        Ok(())
    }
);
