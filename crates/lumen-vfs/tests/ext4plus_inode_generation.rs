//! Host tests for the vendored `ext4plus` unique `i_generation` patch (#658):
//! new inodes receive unique non-zero generations from the per-volume counter
//! across creation, free + inode-number reuse, seeding, and wraparound past 0.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ext4plus::dir::Dir;
use ext4plus::inode::{Inode, InodeCreationOptions, InodeFlags, InodeMode};
use ext4plus::{DirEntryName, Ext4, Ext4Read, Ext4Write, FileType};

type BoxedErr = Box<dyn std::error::Error + Send + Sync + 'static>;

#[derive(Clone)]
struct MemImage(Arc<Mutex<Vec<u8>>>);

#[derive(Debug)]
struct BoundsErr;

impl std::fmt::Display for BoundsErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("out of bounds")
    }
}

impl std::error::Error for BoundsErr {}

impl Ext4Read for MemImage {
    fn read(&self, start_byte: u64, dst: &mut [u8]) -> Result<(), BoxedErr> {
        let start = start_byte as usize;
        let guard = self.0.lock().unwrap();
        let slice = guard.get(start..start + dst.len()).ok_or_else(|| Box::new(BoundsErr) as BoxedErr)?;
        dst.copy_from_slice(slice);
        Ok(())
    }
}

impl Ext4Write for MemImage {
    fn write(&self, start_byte: u64, src: &[u8]) -> Result<(), BoxedErr> {
        let start = start_byte as usize;
        let mut guard = self.0.lock().unwrap();
        let slice = guard.get_mut(start..start + src.len()).ok_or_else(|| Box::new(BoundsErr) as BoxedErr)?;
        slice.copy_from_slice(src);
        Ok(())
    }
}

fn new_regular_opts() -> InodeCreationOptions {
    InodeCreationOptions {
        file_type: FileType::Regular,
        mode: InodeMode::S_IFREG | InodeMode::from_bits_retain(0o644),
        uid: 0,
        gid: 0,
        time: Duration::from_secs(1_700_000_000),
        flags: InodeFlags::empty(),
    }
}

#[test]
fn ext4plus_assigns_unique_generations_across_create_free_reuse_and_wrap() {
    let raw = include_bytes!("../../../kernel/src/vfs/testdata/unsigned-hash.ext4").to_vec();
    let img = MemImage(Arc::new(Mutex::new(raw)));

    let fs = Ext4::load_with_writer(Box::new(img.clone()), Some(Box::new(img.clone()))).expect("load ext4");
    fs.seed_generation(0xffff_fffe);
    assert_eq!(fs.current_generation(), 0xffff_fffe);

    let root_inode = fs.read_root_inode().expect("read root");
    let mut root_dir = Dir::open_inode(&fs, root_inode).expect("open root");

    // 1. Create first file: gets 0xffff_fffe.
    let mut a = fs.create_inode(new_regular_opts()).expect("create a");
    let a_ino = a.index;
    let a_gen = a.generation();
    assert_eq!(a_gen, 0xffff_fffe);
    root_dir.link(DirEntryName::try_from("gen_a").unwrap(), &mut a).expect("link a");
    assert_eq!(Inode::read(&fs, a_ino).expect("reread a").generation(), a_gen);

    // 2. Unlink a (freeing `a_ino`) and immediately create b: reuses `a_ino`
    //    with a distinct generation (0xffff_ffff).
    let a_disk = Inode::read(&fs, a_ino).expect("read a before unlink");
    root_dir.unlink(DirEntryName::try_from("gen_a").unwrap(), a_disk).expect("unlink a");

    let mut b = fs.create_inode(new_regular_opts()).expect("create b");
    assert_eq!(b.index, a_ino, "expected ext4plus to reuse freed inode slot");
    let b_gen = b.generation();
    assert_eq!(b_gen, 0xffff_ffff);
    assert_ne!(b_gen, a_gen);
    root_dir.link(DirEntryName::try_from("gen_b").unwrap(), &mut b).expect("link b");

    // 3. Next allocation wraps past 0 and skips 0 (gets 1).
    let mut c = fs.create_inode(new_regular_opts()).expect("create c");
    let c_gen = c.generation();
    assert_eq!(c_gen, 1);
    assert_ne!(c_gen, 0);
    root_dir.link(DirEntryName::try_from("gen_c").unwrap(), &mut c).expect("link c");

    // 4. Reload from storage and confirm both persisted `i_generation` values read back intact.
    let reloaded = Ext4::load_with_writer(Box::new(img), None).expect("reload ext4");
    assert_eq!(Inode::read(&reloaded, b.index).expect("read b").generation(), b_gen);
    assert_eq!(Inode::read(&reloaded, c.index).expect("read c").generation(), c_gen);
}
