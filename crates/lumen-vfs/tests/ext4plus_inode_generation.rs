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
    root_dir.link(DirEntryName::try_from("gen_c").unwrap(), &mut c).expect("link c");

    // 4. Pin the raw on-disk `i_generation` field at offset 0x64 of inode `b`.
    {
        let bytes = img.0.lock().unwrap();
        let sb_off = 1024;
        let block_size = 1024usize << u32::from_le_bytes(bytes[sb_off + 0x18..sb_off + 0x1c].try_into().unwrap());
        let inode_size = u16::from_le_bytes(bytes[sb_off + 0x58..sb_off + 0x5a].try_into().unwrap()) as usize;
        let bgd_off = if block_size == 1024 { 2048 } else { block_size };
        let itable_lo = u32::from_le_bytes(bytes[bgd_off + 0x08..bgd_off + 0x0c].try_into().unwrap()) as usize;
        let b_off = itable_lo * block_size + (b.index.get() as usize - 1) * inode_size;
        let raw_gen = u32::from_le_bytes(bytes[b_off + 0x64..b_off + 0x68].try_into().unwrap());
        assert_eq!(raw_gen, b_gen);
    }

    // 5. Verify zero-alloc `prepare_reload`/`reload_in_place` and `Inode::read_into`
    //    preserve `next_generation` and read back persisted generations cleanly.
    drop(root_dir);
    let mut fs = fs;
    let mut scratch = fs.prepare_reload().expect("prepare_reload");
    let gen_before_reload = fs.current_generation();
    fs.reload_in_place(&mut scratch).expect("reload_in_place");
    assert_eq!(fs.current_generation(), gen_before_reload);
    let buf = scratch.take_inode_buf();
    let b_reloaded = Inode::read_into(&fs, b.index, buf).expect("read_into b");
    assert_eq!(b_reloaded.generation(), b_gen);
    let buf = b_reloaded.into_raw_buf();
    let c_reloaded = Inode::read_into(&fs, c.index, buf).expect("read_into c");
    assert_eq!(c_reloaded.generation(), c_gen);
    scratch.put_inode_buf(c_reloaded.into_raw_buf());

    // 6. Verify `metadata_csum` seeds the inode checksum with `i_generation` (kills mutant G1).
    let crc32c_raw = |seed: u32, data: &[u8]| -> u32 {
        let mut crc = seed;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if (crc & 1) != 0 { (crc >> 1) ^ 0x82f6_3b78 } else { crc >> 1 };
            }
        }
        crc
    };
    let mut raw_csum = include_bytes!("../../../kernel/src/vfs/testdata/unsigned-hash.ext4").to_vec();
    let sb_off = 1024;
    let ro_compat_off = sb_off + 0x64;
    let ro_compat = u32::from_le_bytes(raw_csum[ro_compat_off..ro_compat_off + 4].try_into().unwrap()) | 0x0400;
    raw_csum[ro_compat_off..ro_compat_off + 4].copy_from_slice(&ro_compat.to_le_bytes());
    let sb_csum = crc32c_raw(!0u32, &raw_csum[sb_off..sb_off + 0x3fc]);
    raw_csum[sb_off + 0x3fc..sb_off + 0x400].copy_from_slice(&sb_csum.to_le_bytes());
    let uuid = &raw_csum[sb_off + 0x68..sb_off + 0x78];
    let bgd_seed = crc32c_raw(!0u32, uuid);
    let block_size = 1024usize << u32::from_le_bytes(raw_csum[sb_off + 0x18..sb_off + 0x1c].try_into().unwrap());
    let bgd_off = if block_size == 1024 { 2048 } else { block_size };
    let desc_size = u16::from_le_bytes(raw_csum[sb_off + 0xfe..sb_off + 0x100].try_into().unwrap()) as usize;
    let desc_size = if desc_size == 0 { 32 } else { desc_size };
    let mut bgd = raw_csum[bgd_off..bgd_off + desc_size].to_vec();
    bgd[0x1e..0x20].fill(0);
    let mut bgd_c = crc32c_raw(bgd_seed, &0u32.to_le_bytes());
    bgd_c = crc32c_raw(bgd_c, &bgd);
    raw_csum[bgd_off + 0x1e..bgd_off + 0x20].copy_from_slice(&((bgd_c & 0xffff) as u16).to_le_bytes());

    let csum_img = MemImage(Arc::new(Mutex::new(raw_csum)));
    let csum_fs = Ext4::load_with_writer(Box::new(csum_img.clone()), Some(Box::new(csum_img))).expect("load csum ext4");
    csum_fs.seed_generation(0x1234_5678);
    let created = csum_fs.create_inode(new_regular_opts()).expect("create csum inode");
    assert_eq!(created.generation(), 0x1234_5678);
    let reread = Inode::read(&csum_fs, created.index).expect("csum inode must pass checksum verification");
    assert_eq!(reread.generation(), 0x1234_5678);
}
