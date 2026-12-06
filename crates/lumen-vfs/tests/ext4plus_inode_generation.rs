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

#[test]
fn ext4plus_reload_in_place_rereads_descriptors_checks_geometry_and_clears_journal() {
    use ext4plus::ReloadPrepareError;
    use ext4plus::error::Ext4Error;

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

    let raw = include_bytes!("../../../kernel/src/vfs/testdata/unsigned-hash.ext4").to_vec();
    let img = MemImage(Arc::new(Mutex::new(raw.clone())));
    let mut fs = Ext4::load_with_writer(Box::new(img.clone()), Some(Box::new(img.clone()))).expect("load ext4");
    let mut scratch = fs.prepare_reload().expect("prepare_reload");

    // 1. Patch `bg_free_blocks_count` (offset 0x0c in group 0 descriptor) in the
    //    backing image, reload in place, and assert the new value is observed
    //    (kills mutant E1: dropping descriptor swap / superblock reload).
    let sb_off = 1024usize;
    let block_size = 1024usize << u32::from_le_bytes(raw[sb_off + 0x18..sb_off + 0x1c].try_into().unwrap());
    let bgd_off = if block_size == 1024 { 2048 } else { block_size };
    let old_free = fs.block_group_free_blocks_count(0).expect("group 0");
    let patched_free = old_free.checked_sub(1).expect("positive free blocks");
    {
        let mut bytes = img.0.lock().unwrap();
        bytes[bgd_off + 0x0c..bgd_off + 0x0e].copy_from_slice(&(patched_free as u16).to_le_bytes());
    }
    fs.reload_in_place(&mut scratch).expect("reload_in_place after bgd patch");
    assert_eq!(fs.block_group_free_blocks_count(0), Some(patched_free));

    // 2. Shared `Ext4` handle must fail with `Ext4Error::ReloadShared` (not `Readonly`).
    {
        let _extra = fs.clone();
        assert!(matches!(fs.reload_in_place(&mut scratch), Err(Ext4Error::ReloadShared)));
    }

    // 3. Patch `s_blocks_count` (offset 0x04 in superblock): `reload_in_place`
    //    must fail with the dedicated geometry mismatch error (not SuperblockMagic,
    //    kills mutant E2).
    {
        let mut bytes = img.0.lock().unwrap();
        let old_blocks = u32::from_le_bytes(bytes[sb_off + 0x04..sb_off + 0x08].try_into().unwrap());
        bytes[sb_off + 0x04..sb_off + 0x08].copy_from_slice(&(old_blocks - 1).to_le_bytes());
    }
    let geom_err = fs.reload_in_place(&mut scratch).expect_err("geometry change must fail");
    let geom_msg = format!("{geom_err}");
    assert!(geom_msg.contains("geometry"), "unexpected error: {geom_msg}");
    assert!(!geom_msg.contains("magic"), "must not misreport as SuperblockMagic: {geom_msg}");

    // 4. Clean `HAS_JOURNAL` (no `RECOVERY`): both `prepare_reload` and
    //    `reload_in_place` accept it.
    let mut clean_j_raw = raw.clone();
    let compat_off = sb_off + 0x5c;
    let compat = u32::from_le_bytes(clean_j_raw[compat_off..compat_off + 4].try_into().unwrap()) | 0x0004;
    clean_j_raw[compat_off..compat_off + 4].copy_from_slice(&compat.to_le_bytes());
    let clean_j_img = MemImage(Arc::new(Mutex::new(clean_j_raw)));
    let mut clean_j_fs =
        Ext4::load_with_writer(Box::new(clean_j_img.clone()), Some(Box::new(clean_j_img))).expect("load clean journal");
    let mut clean_scratch = clean_j_fs.prepare_reload().expect("clean HAS_JOURNAL prepares");
    clean_j_fs.reload_in_place(&mut clean_scratch).expect("clean HAS_JOURNAL reloads");

    // 5. Active recovery journal (`HAS_JOURNAL` + `RECOVERY`):
    //    - `prepare_reload` refuses with `ReloadPrepareError::RecoveryJournal`.
    //    - Clearing `RECOVERY` on disk and calling `reload_in_place` runs
    //      `inner.journal.clear()`, visibly dropping the journal's block
    //      replacement (kills mutant E4).
    let j_img = MemImage(Arc::new(Mutex::new(raw.clone())));
    let mut target_file_block = 0u64;
    let journal_ino_num: u32;
    {
        let writer_fs =
            Ext4::load_with_writer(Box::new(j_img.clone()), Some(Box::new(j_img.clone()))).expect("load writer fs");
        let root_inode = writer_fs.read_root_inode().expect("read root");
        let mut root_dir = Dir::open_inode(&writer_fs, root_inode).expect("open root");

        // Create target file containing `ONDISK!!` in its first data block.
        let mut target = writer_fs.create_inode(new_regular_opts()).expect("create target");
        let mut ondisk_blk = vec![0u8; block_size];
        ondisk_blk[..8].copy_from_slice(b"ONDISK!!");
        ext4plus::file::write_at(&writer_fs, &mut target, &ondisk_blk, 0).expect("write target");
        root_dir.link(DirEntryName::try_from("jtarget").unwrap(), &mut target).expect("link target");

        // Find the physical block backing `jtarget` by scanning for `ONDISK!!`.
        {
            let bytes = j_img.0.lock().unwrap();
            for blk in 1..(bytes.len() / block_size) {
                let off = blk * block_size;
                if &bytes[off..off + 8] == b"ONDISK!!" {
                    target_file_block = blk as u64;
                    break;
                }
            }
            assert_ne!(target_file_block, 0, "located target file block");
        }

        // Create a 4-block JBD2 journal file mapping `target_file_block` to a
        // replacement block starting with `JOURNAL!`.
        let uuid = [0x11u8; 16];
        let seq = 1u32;

        // Block 0: Journal superblock v2 (CHECKSUM_V3 | IS_64BIT, start = 1).
        let mut jb0 = vec![0u8; block_size];
        jb0[0..4].copy_from_slice(&0xc03b_3998u32.to_be_bytes()); // magic
        jb0[4..8].copy_from_slice(&4u32.to_be_bytes()); // SUPERBLOCK_V2
        jb0[0x0c..0x10].copy_from_slice(&(block_size as u32).to_be_bytes());
        jb0[0x18..0x1c].copy_from_slice(&seq.to_be_bytes()); // s_sequence
        jb0[0x1c..0x20].copy_from_slice(&1u32.to_be_bytes()); // s_start = block 1
        jb0[0x28..0x2c].copy_from_slice(&(0x02u32 | 0x10u32).to_be_bytes()); // IS_64BIT | CHECKSUM_V3
        jb0[0x30..0x40].copy_from_slice(&uuid);
        jb0[0x50] = 4; // CHECKSUM_TYPE_CRC32C
        let sb_csum = crc32c_raw(!0u32, &jb0[..1024]);
        jb0[0xfc..0x100].copy_from_slice(&sb_csum.to_be_bytes());

        // Block 2: Replacement data block (`JOURNAL!`).
        let mut jb2 = vec![0u8; block_size];
        jb2[..8].copy_from_slice(b"JOURNAL!");
        let mut data_csum = crc32c_raw(!0u32, &uuid);
        data_csum = crc32c_raw(data_csum, &seq.to_be_bytes());
        data_csum = crc32c_raw(data_csum, &jb2);

        // Block 1: Descriptor block with one tag (UUID_OMITTED | LAST_TAG).
        let mut jb1 = vec![0u8; block_size];
        jb1[0..4].copy_from_slice(&0xc03b_3998u32.to_be_bytes());
        jb1[4..8].copy_from_slice(&1u32.to_be_bytes()); // DESCRIPTOR
        jb1[8..12].copy_from_slice(&seq.to_be_bytes());
        jb1[12..16].copy_from_slice(&(target_file_block as u32).to_be_bytes());
        jb1[16..20].copy_from_slice(&(0x2u32 | 0x8u32).to_be_bytes()); // UUID_OMITTED | LAST_TAG
        jb1[20..24].copy_from_slice(&((target_file_block >> 32) as u32).to_be_bytes());
        jb1[24..28].copy_from_slice(&data_csum.to_be_bytes());
        let mut desc_csum = crc32c_raw(!0u32, &uuid);
        desc_csum = crc32c_raw(desc_csum, &jb1[..block_size - 4]);
        desc_csum = crc32c_raw(desc_csum, &0u32.to_be_bytes());
        jb1[block_size - 4..block_size].copy_from_slice(&desc_csum.to_be_bytes());

        // Block 3: Commit block.
        let mut jb3 = vec![0u8; block_size];
        jb3[0..4].copy_from_slice(&0xc03b_3998u32.to_be_bytes());
        jb3[4..8].copy_from_slice(&2u32.to_be_bytes()); // COMMIT
        jb3[8..12].copy_from_slice(&seq.to_be_bytes());
        let mut cmt_csum = crc32c_raw(!0u32, &uuid);
        cmt_csum = crc32c_raw(cmt_csum, &jb3);
        jb3[16..20].copy_from_slice(&cmt_csum.to_be_bytes());

        let mut jfile = writer_fs.create_inode(new_regular_opts()).expect("create journal file");
        let mut jbytes = Vec::with_capacity(4 * block_size);
        jbytes.extend_from_slice(&jb0);
        jbytes.extend_from_slice(&jb1);
        jbytes.extend_from_slice(&jb2);
        jbytes.extend_from_slice(&jb3);
        ext4plus::file::write_at(&writer_fs, &mut jfile, &jbytes, 0).expect("write journal");
        journal_ino_num = jfile.index.get();
        root_dir.link(DirEntryName::try_from("jfile").unwrap(), &mut jfile).expect("link journal");
    }

    // Set HAS_JOURNAL (compat 0x4), RECOVERY (incompat 0x4), and s_journal_inum (0xe0).
    let incompat_off = sb_off + 0x60;
    let journal_inum_off = sb_off + 0xe0;
    {
        let mut bytes = j_img.0.lock().unwrap();
        let compat = u32::from_le_bytes(bytes[compat_off..compat_off + 4].try_into().unwrap()) | 0x0004;
        let incompat = u32::from_le_bytes(bytes[incompat_off..incompat_off + 4].try_into().unwrap()) | 0x0004;
        bytes[compat_off..compat_off + 4].copy_from_slice(&compat.to_le_bytes());
        bytes[incompat_off..incompat_off + 4].copy_from_slice(&incompat.to_le_bytes());
        bytes[journal_inum_off..journal_inum_off + 4].copy_from_slice(&journal_ino_num.to_le_bytes());
    }

    let mut jfs = Ext4::load(Box::new(j_img.clone())).expect("load with active journal");
    // Journal is active: reading `/jtarget` returns the journaled replacement.
    let before_reload = jfs.read("/jtarget").expect("read journaled target");
    assert_eq!(&before_reload[..8], b"JOURNAL!");
    // `prepare_reload` refuses an active recovery journal before the commit point.
    assert!(matches!(jfs.prepare_reload(), Err(ReloadPrepareError::RecoveryJournal)));

    // Clear RECOVERY in the backing image (clean snapshot) and reload in place
    // using a scratch prepared from the clean geometry: `journal.clear()` must
    // drop the active journal mapping so `/jtarget` reads `ONDISK!!`.
    {
        let mut bytes = j_img.0.lock().unwrap();
        let incompat = u32::from_le_bytes(bytes[incompat_off..incompat_off + 4].try_into().unwrap()) & !0x0004;
        bytes[incompat_off..incompat_off + 4].copy_from_slice(&incompat.to_le_bytes());
    }
    jfs.reload_in_place(&mut clean_scratch).expect("reload_in_place clears journal");
    let after_reload = jfs.read("/jtarget").expect("read unjournaled target");
    assert_eq!(&after_reload[..8], b"ONDISK!!");
}
