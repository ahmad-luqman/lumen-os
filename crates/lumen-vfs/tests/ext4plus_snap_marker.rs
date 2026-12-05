//! Host test for the vendored `ext4plus` snapshot base marker (#655):
//! `Superblock::set_lumen_snap_marker` + `Superblock::write` preserves the
//! 32-byte marker at `0x3d8..0x3f8` and recomputes `s_checksum` cleanly.

use std::sync::{Arc, Mutex};

use ext4plus::{Ext4, Ext4Read, Ext4Write};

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

#[test]
fn ext4plus_superblock_preserves_lumen_snap_marker_and_checksum() {
    let raw = include_bytes!("../../../kernel/src/vfs/testdata/unsigned-hash.ext4").to_vec();
    let img = MemImage(Arc::new(Mutex::new(raw)));

    let fs = Ext4::load_with_writer(Box::new(img.clone()), Some(Box::new(img.clone()))).expect("load ext4");
    let mut marker = [0u8; 32];
    marker[0..8].copy_from_slice(b"LUMBASE\0");
    marker[8..24].copy_from_slice(&[0x5a; 16]);
    marker[24..28].copy_from_slice(&0x1234_5678u32.to_le_bytes());

    // Update marker and flush superblock through ext4plus.
    fs.superblock().set_lumen_snap_marker(marker);
    fs.superblock().write(&fs).expect("write superblock");

    let sb_off = 1024;
    {
        let bytes = img.0.lock().unwrap();
        assert_eq!(&bytes[sb_off + 0x3d8..sb_off + 0x3f8], &marker);
    }

    // Reload and write again: marker must survive load + subsequent superblock write,
    // and checksum validation inside Ext4::load must succeed.
    let reloaded = Ext4::load_with_writer(Box::new(img.clone()), Some(Box::new(img.clone()))).expect("reload ext4");
    reloaded.superblock().write(&reloaded).expect("rewrite superblock");
    {
        let bytes = img.0.lock().unwrap();
        assert_eq!(&bytes[sb_off + 0x3d8..sb_off + 0x3f8], &marker);
    }

    // Clear marker and reload cleanly.
    reloaded.superblock().set_lumen_snap_marker([0u8; 32]);
    reloaded.superblock().write(&reloaded).expect("clear superblock");
    {
        let bytes = img.0.lock().unwrap();
        assert_eq!(&bytes[sb_off + 0x3d8..sb_off + 0x3f8], &[0u8; 32]);
    }
    Ext4::load_with_writer(Box::new(img), None).expect("reload cleared ext4");

    // Also verify METADATA_CHECKSUMS superblock checksum recomputation on write:
    // enable METADATA_CSUM (0x0400), compute s_checksum and group 0's BGD checksum,
    // then verify writing a marker produces a superblock that Ext4::load validates.
    let crc32c_raw = |seed: u32, data: &[u8]| -> u32 {
        let mut c = seed;
        for &b in data {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = if (c & 1) != 0 { (c >> 1) ^ 0x82f6_3b78 } else { c >> 1 };
            }
        }
        c
    };
    let mut raw_csum = include_bytes!("../../../kernel/src/vfs/testdata/unsigned-hash.ext4").to_vec();
    let ro_compat_off = sb_off + 0x64;
    let ro_compat = u32::from_le_bytes(raw_csum[ro_compat_off..ro_compat_off + 4].try_into().unwrap()) | 0x0400;
    raw_csum[ro_compat_off..ro_compat_off + 4].copy_from_slice(&ro_compat.to_le_bytes());
    let sb_csum = crc32c_raw(!0u32, &raw_csum[sb_off..sb_off + 0x3fc]);
    raw_csum[sb_off + 0x3fc..sb_off + 0x400].copy_from_slice(&sb_csum.to_le_bytes());
    // Compute group 0 BGD checksum (block 1 = offset 4096, 64-byte descriptor, seed = crc32c(!0, uuid)).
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
    let csum_fs =
        Ext4::load_with_writer(Box::new(csum_img.clone()), Some(Box::new(csum_img.clone()))).expect("load csum ext4");
    csum_fs.superblock().set_lumen_snap_marker(marker);
    csum_fs.superblock().write(&csum_fs).expect("write csum superblock");
    // Corrupting the marker without updating checksum must fail load; written image must pass load.
    Ext4::load_with_writer(Box::new(csum_img.clone()), None).expect("reload csum ext4");
    {
        let mut bytes = csum_img.0.lock().unwrap();
        assert_eq!(&bytes[sb_off + 0x3d8..sb_off + 0x3f8], &marker);
        bytes[sb_off + 0x3d8] ^= 0xff;
    }
    assert!(Ext4::load_with_writer(Box::new(csum_img), None).is_err());
}
