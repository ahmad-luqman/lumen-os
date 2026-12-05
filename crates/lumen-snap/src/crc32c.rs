//! Software CRC-32C (Castagnoli, reflected polynomial `0x82F6_3B78`).
//!
//! Used for snapshot store headers, A/B layer tables, map pages, and base
//! superblock markers.

const POLY: u32 = 0x82F6_3B78;

const TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Update a running CRC-32C state (uninverted, starting from `0xFFFF_FFFF`).
pub fn update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xff) as usize;
        crc = (crc >> 8) ^ TABLE[idx];
    }
    crc
}

/// Standard RFC 3720 / iSCSI CRC-32C (init `0xFFFF_FFFF`, final XOR `0xFFFF_FFFF`).
pub fn crc32c(data: &[u8]) -> u32 {
    update(!0u32, data) ^ !0u32
}

/// ext4 superblock metadata checksum: CRC-32C without final bitwise invert
/// (matches Linux `ext4_chksum(~0, sb, offsetof(s_checksum))` and `ext4plus`).
pub fn ext4_sb_crc32c(data: &[u8]) -> u32 {
    update(!0u32, data)
}
