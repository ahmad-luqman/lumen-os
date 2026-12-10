//! Bounded GPT validation over caller-supplied sector reads.
#![no_std]

use core::fmt;

/// A GUID in GPT's mixed-endian byte representation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    /// Accept exactly the conventional 8-4-4-4-12 hexadecimal form.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.as_bytes();
        if text.len() != 36 {
            return None;
        }
        let mut bytes = [0; 16];
        let mut at = 0;
        for (i, byte) in bytes.iter_mut().enumerate() {
            if [4, 6, 8, 10].contains(&i) {
                if text[at] != b'-' {
                    return None;
                }
                at += 1;
            }
            let digit = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            *byte = digit(text[at])? * 16 + digit(text[at + 1])?;
            at += 2;
        }
        bytes[..4].reverse();
        bytes[4..6].reverse();
        bytes[6..8].reverse();
        Some(Self(bytes))
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, index) in [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15].into_iter().enumerate() {
            if [4, 6, 8, 10].contains(&i) {
                f.write_str("-")?;
            }
            write!(f, "{:02x}", self.0[index])?;
        }
        Ok(())
    }
}

/// Stable order for whole disks and their partitions, parameterized by a PCI address key.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct BlkAddr<P> {
    pub pci: P,
    pub namespace: u32,
    pub partition: u32,
}
impl<P: fmt::Display> fmt::Display for BlkAddr<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.pci)?;
        if self.namespace != 0 {
            write!(f, " n{}", self.namespace)?;
        }
        if self.partition != 0 {
            write!(f, " p{}", self.partition)?;
        }
        Ok(())
    }
}

/// A validated inclusive partition extent, retaining its one-based table index.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Partition {
    pub index: u32,
    pub type_guid: Guid,
    pub guid: Guid,
    pub first: u64,
    pub last: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Geometry,
    Io,
    Signature,
    Revision,
    HeaderSize,
    HeaderCrc,
    HeaderBounds,
    EntrySize,
    ArrayBounds,
    ArrayCrc,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Warning {
    AlternateLba,
    EntriesBeyond128,
    Invalid(u32),
    Duplicate(u32),
    Overlap(u32),
    Ignored(usize),
}

/// A valid GPT, including an empty table. Storage never depends on on-disk counts.
#[derive(Debug)]
pub struct Table {
    pub partitions: [Partition; 8],
    pub len: usize,
    pub recovered: bool,
    pub primary_error: Option<Error>,
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn crc_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    crc
}

/// CRC-32/ISO-HDLC, used by GPT headers and entry arrays.
pub fn crc32(bytes: &[u8]) -> u32 {
    !crc_update(!0, bytes)
}

/// Read primary GPT, falling back to the last LBA only after a protective MBR.
/// `scratch` must be exactly one logical sector (at least 512 bytes). The reader
/// fills that entire sector or returns an error. Disks under three sectors
/// return no table without I/O. No heap allocation occurs.
pub fn scan(
    sectors: u64,
    scratch: &mut [u8],
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), Error>,
    mut warn: impl FnMut(Warning),
) -> Result<Option<Table>, Error> {
    if scratch.len() < 512 || !scratch.len().is_power_of_two() {
        return Err(Error::Geometry);
    }
    if sectors < 3 {
        return Ok(None);
    }
    read(0, scratch)?;
    if scratch[510..512] != [0x55, 0xaa] || !(0..4).any(|i| scratch[446 + 16 * i + 4] == 0xee) {
        return Ok(None);
    }
    match header(sectors, 1, scratch, &mut read, &mut warn) {
        Ok(t) => Ok(Some(t)),
        Err(Error::Io) => Err(Error::Io),
        Err(primary) => {
            let mut t = match header(sectors, sectors - 1, scratch, &mut read, &mut warn) {
                Ok(t) => t,
                Err(Error::Io) => return Err(Error::Io),
                Err(_) => return Err(primary),
            };
            t.recovered = true;
            t.primary_error = Some(primary);
            Ok(Some(t))
        }
    }
}

fn header(
    sectors: u64,
    at: u64,
    b: &mut [u8],
    read: &mut impl FnMut(u64, &mut [u8]) -> Result<(), Error>,
    warn: &mut impl FnMut(Warning),
) -> Result<Table, Error> {
    read(at, b)?;
    if &b[..8] != b"EFI PART" {
        return Err(Error::Signature);
    }
    if u32_at(b, 8) >> 16 != 1 {
        return Err(Error::Revision);
    }
    let size = u32_at(b, 12) as usize;
    if !(92..=b.len()).contains(&size) {
        return Err(Error::HeaderSize);
    }
    let expected = u32_at(b, 16);
    b[16..20].fill(0);
    if crc32(&b[..size]) != expected {
        return Err(Error::HeaderCrc);
    }
    let first = u64_at(b, 40);
    let last = u64_at(b, 48);
    if u64_at(b, 24) != at || first <= 1 || first > last || last >= sectors - 1 {
        return Err(Error::HeaderBounds);
    }
    let alternate = u64_at(b, 32);
    let entries = u64_at(b, 72);
    let count = u32_at(b, 80);
    let stride = u32_at(b, 84);
    if ![128, 256, 512].contains(&stride) {
        return Err(Error::EntrySize);
    }
    let bytes = u64::from(count) * u64::from(stride);
    let array_end = entries.checked_add(bytes.div_ceil(b.len() as u64)).ok_or(Error::ArrayBounds)?;
    if bytes > 1 << 20
        || bytes == 0
        || entries <= 1
        || array_end > sectors - 1
        || (entries <= last && array_end > first)
    {
        return Err(Error::ArrayBounds);
    }
    let array_crc = u32_at(b, 88);
    let mut candidates = [Partition::default(); 128];
    let mut crc = !0;
    let mut offset = 0u64;
    while offset < bytes {
        read(entries + offset / b.len() as u64, b)?;
        let take = (bytes - offset).min(b.len() as u64) as usize;
        crc = crc_update(crc, &b[..take]);
        for pos in (0..take).step_by(stride as usize) {
            let i = (offset + pos as u64) / u64::from(stride);
            if i >= 128 {
                break;
            }
            let entry = &b[pos..pos + 128];
            candidates[i as usize] = Partition {
                index: i as u32 + 1,
                type_guid: Guid(entry[..16].try_into().unwrap()),
                guid: Guid(entry[16..32].try_into().unwrap()),
                first: u64_at(entry, 32),
                last: u64_at(entry, 40),
            };
        }
        offset += take as u64;
    }
    if !crc != array_crc {
        return Err(Error::ArrayCrc);
    }
    if alternate != if at == 1 { sectors - 1 } else { 1 } {
        warn(Warning::AlternateLba);
    }
    if count > 128 {
        warn(Warning::EntriesBeyond128);
    }
    let n = (count as usize).min(128);
    let mut valid = [false; 128];
    for i in 0..n {
        let p = candidates[i];
        if p.type_guid == Guid::default() {
            continue;
        }
        if p.guid == Guid::default() || p.first > p.last || p.first < first || p.last > last {
            warn(Warning::Invalid(p.index));
            continue;
        }
        if candidates[..n].iter().filter(|other| other.type_guid != Guid::default() && other.guid == p.guid).count() > 1
        {
            warn(Warning::Duplicate(p.index));
            continue;
        }
        valid[i] = true;
    }
    let mut t = Table { partitions: [Partition::default(); 8], len: 0, recovered: false, primary_error: None };
    let mut ignored = 0;
    for i in 0..n {
        if !valid[i] {
            continue;
        }
        let p = candidates[i];
        if (0..i).any(|j| valid[j] && candidates[j].first <= p.last && p.first <= candidates[j].last) {
            valid[i] = false;
            warn(Warning::Overlap(p.index));
            continue;
        }
        if t.len == 8 {
            ignored += 1;
        } else {
            t.partitions[t.len] = p;
            t.len += 1;
        }
    }
    if ignored != 0 {
        warn(Warning::Ignored(ignored));
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{format, vec, vec::Vec};

    fn disk(size: usize) -> Vec<u8> {
        let mut d = vec![0; size * 256];
        d[510..512].copy_from_slice(&[0x55, 0xaa]);
        d[450] = 0xee;
        for i in 0..10 {
            let at = 2 * size + i * 128;
            d[at] = 1;
            d[at + 16] = i as u8 + 1;
            d[at + 32..at + 40].copy_from_slice(&(40 + i as u64 * 2).to_le_bytes());
            d[at + 40..at + 48].copy_from_slice(&(41 + i as u64 * 2).to_le_bytes());
        }
        let array = d[2 * size..2 * size + 128 * 128].to_vec();
        let backup = 255 - array.len().div_ceil(size);
        d[backup * size..backup * size + array.len()].copy_from_slice(&array);
        for (at, alt, entries) in [(1, 255, 2), (255, 1, backup)] {
            let h = &mut d[at * size..(at + 1) * size];
            h[..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x10000u32.to_le_bytes());
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            for (off, value) in [(24, at as u64), (32, alt), (40, 34), (48, backup as u64 - 1), (72, entries as u64)] {
                h[off..off + 8].copy_from_slice(&value.to_le_bytes());
            }
            h[80..84].copy_from_slice(&128u32.to_le_bytes());
            h[84..88].copy_from_slice(&128u32.to_le_bytes());
            h[88..92].copy_from_slice(&crc32(&array).to_le_bytes());
            let crc = crc32(&h[..92]);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
        }
        d
    }
    fn parse(d: &[u8], size: usize) -> Result<Option<Table>, Error> {
        scan(
            (d.len() / size) as u64,
            &mut vec![0; size],
            |lba, out| {
                let at = lba as usize * size;
                out.copy_from_slice(d.get(at..at + size).ok_or(Error::Io)?);
                Ok(())
            },
            |_| {},
        )
    }
    #[test]
    fn guid_mixed_endian_and_exact_text() {
        let text = "12345678-9AbC-Def0-1234-56789abcdef0";
        let g = Guid::parse(text).unwrap();
        assert_eq!(&g.0[..8], &[0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde]);
        assert_eq!(format!("{g}"), text.to_lowercase());
        for bad in [
            "",
            "12345678-9abc-def0-1234-56789abcdef00",
            &text[..35],
            "12345678_9abc-def0-1234-56789abcdef0",
            "12345678-9abc-def0-1234-56789abcdefg",
        ] {
            assert!(Guid::parse(bad).is_none());
        }
    }
    #[test]
    fn primary_and_4kn_and_partition_cap() {
        for size in [512, 4096] {
            let t = parse(&disk(size), size).unwrap().unwrap();
            assert_eq!(t.len, 8);
            assert!(!t.recovered);
            assert_eq!((t.partitions[7].index, t.partitions[7].first, t.partitions[7].last), (8, 54, 55));
        }
    }
    #[test]
    fn backup_requires_protective_mbr() {
        let mut d = disk(512);
        d[512] = 0;
        // Eight backup entries avoid the unrelated partition-cap warning.
        let array_crc = crc32(&d[223 * 512..223 * 512 + 8 * 128]);
        let h = &mut d[255 * 512..];
        h[80..84].copy_from_slice(&8u32.to_le_bytes());
        h[88..92].copy_from_slice(&array_crc.to_le_bytes());
        h[16..20].fill(0);
        let crc = crc32(&h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        let scan_warnings = |d: &[u8], warnings: &mut Vec<Warning>| {
            scan(
                256,
                &mut [0; 512],
                |lba, out| {
                    out.copy_from_slice(&d[lba as usize * 512..(lba as usize + 1) * 512]);
                    Ok(())
                },
                |w| warnings.push(w),
            )
            .unwrap()
            .unwrap()
        };
        let mut warnings = Vec::new();
        let t = scan_warnings(&d, &mut warnings);
        assert!(warnings.is_empty());
        assert!(t.recovered);
        assert_eq!(t.primary_error, Some(Error::Signature));
        let h = &mut d[255 * 512..];
        h[32..40].copy_from_slice(&2u64.to_le_bytes());
        h[16..20].fill(0);
        let crc = crc32(&h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        scan_warnings(&d, &mut warnings);
        assert_eq!(warnings, [Warning::AlternateLba]);
        d[450] = 0;
        assert!(parse(&d, 512).unwrap().is_none());
        d[466] = 0xee;
        assert!(parse(&d, 512).unwrap().unwrap().recovered);
        d[510] = 0;
        assert!(parse(&d, 512).unwrap().is_none());
    }
    fn repair(d: &mut [u8]) {
        let crc = crc32(&d[1024..1024 + 16384]);
        d[600..604].copy_from_slice(&crc.to_le_bytes());
        d[528..532].fill(0);
        let crc = crc32(&d[512..604]);
        d[528..532].copy_from_slice(&crc.to_le_bytes());
        d[255 * 512] = 0;
    }
    #[test]
    fn duplicates_invalidate_all_and_overlap_uses_table_order() {
        let mut d = disk(512);
        d[1024 + 128 + 16] = 1;
        d[1024 + 256 + 32..1024 + 256 + 40].copy_from_slice(&42u64.to_le_bytes());
        repair(&mut d);
        let t = parse(&d, 512).unwrap().unwrap();
        assert_eq!(t.partitions[0].index, 3);
        d[1024 + 384 + 32..1024 + 384 + 40].copy_from_slice(&44u64.to_le_bytes());
        repair(&mut d);
        let t = parse(&d, 512).unwrap().unwrap();
        assert_eq!(t.partitions[1].index, 5);
    }
    #[test]
    fn malformed_seeded_tables_never_panic() {
        let mut seed = 719u64;
        for _ in 0..512 {
            let mut d = disk(512);
            for _ in 0..8 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let field = if seed & 3 == 0 { 16 } else { 32 };
                let at = 1024 + (seed as usize % 128) * 128 + field + ((seed >> 16) as usize % 16);
                d[at] ^= (seed >> 32) as u8;
            }
            repair(&mut d);
            if let Ok(Some(t)) = parse(&d, 512) {
                assert!(t.len <= 8);
                for (i, p) in t.partitions[..t.len].iter().enumerate() {
                    assert!(p.first >= u64_at(&d, 552) && p.first <= p.last && p.last <= u64_at(&d, 560));
                    assert_ne!(p.type_guid, Guid::default());
                    assert_ne!(p.guid, Guid::default());
                    for q in &t.partitions[..i] {
                        assert_ne!(p.guid, q.guid);
                        assert!(p.last < q.first || q.last < p.first);
                    }
                }
            }
        }
    }
    #[test]
    fn blk_addr_sorts_pci_then_namespace_then_partition() {
        let mut addresses = [
            BlkAddr { pci: (0, 0, 4, 0), namespace: 0, partition: 2 },
            BlkAddr { pci: (0, 0, 3, 0), namespace: 2, partition: 0 },
            BlkAddr { pci: (0, 0, 4, 0), namespace: 0, partition: 0 },
            BlkAddr { pci: (0, 0, 3, 0), namespace: 1, partition: 5 },
        ];
        addresses.sort();
        assert_eq!(
            addresses.map(|a| (a.pci.2, a.namespace, a.partition)),
            [(3, 1, 5), (3, 2, 0), (4, 0, 0), (4, 0, 2)]
        );
    }
    #[test]
    fn committed_first34_fixture() {
        let bytes = include_bytes!("../../../tests/fixtures/gpt/first34.bin");
        let t = scan(
            32768,
            &mut [0; 512],
            |lba, out| {
                let at = lba as usize * 512;
                out.copy_from_slice(bytes.get(at..at + 512).ok_or(Error::Io)?);
                Ok(())
            },
            |w| panic!("clean fixture warned: {w:?}"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(t.len, 2);
        assert_eq!((t.partitions[1].index, t.partitions[1].first, t.partitions[1].last), (2, 8192, 14335));
        // Asymmetric on purpose: a GUID read as plain big-endian bytes would print 98badcfe-5476-1032-...
        assert_eq!(format!("{}", t.partitions[1].guid), "fedcba98-7654-3210-0123-456789abcdef");
    }
    fn primary_error(offset: usize, value: &[u8], expected: Error) {
        let mut d = disk(512);
        d[512 + offset..512 + offset + value.len()].copy_from_slice(value);
        if expected != Error::HeaderCrc {
            d[528..532].fill(0);
            let crc = crc32(&d[512..604]);
            d[528..532].copy_from_slice(&crc.to_le_bytes());
        }
        let got = header(
            256,
            1,
            &mut [0; 512],
            &mut |lba, out| {
                out.copy_from_slice(&d[lba as usize * 512..(lba as usize + 1) * 512]);
                Ok(())
            },
            &mut |_| {},
        );
        assert_eq!(got.unwrap_err(), expected);
    }
    #[test]
    fn rejects_bad_signature() {
        primary_error(0, b"BAD PART", Error::Signature);
    }
    #[test]
    fn rejects_revision_major() {
        primary_error(8, &0x20000u32.to_le_bytes(), Error::Revision);
    }
    #[test]
    fn rejects_header_size_before_crc() {
        for n in [0u32, 91, 513, u32::MAX] {
            primary_error(12, &n.to_le_bytes(), Error::HeaderSize);
        }
    }
    #[test]
    fn rejects_header_crc() {
        primary_error(16, &0u32.to_le_bytes(), Error::HeaderCrc);
    }
    #[test]
    fn rejects_header_lba_and_usable_bounds() {
        for (at, n) in [(24, 2u64), (40, 1), (40, 255), (48, 255), (48, 256)] {
            primary_error(at, &n.to_le_bytes(), Error::HeaderBounds);
        }
    }
    #[test]
    fn rejects_entry_size() {
        for n in [0u32, 64, 129, 1024] {
            primary_error(84, &n.to_le_bytes(), Error::EntrySize);
        }
    }
    #[test]
    fn rejects_u32_max_count_and_oversized_array() {
        for n in [0, u32::MAX, 8193] {
            primary_error(80, &n.to_le_bytes(), Error::ArrayBounds);
        }
    }
    #[test]
    fn rejects_array_header_and_usable_overlap_and_overflow() {
        for n in [0u64, 1, 34, 222, 254, u64::MAX] {
            primary_error(72, &n.to_le_bytes(), Error::ArrayBounds);
        }
    }
    #[test]
    fn rejects_array_crc() {
        primary_error(88, &0u32.to_le_bytes(), Error::ArrayCrc);
    }
    #[test]
    fn accepts_entry_sizes_and_revision_minor() {
        for stride in [128u32, 256, 512] {
            let mut d = disk(512);
            d[520..524].copy_from_slice(&0x1ffffu32.to_le_bytes());
            d[592..596].copy_from_slice(&1u32.to_le_bytes());
            d[596..600].copy_from_slice(&stride.to_le_bytes());
            let crc = crc32(&d[1024..1024 + stride as usize]);
            d[600..604].copy_from_slice(&crc.to_le_bytes());
            d[528..532].fill(0);
            let crc = crc32(&d[512..604]);
            d[528..532].copy_from_slice(&crc.to_le_bytes());
            let t = parse(&d, 512).unwrap().unwrap();
            assert!(!t.recovered);
            assert_eq!(t.len, 1);
            assert_eq!(t.partitions[0].index, 1);
        }
    }
    #[test]
    fn invalid_entries_do_not_hide_valid_neighbors() {
        for (offset, bytes) in [
            (0, std::vec![0;16]),
            (16, std::vec![0;16]),
            (32, 60u64.to_le_bytes().to_vec()),
            (32, 1u64.to_le_bytes().to_vec()),
            (40, 255u64.to_le_bytes().to_vec()),
        ] {
            let mut d = disk(512);
            d[1024 + offset..1024 + offset + bytes.len()].copy_from_slice(&bytes);
            repair(&mut d);
            let t = parse(&d, 512).unwrap().unwrap();
            assert_eq!(t.partitions[0].index, 2);
        }
    }
    #[test]
    fn entries_past_128_are_crc_checked_but_not_parsed() {
        let mut d = disk(512);
        d[552..560].copy_from_slice(&36u64.to_le_bytes());
        d[592..596].copy_from_slice(&129u32.to_le_bytes());
        let end = 1024 + 129 * 128;
        let crc = crc32(&d[1024..end]);
        d[600..604].copy_from_slice(&crc.to_le_bytes());
        d[528..532].fill(0);
        let crc = crc32(&d[512..604]);
        d[528..532].copy_from_slice(&crc.to_le_bytes());
        let mut warned = false;
        let t = scan(
            256,
            &mut [0; 512],
            |lba, out| {
                out.copy_from_slice(&d[lba as usize * 512..(lba as usize + 1) * 512]);
                Ok(())
            },
            |w| warned |= w == Warning::EntriesBeyond128,
        )
        .unwrap()
        .unwrap();
        assert!(!t.recovered);
        assert!(warned);
        assert_eq!(t.len, 8);
        d[end - 1] ^= 1;
        assert!(parse(&d, 512).unwrap().unwrap().recovered);
    }
    fn primary(d: &[u8], warnings: &mut Vec<Warning>) -> Result<Table, Error> {
        header(
            (d.len() / 512) as u64,
            1,
            &mut [0; 512],
            &mut |lba, out| {
                out.copy_from_slice(&d[lba as usize * 512..(lba as usize + 1) * 512]);
                Ok(())
            },
            &mut |w| warnings.push(w),
        )
    }
    fn extent(d: &mut [u8], index: usize, first: u64, last: u64) {
        let at = 1024 + index * 128;
        d[at] = 1;
        d[at + 16] = index as u8 + 1;
        d[at + 32..at + 40].copy_from_slice(&first.to_le_bytes());
        d[at + 40..at + 48].copy_from_slice(&last.to_le_bytes());
    }
    #[test]
    fn unused_stale_guid_does_not_duplicate_live_partition() {
        let mut d = disk(512);
        d[1024..1024 + 16384].fill(0);
        extent(&mut d, 0, 34, 222);
        d[1024 + 128 + 16] = 1;
        repair(&mut d);
        let mut warnings = Vec::new();
        let t = primary(&d, &mut warnings).unwrap();
        assert_eq!(t.len, 1);
        assert!(warnings.is_empty());
    }
    #[test]
    fn partition_extent_boundaries_and_overlap() {
        for (first, last, valid) in
            [(34, 222, true), (34, 34, true), (222, 222, true), (33, 34, false), (222, 223, false), (35, 34, false)]
        {
            let mut d = disk(512);
            d[1024..1024 + 16384].fill(0);
            extent(&mut d, 0, first, last);
            repair(&mut d);
            assert_eq!(primary(&d, &mut Vec::new()).unwrap().len, usize::from(valid));
        }
        for (start, count, swapped) in [(40, 1, false), (41, 2, false), (40, 1, true), (41, 2, true)] {
            let mut d = disk(512);
            d[1024..1024 + 16384].fill(0);
            extent(&mut d, usize::from(swapped), 34, 40);
            extent(&mut d, usize::from(!swapped), start, 45);
            repair(&mut d);
            let mut warnings = Vec::new();
            assert_eq!(primary(&d, &mut warnings).unwrap().len, count);
            assert_eq!(warnings.contains(&Warning::Overlap(2)), count == 1);
        }
    }
    #[test]
    fn last_usable_header_size_and_entry_128_boundaries() {
        let mut d = disk(512);
        d[1024..1024 + 16384].fill(0);
        extent(&mut d, 127, 34, 254);
        d[560..568].copy_from_slice(&254u64.to_le_bytes());
        repair(&mut d);
        d[524..528].copy_from_slice(&512u32.to_le_bytes());
        d[528..532].fill(0);
        let crc = crc32(&d[512..1024]);
        d[528..532].copy_from_slice(&crc.to_le_bytes());
        let t = primary(&d, &mut Vec::new()).unwrap();
        assert_eq!(t.len, 1);
        assert_eq!(t.partitions[0].index, 128);
        assert_eq!(t.partitions[0].last, 254);
    }
    #[test]
    fn one_mib_array_boundary_is_checked_before_array_io() {
        for count in [8192u32, 8193] {
            let mut d = disk(512);
            let h = &mut d[512..1024];
            h[40..48].copy_from_slice(&4096u64.to_le_bytes());
            h[48..56].copy_from_slice(&8192u64.to_le_bytes());
            h[80..84].copy_from_slice(&count.to_le_bytes());
            h[88..92].copy_from_slice(&crc32(&vec![0; count as usize * 128]).to_le_bytes());
            h[16..20].fill(0);
            let crc = crc32(&h[..92]);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
            let mut reads = 0;
            let result = header(
                1 << 40,
                1,
                &mut [0; 512],
                &mut |lba, out| {
                    if lba == 1 {
                        out.copy_from_slice(&d[512..1024]);
                    } else {
                        reads += 1;
                        out.fill(0);
                    }
                    Ok(())
                },
                &mut |_| {},
            );
            if count == 8192 {
                assert_eq!(result.unwrap().len, 0);
                assert_eq!(reads, 2048);
            } else {
                assert_eq!(result.unwrap_err(), Error::ArrayBounds);
                assert_eq!(reads, 0);
            }
        }
    }
    #[test]
    fn alternate_and_ignored_warnings_are_reported() {
        let mut d = disk(512);
        d[544..552].copy_from_slice(&2u64.to_le_bytes());
        repair(&mut d);
        let mut warnings = Vec::new();
        assert_eq!(primary(&d, &mut warnings).unwrap().len, 8);
        assert_eq!(warnings, [Warning::AlternateLba, Warning::Ignored(2)]);
    }
    #[test]
    fn io_failure_never_recovers_to_a_mountable_table() {
        let d = disk(512);
        for fail in [0, 1, 2] {
            let result = scan(
                256,
                &mut [0; 512],
                |lba, out| {
                    if lba == fail {
                        return Err(Error::Io);
                    }
                    out.copy_from_slice(&d[lba as usize * 512..(lba as usize + 1) * 512]);
                    Ok(())
                },
                |_| {},
            );
            assert_eq!(result.unwrap_err(), Error::Io);
        }
    }
    #[test]
    fn blk_addr_display_namespace_and_partition() {
        for (namespace, partition, expected) in [(0, 0, "00:04.0"), (1, 0, "00:04.0 n1"), (0, 2, "00:04.0 p2")] {
            assert_eq!(format!("{}", BlkAddr { pci: "00:04.0", namespace, partition }), expected);
        }
    }
    #[test]
    fn single_usable_sector_is_accepted() {
        let mut d = disk(512);
        d[1024..1024 + 16384].fill(0);
        extent(&mut d, 0, 34, 34);
        d[560..568].copy_from_slice(&34u64.to_le_bytes());
        repair(&mut d);
        let mut warnings = Vec::new();
        assert_eq!(primary(&d, &mut warnings).unwrap().len, 1);
        assert!(warnings.is_empty());
    }
    #[test]
    fn scan_geometry_and_tiny_disks() {
        assert_eq!(
            scan(64, &mut [0; 520], |_, _| panic!("invalid geometry read"), |_| {}).unwrap_err(),
            Error::Geometry
        );
        for sectors in [0, 1, 2] {
            assert!(
                scan(sectors, &mut [0; 512], |_, _| panic!("tiny disk read"), |_| panic!("tiny disk warning"))
                    .unwrap()
                    .is_none()
            );
        }
    }
    #[test]
    fn rejected_backup_preserves_primary_error() {
        let mut d = disk(512);
        d[528..532].fill(0);
        d[255 * 512] = 0;
        assert_eq!(parse(&d, 512).unwrap_err(), Error::HeaderCrc);
    }
}
