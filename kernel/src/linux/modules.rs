//! Limine boot module discovery for static Linux ELF64 binaries (M6).
//!
//! Boot modules are attached to the ISO by `tools/mkiso.sh` (`module_path` /
//! `module_string` in `limine.conf`) and mapped read-only by Limine in the
//! HHDM. Keeping userspace binaries (including GPL `busybox`) as external boot
//! modules keeps the MIT-licensed kernel ELF completely free of third-party
//! binaries.

use alloc::vec::Vec;

use crate::boot;

/// A read-only file loaded into memory by Limine as a boot module.
#[derive(Clone, Copy)]
pub struct BootModule {
    pub name: &'static str,
    pub bytes: &'static [u8],
}

fn files() -> impl Iterator<Item = &'static limine::file::File> {
    boot::MODULES.get_response().into_iter().flat_map(|r| r.modules().iter().copied())
}

/// The whole file must belong to permanently reserved, HHDM-mapped RAM.
pub(crate) fn checked_len(addr: u64, size: u64) -> Result<usize, &'static str> {
    use limine::memory_map::EntryType;
    const BAD: &str = "invalid module range";
    if size == 0 {
        return Ok(0);
    }
    if size > isize::MAX as u64 || addr.checked_add(size).is_none() {
        return Err(BAD);
    }
    let mut start = addr.checked_sub(boot::HHDM.get_response().ok_or(BAD)?.offset()).ok_or(BAD)?;
    let end = start.checked_add(size).ok_or(BAD)?;
    for e in boot::MEMMAP.get_response().ok_or(BAD)?.entries() {
        if [EntryType::EXECUTABLE_AND_MODULES, EntryType::BOOTLOADER_RECLAIMABLE].contains(&e.entry_type)
            && e.base <= start
            && start < e.base.saturating_add(e.length)
        {
            start = e.base.checked_add(e.length).ok_or(BAD)?;
            if start >= end {
                return Ok(size as usize);
            }
        }
    }
    Err(BAD)
}

fn bytes(file: &'static limine::file::File) -> Result<&'static [u8], &'static str> {
    let len = checked_len(file.addr() as u64, file.size())?;
    if len == 0 {
        return Ok(&[]);
    }
    // SAFETY: Limine supplies one initialized immutable file. checked_len
    // verifies the non-wrapping range and its lifetime in reserved HHDM RAM.
    Ok(unsafe { core::slice::from_raw_parts(file.addr(), len) })
}

pub(crate) fn tagged_record(
    raw: &'static [u8],
    data: Result<&'static [u8], &'static str>,
) -> Result<BootModule, &'static str> {
    let name = core::str::from_utf8(raw).map_err(|_| "invalid module encoding")?;
    Ok(BootModule { name, bytes: data? })
}

pub(crate) fn tagged() -> impl Iterator<Item = Result<BootModule, &'static str>> {
    files()
        .filter(|f| f.string().to_bytes().starts_with(b"bootfs:"))
        .map(|f| tagged_record(f.string().to_bytes(), bytes(f)))
}

/// Only untagged files participate in legacy basename lookup. Inspect
/// raw bytes first so even a malformed tag cannot expose its payload.
pub fn list() -> Vec<BootModule> {
    files()
        .filter(|f| !f.string().to_bytes().starts_with(b"bootfs:"))
        .filter_map(|file| {
            let name = file
                .string()
                .to_str()
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| file.path().to_str().ok().and_then(|p| p.rsplit('/').next()).filter(|s| !s.is_empty()))
                .unwrap_or("module");
            Some(BootModule { name, bytes: bytes(file).ok()? })
        })
        .collect()
}

pub fn find(name: &str) -> Option<BootModule> {
    list().into_iter().find(|m| m.name == name)
}
