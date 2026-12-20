//! Limine boot modules for legacy Linux execution and read-only /dev/boot files.
//!
//! Boot modules are attached to the ISO by `tools/mkiso.sh` (`module_path` /
//! `module_string` in `limine.conf`) and mapped read-only by Limine in the
//! HHDM. Keeping userspace binaries (including GPL `busybox`) as external boot
//! modules keeps the MIT-licensed kernel ELF completely free of third-party
//! binaries.

use alloc::vec::Vec;
use limine::memory_map::{Entry, EntryType};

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

const BAD: &str = "invalid module range";

/// The whole file must belong to reserved, HHDM-mapped RAM.
pub(crate) fn checked_len(addr: u64, size: u64) -> Result<usize, &'static str> {
    let hhdm = boot::HHDM.get_response().ok_or(BAD)?.offset();
    let map = boot::MEMMAP.get_response().ok_or(BAD)?.entries();
    reserved_len(addr, size, hhdm, map)
}

fn reserved_len(addr: u64, size: u64, hhdm: u64, map: &[&Entry]) -> Result<usize, &'static str> {
    if size == 0 {
        return Ok(0);
    }
    if size > isize::MAX as u64 {
        return Err(BAD);
    }
    let mut start = addr.checked_sub(hhdm).ok_or(BAD)?;
    // Check the virtual end before translating it so the slice cannot wrap.
    let end = addr.checked_add(size).ok_or(BAD)? - hhdm;
    for e in map {
        if !matches!(e.entry_type, EntryType::EXECUTABLE_AND_MODULES | EntryType::BOOTLOADER_RECLAIMABLE) {
            continue;
        }
        let limit = e.base.checked_add(e.length).ok_or(BAD)?;
        if e.base <= start && start < limit {
            if limit >= end {
                return Ok(size as usize);
            }
            start = limit;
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
    // bounds the entire slice to EXECUTABLE_AND_MODULES or BOOTLOADER_RECLAIMABLE.
    // mm::frame keeps both reserved and mm::paging::HHDM_TYPES keeps both
    // mapped for the kernel's lifetime.
    Ok(unsafe { core::slice::from_raw_parts(file.addr(), len) })
}

#[derive(Clone, Copy)]
enum BootMode {
    Program = 0o500,
    Data = 0o400,
}

/// One validated bootfs component. Only the complete set can establish uniqueness.
#[derive(Clone, Copy)]
pub(crate) struct BootFile {
    mode: BootMode,
    name: &'static str,
    bytes: &'static [u8],
}

impl BootFile {
    pub(crate) fn into_parts(self) -> (&'static str, u16, &'static [u8]) {
        (self.name, self.mode as u16, self.bytes)
    }
}

const PREFIX: &[u8] = b"bootfs:";

pub(crate) fn tagged_record(
    raw: &'static [u8],
    data: Result<&'static [u8], &'static str>,
) -> Result<BootFile, &'static str> {
    let tag = raw.strip_prefix(PREFIX).ok_or("invalid module tag")?;
    let tag = core::str::from_utf8(tag).map_err(|_| "invalid module encoding")?;
    let (mode, name) = tag.split_once(':').ok_or("invalid module tag")?;
    let mode = match mode {
        "0500" => BootMode::Program,
        "0400" => BootMode::Data,
        _ => return Err("invalid module mode"),
    };
    if !(1..=255).contains(&name.len())
        || matches!(name, "." | "..")
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("invalid module name");
    }
    Ok(BootFile { mode, name, bytes: data? })
}

/// Diagnose every skipped legacy module once at boot, independently of
/// tag validation and subsequent legacy lookups.
pub(crate) fn warn_unusable_legacy() {
    warn_skipped(legacy());
}

fn warn_skipped(records: impl IntoIterator<Item = (&'static str, Result<&'static [u8], &'static str>)>) {
    for (name, data) in records {
        if let Err(why) = data {
            log::warn!(target: "linux", "boot module {name}: {why}, ignored");
        }
    }
}

pub(crate) fn tagged() -> impl Iterator<Item = Result<BootFile, &'static str>> {
    files()
        .filter(|f| f.string().to_bytes().starts_with(PREFIX))
        .map(|f| tagged_record(f.string().to_bytes(), bytes(f)))
}

/// Inspect raw bytes first so even a malformed tag cannot expose its payload.
fn legacy() -> impl Iterator<Item = (&'static str, Result<&'static [u8], &'static str>)> {
    files().filter(|f| !f.string().to_bytes().starts_with(PREFIX)).map(|file| {
        let name = file
            .string()
            .to_str()
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| file.path().to_str().ok().and_then(|p| p.rsplit('/').next()).filter(|s| !s.is_empty()))
            .unwrap_or("module");
        (name, bytes(file))
    })
}

/// Only untagged files participate in legacy basename lookup.
pub fn list() -> Vec<BootModule> {
    legacy().filter_map(|(name, data)| Some(BootModule { name, bytes: data.ok()? })).collect()
}

/// Find a Limine module by configured name (module_string or path basename).
/// Tagged bootfs: modules are excluded even when malformed.
pub fn find(name: &str) -> Option<BootModule> {
    list().into_iter().find(|m| m.name == name)
}

crate::ktest!(
    fn skipped_legacy_module_warns_once() {
        use crate::{kassert_eq, klog};
        let mut log = alloc::vec![0; klog::RING_BYTES];
        let (_, mark) = klog::with_line_lock(|| klog::copy_recent(&mut []));
        warn_skipped([("valid", Ok(&[][..])), ("broken", checked_len(0, 1).map(|_| &[][..]))]);
        let (n, written) = klog::with_line_lock(|| klog::copy_recent(&mut log));
        let start = n.checked_sub((written - mark) as usize).ok_or("lost log")?;
        let text = core::str::from_utf8(&log[start..n]).map_err(|_| "encoding")?;
        let mut warnings = text.lines().filter_map(|line| line.split_once("WARN  linux: boot module ").map(|p| p.1));
        kassert_eq!(warnings.next(), Some("broken: invalid module range, ignored"));
        kassert_eq!(warnings.next(), None);
        Ok(())
    }
);

crate::ktest!(
    fn boot_module_ranges() {
        use crate::{kassert, kassert_eq, mm};
        let module = files().find(|f| f.size() != 0).ok_or("missing ktest module")?;
        let addr = module.addr() as u64;
        let size = module.size();
        kassert_eq!(checked_len(addr, size), Ok(size as usize));
        let frame = mm::frame::alloc_owned().ok_or("allocate frame")?;
        kassert_eq!(checked_len(mm::phys_to_virt(frame.frame().start()).as_u64(), 4096), Err(BAD));

        let hhdm = boot::HHDM.get_response().ok_or(BAD)?.offset();
        let map = boot::MEMMAP.get_response().ok_or(BAD)?.entries();
        let reclaimable = map
            .iter()
            .find(|e| e.entry_type == EntryType::BOOTLOADER_RECLAIMABLE && e.length > 0)
            .ok_or("no bootloader memory")?;
        kassert_eq!(checked_len(hhdm + reclaimable.base, reclaimable.length), Ok(reclaimable.length as usize));

        // Exercise both possible module labels on the actual file extent,
        // independently of how this version of Limine classified its pages.
        let base = addr - hhdm;
        let boot = Entry { base, length: size, entry_type: EntryType::BOOTLOADER_RECLAIMABLE };
        let usable = Entry { base: base + size, length: 4096, entry_type: EntryType::USABLE };
        let reserved = Entry { entry_type: EntryType::EXECUTABLE_AND_MODULES, ..usable };
        let check = |addr, size, map: &[&Entry]| reserved_len(addr, size, hhdm, map);
        kassert_eq!(check(addr, size, &[&boot]), Ok(size as usize));
        kassert_eq!(check(addr + size, 1, &[&usable]), Err(BAD));
        kassert_eq!(check(addr, size + 1, &[&boot, &usable]), Err(BAD));
        kassert_eq!(check(addr, size + 1, &[&boot, &reserved]), Ok(size as usize + 1));
        kassert!(check(addr, 1, &[&reserved]).is_err());
        kassert_eq!(check(addr + size, 1, &[&boot]), Err(BAD));
        Ok(())
    }
);
