//! Ring-3 user-mode support: fault-safe user memory copies (`.lumen_fixup`),
//! user exception / syscall exit handling, and the M6 ring-3 test runner.
//!
//! See `docs/ARCHITECTURE.md` §5 and §6 ("Ring 3 entry, `syscall`/`sysretq`,
//! user CPU state and safe copies").

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::arch::global_asm;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use log::warn;
use lumen_elf::loader::{
    EM_X86_64, ET_EXEC, EV_CURRENT, ElfLoadError, PF_R, PF_W, PF_X, PHDR_MIN_SIZE, PT_INTERP, PT_LOAD,
};
use lumen_mm::FRAME_SIZE;
use lumen_trace::ThreadName;
use lumen_vm::{Prot, USER_STACK_BOTTOM};

use crate::arch::syscall::{SyscallFrame, SyscallReturn};
use crate::arch::{self, TrapFrame};
use crate::linux::process::{ConsoleIo, Stdio, record_exit, register_current, take_current};
use crate::linux::{ARCH_GET_FS, ARCH_SET_FS, errno, general, ioctl, syscall as linux_syscall};
#[cfg(feature = "ktest")]
use crate::mm::paging;
use crate::mm::user_vm::{AddressSpace, UserVmError};
use crate::mm::{frame, heap};
use crate::sched;
use crate::shell::Ctx;
use crate::sync::SpinLock;

const ELF_EHDR_SIZE: usize = 64;
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;

/// Lowest valid user virtual address (first 64 KiB is the unmapped null guard).
pub const USER_MIN: u64 = 0x0000_0000_0001_0000;

/// Exclusive upper bound of the user virtual address space (the top canonical
/// page `0x0000_7fff_ffff_f000` stays unmapped as a boundary guard).
pub const USER_MAX: u64 = 0x0000_7fff_ffff_f000;

const _: () = assert!(USER_MAX == arch::fpu::USER_MAX);

/// One `(fault_ip, fixup_ip)` pair placed in the read-only `.lumen_fixup`
/// linker section (`kernel/linker.ld`).
#[repr(C)]
struct FixupEntry {
    fault_ip: u64,
    fixup_ip: u64,
}

unsafe extern "C" {
    static __lumen_fixup_start: [FixupEntry; 0];
    static __lumen_fixup_end: [FixupEntry; 0];
    static __lumen_fixup_nofault_start: [FixupEntry; 0];
    static __lumen_fixup_nofault_end: [FixupEntry; 0];
}

/// The fixup of `rip` in the read-only table between `start` and `end`.
///
/// # Safety
/// `start..end` must be one of the linker's fixup sections: initialized
/// `FixupEntry` pairs, never written.
unsafe fn lookup_in(start: *const FixupEntry, end: *const FixupEntry, rip: u64) -> Option<u64> {
    let bytes = (end as usize).saturating_sub(start as usize);
    debug_assert!(start as usize <= end as usize && bytes.is_multiple_of(core::mem::size_of::<FixupEntry>()));
    let count = bytes / core::mem::size_of::<FixupEntry>();
    // SAFETY: upheld by the caller.
    let entries = unsafe { core::slice::from_raw_parts(start, count) };
    entries.iter().find_map(|e| (e.fault_ip == rip).then_some(e.fixup_ip))
}

/// Look up `rip` in the read-only `.lumen_fixup` table. Returns the fixup
/// recovery address if `rip` is a registered user-copy faulting instruction.
pub fn lookup_fixup(rip: u64) -> Option<u64> {
    // SAFETY: `.lumen_fixup` is a read-only linker section of initialized
    // `FixupEntry` pairs between `__lumen_fixup_start` and `__lumen_fixup_end`.
    unsafe {
        lookup_in(
            (&raw const __lumen_fixup_start).cast::<FixupEntry>(),
            (&raw const __lumen_fixup_end).cast::<FixupEntry>(),
            rip,
        )
    }
}

/// Look up `rip` in the read-only `.lumen_fixup_nofault` table: the fixup
/// if `rip` is a non-faulting access's one faulting instruction
/// ([`read_u32_nofault`], [`cmpxchg_u32`]), which the `#PF` handler answers
/// at once, paging nothing in.
pub fn lookup_fixup_nofault(rip: u64) -> Option<u64> {
    // SAFETY: `.lumen_fixup_nofault` is a read-only linker section of
    // initialized `FixupEntry` pairs between its two symbols.
    unsafe {
        lookup_in(
            (&raw const __lumen_fixup_nofault_start).cast::<FixupEntry>(),
            (&raw const __lumen_fixup_nofault_end).cast::<FixupEntry>(),
            rip,
        )
    }
}

// Fault-safe user memory copy routines.
//
// Each faulting load/store instruction is registered in `.lumen_fixup`
// (`"a", @progbits`, placed inside `:rodata` in `kernel/linker.ld`). When
// `LUMEN_SMAP_ENABLED != 0`, accesses are bracketed with `stac`/`clac`; on
// fault, the `#PF` handler redirects `rip` to the fixup label and clears
// `RFLAGS.AC` in `frame.rflags`. Zero SIMD, zero red-zone use.
global_asm!(
    r#"
    .pushsection .text.lumen_uaccess, "ax", @progbits
    .globl lumen_user_copy_raw
    .type lumen_user_copy_raw, @function
    .balign 16
lumen_user_copy_raw:
    # System V AMD64: rdi = dst, rsi = src, rdx = len.
    # Returns the number of bytes not copied (0 on success).
    movq %rdx, %rcx
    cld
    movb LUMEN_SMAP_ENABLED(%rip), %r8b
    testb %r8b, %r8b
    jz 1f
    stac
1:
2:
    rep movsb
    testb %r8b, %r8b
    jz 3f
    clac
3:
    xorl %eax, %eax
    ret
4:
    testb %r8b, %r8b
    jz 5f
    clac
5:
    movq %rcx, %rax
    ret
    .size lumen_user_copy_raw, . - lumen_user_copy_raw

    .pushsection .lumen_fixup, "a", @progbits
    .balign 8
    .quad 2b
    .quad 4b
    .popsection

    .globl lumen_user_copy_cstr_raw
    .type lumen_user_copy_cstr_raw, @function
    .balign 16
lumen_user_copy_cstr_raw:
    # System V AMD64: rdi = kernel dst, rsi = user src, rdx = max bytes (> 0).
    # Returns:
    #   >= 0: length up to NUL (NUL was found at src[rax], rax < rdx)
    #   -1:   page fault on user load
    #   -2:   no NUL found within rdx bytes (all rdx bytes copied into dst)
    xorl %ecx, %ecx
    movb LUMEN_SMAP_ENABLED(%rip), %r8b
    testb %r8b, %r8b
    jz 1f
    stac
1:
    cmpq %rdx, %rcx
    jae 3f
2:
    movzbl (%rsi, %rcx, 1), %eax
    testl %eax, %eax
    jz 4f
    movb %al, (%rdi, %rcx, 1)
    incq %rcx
    jmp 1b
3:
    testb %r8b, %r8b
    jz 31f
    clac
31:
    movq $-2, %rax
    ret
4:
    testb %r8b, %r8b
    jz 41f
    clac
41:
    movq %rcx, %rax
    ret
5:
    testb %r8b, %r8b
    jz 51f
    clac
51:
    movq $-1, %rax
    ret
    .size lumen_user_copy_cstr_raw, . - lumen_user_copy_cstr_raw

    .pushsection .lumen_fixup, "a", @progbits
    .balign 8
    .quad 2b
    .quad 5b
    .popsection
    .popsection
"#,
    options(att_syntax)
);

// Non-faulting user accesses (ARCHITECTURE section 6, step 6): one
// faulting instruction each, registered in `.lumen_fixup_nofault`, whose
// faults the `#PF` handler answers at once (no paging, interrupts left off),
// so they may run with a spinlock held. `stac`/`clac` as above.
global_asm!(
    r#"
    .pushsection .text.lumen_uaccess_nofault, "ax", @progbits
    .globl lumen_user_read_u32_nofault
    .type lumen_user_read_u32_nofault, @function
    .balign 16
lumen_user_read_u32_nofault:
    # System V AMD64: rdi = user addr (4-byte aligned, range checked),
    # rsi = kernel *mut u32. Returns 0 (the word stored at rsi) or 1 (fault).
    movb LUMEN_SMAP_ENABLED(%rip), %r8b
    testb %r8b, %r8b
    jz 1f
    stac
1:
2:
    movl (%rdi), %eax
    testb %r8b, %r8b
    jz 3f
    clac
3:
    movl %eax, (%rsi)
    xorl %eax, %eax
    ret
4:
    testb %r8b, %r8b
    jz 5f
    clac
5:
    movl $1, %eax
    ret
    .size lumen_user_read_u32_nofault, . - lumen_user_read_u32_nofault

    .pushsection .lumen_fixup_nofault, "a", @progbits
    .balign 8
    .quad 2b
    .quad 4b
    .popsection

    .globl lumen_user_cmpxchg_u32_nofault
    .type lumen_user_cmpxchg_u32_nofault, @function
    .balign 16
lumen_user_cmpxchg_u32_nofault:
    # System V AMD64: rdi = user addr (4-byte aligned, range checked),
    # esi = expected, edx = new, rcx = kernel *mut u32 (the value found).
    # Returns 0 (found stored at rcx) or 1 (fault, nothing stored).
    movl %esi, %eax
    movb LUMEN_SMAP_ENABLED(%rip), %r8b
    testb %r8b, %r8b
    jz 1f
    stac
1:
2:
    lock cmpxchgl %edx, (%rdi)
    testb %r8b, %r8b
    jz 3f
    clac
3:
    movl %eax, (%rcx)
    xorl %eax, %eax
    ret
4:
    testb %r8b, %r8b
    jz 5f
    clac
5:
    movl $1, %eax
    ret
    .size lumen_user_cmpxchg_u32_nofault, . - lumen_user_cmpxchg_u32_nofault

    .pushsection .lumen_fixup_nofault, "a", @progbits
    .balign 8
    .quad 2b
    .quad 4b
    .popsection
    .popsection
"#,
    options(att_syntax)
);

unsafe extern "C" {
    fn lumen_user_copy_raw(dst: *mut u8, src: *const u8, len: usize) -> u64;
    fn lumen_user_copy_cstr_raw(dst: *mut u8, src: *const u8, max_len: usize) -> i64;
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))] // `read_u32_nofault`'s
    fn lumen_user_read_u32_nofault(addr: *const u32, out: *mut u32) -> u64;
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))] // `cmpxchg_u32`'s
    fn lumen_user_cmpxchg_u32_nofault(addr: *mut u32, expected: u32, new: u32, found: *mut u32) -> u64;
}

/// Failure modes for [`copy_from_user`], [`copy_to_user`], and [`copy_cstr_from_user`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyError {
    /// Invalid or unmapped user address, overflow wraparound, or insufficient
    /// permissions (Linux `-EFAULT`).
    Fault,
    /// C string exceeded `max_len` bytes without a NUL terminator (Linux
    /// `-ENAMETOOLONG`).
    TooLong,
}

impl CopyError {
    /// Corresponding Linux `errno` value.
    #[allow(dead_code)] // used by M6 syscall implementations
    pub const fn to_errno(self) -> u32 {
        match self {
            CopyError::Fault => errno::EFAULT,
            CopyError::TooLong => errno::ENAMETOOLONG,
        }
    }
}

/// Check that `[start, start + len)` is a valid user-space range (empty ranges
/// are always valid; non-empty ranges must satisfy `start >= USER_MIN` and
/// `start + len <= USER_MAX` without `u64` overflow).
#[inline]
pub const fn user_range_valid(start: u64, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if start < USER_MIN {
        return false;
    }
    match start.checked_add(len as u64) {
        Some(end) => end <= USER_MAX,
        None => false,
    }
}

/// Fault-safely copy `dst.len()` bytes from user virtual address `user_src`
/// into kernel slice `dst`.
///
/// Must be called with interrupts enabled (unless `irq::disabled_for_good()`)
/// and no `SpinLock` held
/// (`debug_assert!((irq::enabled() || irq::disabled_for_good()) && irq::depth() == 0)`).
pub fn copy_from_user(dst: &mut [u8], user_src: u64) -> Result<(), CopyError> {
    debug_assert!(
        (arch::irq::enabled() || arch::irq::disabled_for_good()) && arch::irq::depth() == 0,
        "copy_from_user requires interrupts enabled and no SpinLock held"
    );
    if dst.is_empty() {
        return Ok(());
    }
    if !user_range_valid(user_src, dst.len()) {
        return Err(CopyError::Fault);
    }
    // SAFETY: `dst` is writable kernel memory for `dst.len()` bytes;
    // `[user_src, user_src + dst.len())` is validated within `USER_MIN..USER_MAX`,
    // and any `#PF` on the user load is caught by `.lumen_fixup`.
    let rc = unsafe { lumen_user_copy_raw(dst.as_mut_ptr(), user_src as *const u8, dst.len()) };
    if rc == 0 { Ok(()) } else { Err(CopyError::Fault) }
}

/// Copy at most `dst.len()` bytes from `src`, stopping at the first NUL.
/// A full unterminated prefix is accepted. The NUL and remaining destination
/// bytes are left untouched.
/// The interrupt/lock preconditions are the same as [`copy_from_user`].
pub fn copy_cstr_prefix_from_user(dst: &mut [u8], src: u64) -> Result<(), CopyError> {
    debug_assert!(
        (arch::irq::enabled() || arch::irq::disabled_for_good()) && arch::irq::depth() == 0,
        "copy_cstr_prefix_from_user requires interrupts enabled and no SpinLock held"
    );
    if dst.is_empty() {
        return Ok(());
    }
    if !(USER_MIN..USER_MAX).contains(&src) {
        return Err(CopyError::Fault);
    }
    let len = dst.len().min((USER_MAX - src) as usize);
    // SAFETY: `dst` is writable for `len` bytes, the source prefix is within
    // user space, and `.lumen_fixup` catches faults on user loads.
    let rc = unsafe { lumen_user_copy_cstr_raw(dst.as_mut_ptr(), src as *const u8, len) };
    match rc {
        n if n >= 0 => Ok(()),
        -2 if len == dst.len() => Ok(()),
        _ => Err(CopyError::Fault),
    }
}

/// Fault-safely copy `src` from kernel memory to user virtual address `user_dst`.
///
/// Must be called with interrupts enabled (unless `irq::disabled_for_good()`)
/// and no `SpinLock` held
/// (`debug_assert!((irq::enabled() || irq::disabled_for_good()) && irq::depth() == 0)`).
#[allow(dead_code)] // HAL/kernel surface used by ktests and M6 syscalls
pub fn copy_to_user(user_dst: u64, src: &[u8]) -> Result<(), CopyError> {
    debug_assert!(
        (arch::irq::enabled() || arch::irq::disabled_for_good()) && arch::irq::depth() == 0,
        "copy_to_user requires interrupts enabled and no SpinLock held"
    );
    if src.is_empty() {
        return Ok(());
    }
    if !user_range_valid(user_dst, src.len()) {
        return Err(CopyError::Fault);
    }
    // SAFETY: `src` is readable kernel memory for `src.len()` bytes;
    // `[user_dst, user_dst + src.len())` is validated within `USER_MIN..USER_MAX`,
    // and any `#PF` on the user store (unmapped or read-only with CR0.WP=1) is
    // caught by `.lumen_fixup`.
    let rc = unsafe { lumen_user_copy_raw(user_dst as *mut u8, src.as_ptr(), src.len()) };
    if rc == 0 { Ok(()) } else { Err(CopyError::Fault) }
}

/// Copy the accessible prefix of `src` to user memory, returning bytes copied.
/// A fault leaves the uncopied suffix untouched. The interrupt/lock preconditions
/// are the same as [`copy_to_user`].
pub fn copy_to_user_partial(user_dst: u64, src: &[u8]) -> usize {
    debug_assert!(
        (arch::irq::enabled() || arch::irq::disabled_for_good()) && arch::irq::depth() == 0,
        "copy_to_user_partial requires interrupts enabled and no SpinLock held"
    );
    if src.is_empty() || !(USER_MIN..USER_MAX).contains(&user_dst) {
        return 0;
    }
    let len = src.len().min((USER_MAX - user_dst) as usize);
    // SAFETY: `src` is readable for `len` bytes, the destination prefix is
    // inside user space, and `.lumen_fixup` catches faults on its stores.
    // REP MOVSB preserves RCX as the uncopied byte count on a fault.
    let remaining = unsafe { lumen_user_copy_raw(user_dst as *mut u8, src.as_ptr(), len) };
    len - remaining as usize
}

/// Fault-safely copy a NUL-terminated byte string of up to `max_len` bytes
/// (excluding the terminating NUL) from `user_src`.
///
/// Reads in bounded chunks and stops at the first NUL byte so valid strings
/// adjacent to an unmapped page or `USER_MAX` succeed. Must be called with
/// interrupts enabled and no `SpinLock` held.
#[allow(dead_code)] // HAL/kernel surface used by ktests and M6 syscalls
pub fn copy_cstr_from_user(user_src: u64, max_len: usize) -> Result<Vec<u8>, CopyError> {
    debug_assert!(
        (arch::irq::enabled() || arch::irq::disabled_for_good()) && arch::irq::depth() == 0,
        "copy_cstr_from_user requires interrupts enabled and no SpinLock held"
    );
    if !(USER_MIN..USER_MAX).contains(&user_src) {
        return Err(CopyError::Fault);
    }
    let scan_limit = max_len.saturating_add(1);
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    let mut offset = 0usize;

    loop {
        let addr = user_src.checked_add(offset as u64).ok_or(CopyError::Fault)?;
        if addr >= USER_MAX {
            return Err(CopyError::Fault);
        }
        let remaining = scan_limit.saturating_sub(offset);
        if remaining == 0 {
            return Err(CopyError::TooLong);
        }
        let avail_user = (USER_MAX - addr).min(usize::MAX as u64) as usize;
        let chunk = remaining.min(avail_user).min(buf.len());
        // SAFETY: `buf` is valid writable kernel memory for `chunk` bytes;
        // `[addr, addr + chunk)` lies inside `USER_MIN..USER_MAX`, and any `#PF`
        // on the user load is caught by `.lumen_fixup`.
        let rc = unsafe { lumen_user_copy_cstr_raw(buf.as_mut_ptr(), addr as *const u8, chunk) };
        if rc == -1 {
            return Err(CopyError::Fault);
        }
        if rc >= 0 {
            let n = rc as usize;
            out.extend_from_slice(&buf[..n]);
            return Ok(out);
        }
        // rc == -2: no NUL in `chunk` bytes.
        if offset.saturating_add(chunk) > max_len {
            return Err(CopyError::TooLong);
        }
        out.extend_from_slice(&buf[..chunk]);
        offset += chunk;
        if user_src.checked_add(offset as u64).is_none_or(|a| a >= USER_MAX) {
            return Err(CopyError::Fault);
        }
    }
}

/// A non-faulting user access found no usable page: a bad or kernel
/// address, a misaligned one, or a page that isn't mapped as the access
/// needs right now (not yet faulted in, read-only for a store,
/// copy-on-write). The caller first refuses bad or misaligned addresses
/// with its ABI's `-EFAULT` or `-EINVAL` (futex). Only page state is retried:
/// release locks, fault the page in ([`copy_from_user`] to read it,
/// [`fault_in_writable`] to write it), then try again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault;

/// Whether `addr` is a word a non-faulting access may touch: in the user
/// range (as [`copy_from_user`] checks it) and 4-byte aligned (an aligned
/// word never straddles a page, and a `lock cmpxchg` on it never splits a
/// cache line).
fn nofault_word_ok(addr: u64) -> bool {
    addr.is_multiple_of(4) && user_range_valid(addr, 4)
}

/// Read the 4-byte, 4-byte-aligned user word at `addr` without faulting
/// anything in: `Err(Fault)` if it isn't mapped readable now (nothing is
/// mapped by the attempt). May run with a spinlock held and interrupts off
/// (a futex bucket's), as Linux's `get_user` under `pagefault_disable`.
pub fn read_u32_nofault(addr: u64) -> Result<u32, Fault> {
    if !nofault_word_ok(addr) {
        return Err(Fault);
    }
    let mut word = 0u32;
    // SAFETY: `addr` is an aligned word inside `USER_MIN..USER_MAX`; the
    // load is the routine's one faulting instruction, registered in
    // `.lumen_fixup_nofault`, so a `#PF` on it returns 1 without paging;
    // `word` is writable kernel memory.
    let rc = unsafe { lumen_user_read_u32_nofault(addr as *const u32, &mut word) };
    if rc == 0 { Ok(word) } else { Err(Fault) }
}

/// `lock cmpxchg` on the 4-byte, 4-byte-aligned user word at `addr`: if it
/// holds `expected`, store `new`. Returns the value it found (`expected`
/// when it stored). `Err(Fault)` if the page isn't mapped writable now (not
/// yet faulted in, read-only, copy-on-write): nothing is stored or mapped.
/// May run with a spinlock held and interrupts off, as Linux's
/// `futex_atomic_cmpxchg_inatomic`.
pub fn cmpxchg_u32(addr: u64, expected: u32, new: u32) -> Result<u32, Fault> {
    if !nofault_word_ok(addr) {
        return Err(Fault);
    }
    let mut found = 0u32;
    // SAFETY: as in `read_u32_nofault`; the `lock cmpxchg` is the routine's
    // one faulting instruction (a locked write cycle even when the compare
    // fails, so a read-only page always faults).
    let rc = unsafe { lumen_user_cmpxchg_u32_nofault(addr as *mut u32, expected, new, &mut found) };
    if rc == 0 { Ok(found) } else { Err(Fault) }
}

/// Why a writable user page could not be faulted in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultIn {
    Fault,
    OutOfMemory,
}

/// Resolve a write fault at user address `addr` as a store there would
/// (demand paging, copy-on-write, a shared file page's dirty promotion),
/// storing nothing, as Linux's `fault_in_user_writeable`
/// (`fixup_user_fault` with `FAULT_FLAG_WRITE`): afterwards a store or a
/// [`cmpxchg_u32`] there succeeds unless the page goes away again.
/// `Err(FaultIn::Fault)` for an address outside the user range, a thread
/// with no address space, or a page that can't be written (unmapped,
/// read-only, a bus error, or an uncommitted stack page, which is never grown).
/// On OOM, recovery may kill the largest process and
/// wait killably for its teardown. A retry that finds the page gone is `Fault`;
/// `OutOfMemory` means the caller is dying (no WARN) or recovery fell back (WARN).
/// Takes Lock 1: called with no lock held and IRQs enabled (or disabled for good
/// by another CPU's crash report or reboot, which halts this CPU in
/// crash::halt_if_stopping_elsewhere).
pub fn fault_in_writable(addr: u64) -> Result<(), FaultIn> {
    debug_assert!(
        (arch::irq::enabled() || arch::irq::disabled_for_good()) && arch::irq::depth() == 0,
        "fault_in_writable requires interrupts enabled and no SpinLock held"
    );
    if !(USER_MIN..USER_MAX).contains(&addr) {
        return Err(FaultIn::Fault);
    }
    let space = sched::current_address_space().ok_or(FaultIn::Fault)?;
    // A kernel-mode write (error code bit 1, not bit 2): what a store from a
    // user copy would raise. Linux's GUP (`gup_vma_lookup`) never expands a
    // stack VMA, so pass `StackGrowth::Deny`, and keep it for the OOM retry.
    let error_code = 1 << 1;
    let growth = crate::mm::user_vm::StackGrowth::Deny;
    loop {
        match space.handle_page_fault_with(addr, error_code, growth) {
            crate::mm::user_vm::FaultResult::Resolved(_) => return Ok(()),
            crate::mm::user_vm::FaultResult::Retry => {
                if sched::with_current(|t| t.fatal_pending()).unwrap_or(false) {
                    return Err(FaultIn::Fault);
                }
            }
            crate::mm::user_vm::FaultResult::OutOfMemory => {
                use crate::mm::oom::{self, Recovered};
                return match oom::recover(&space, addr, error_code, growth) {
                    Recovered::Resolved => Ok(()),
                    Recovered::Failed(_) => Err(FaultIn::Fault),
                    Recovered::Dying => Err(FaultIn::OutOfMemory),
                    Recovered::Fallback => {
                        log::warn!(target: "mm", "out of memory resolving a writable user fault at cr2 {addr:#x}; giving FaultIn::OutOfMemory");
                        Err(FaultIn::OutOfMemory)
                    }
                };
            }
            crate::mm::user_vm::FaultResult::Invalid | crate::mm::user_vm::FaultResult::BusError => {
                return Err(FaultIn::Fault);
            }
        }
    }
}

/// The signal for a CPU exception; shared by delivery and exit reporting.
pub fn vector_signal(vector: u64) -> lumen_signal::Signal {
    use lumen_signal::Signal;
    match vector {
        0 | 9 | 16 | 19 => Signal::FPE,
        1 | 3 => Signal::TRAP,
        6 => Signal::ILL,
        11 | 12 | 17 => Signal::BUS,
        _ => Signal::SEGV,
    }
}

/// A synchronous user fault, independent of whether a handler catches it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserFault {
    Trap { vector: u64, error_code: u64, rip: u64, cr2: u64 },
    Bus { rip: u64, cr2: u64, error_code: u64 },
    NonCanonicalRip(u64),
}
impl UserFault {
    pub fn signal(self) -> lumen_signal::Signal {
        match self {
            Self::Trap { vector, .. } => vector_signal(vector),
            Self::Bus { .. } => lumen_signal::Signal::BUS,
            Self::NonCanonicalRip(_) => lumen_signal::Signal::SEGV,
        }
    }
    pub fn trap_metadata(self) -> (u64, u64, u64) {
        match self {
            Self::Trap { vector, error_code, cr2, .. } => (vector, error_code, cr2),
            Self::Bus { error_code, cr2, .. } => (14, error_code, cr2),
            Self::NonCanonicalRip(_) => (13, 0, 0),
        }
    }
    pub fn into_exit(self) -> UserExit {
        match self {
            Self::Trap { vector, error_code, rip, cr2 } => UserExit::Fault { vector, error_code, rip, cr2 },
            Self::Bus { rip, cr2, .. } => UserExit::BusError { rip, cr2 },
            Self::NonCanonicalRip(rip) => UserExit::NonCanonicalRip(rip),
        }
    }
}

/// How a ring-3 execution terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserExit {
    /// Clean exit via `exit(2)` / `exit_group(2)`.
    Exited(i32),
    /// Termination by a delivered signal.
    Signaled(lumen_signal::Signal),
    /// Diagnostic retained when a CPU exception (including deferred #DB) ends in a fatal signal.
    Fault { vector: u64, error_code: u64, rip: u64, cr2: u64 },
    /// Diagnostic of fatal SIGSEGV from a non-canonical or kernel-half return RIP.
    NonCanonicalRip(u64),
    /// A ring-3 access to a file-backed page that can't be had
    /// (`FaultResult::BusError`): wholly past the file's end, unreadable, or
    /// refused by the page cache (a quota, the `ext4` hard limit, an
    /// unlinked inode). Retained only as the diagnostic for a fatal SIGBUS.
    BusError { rip: u64, cr2: u64 },
}

impl UserExit {
    /// Signal responsible for termination; diagnostic fault variants retain
    /// their trap details while reporting the same POSIX status.
    pub fn signal(self) -> Option<lumen_signal::Signal> {
        use lumen_signal::Signal;
        Some(match self {
            Self::Exited(_) => return None,
            Self::Signaled(sig) => sig,
            Self::NonCanonicalRip(_) => Signal::SEGV,
            Self::BusError { .. } => Signal::BUS,
            Self::Fault { vector, .. } => vector_signal(vector),
        })
    }

    /// POSIX shell exit status code (`0..=255` for `Exited`, `128 + signo` for
    /// signal/fault termination).
    pub fn status(self) -> i32 {
        match self {
            Self::Exited(code) => code,
            _ => 128 + self.signal().map_or(0, |sig| sig.number()) as i32,
        }
    }
}

/// Synchronization state for the concurrent same-CPU `sse_tls` preemption test.
struct SseTlsSync {
    ready_mask: AtomicU8,
    aborted: AtomicBool,
    base_switches: AtomicU64,
    target_cpu: AtomicUsize,
}

static SSE_TLS_SYNC: SseTlsSync = SseTlsSync {
    ready_mask: AtomicU8::new(0),
    aborted: AtomicBool::new(false),
    base_switches: AtomicU64::new(0),
    target_cpu: AtomicUsize::new(0),
};

// Test-only syscall numbers used by `usertest` to exercise return-path
// validation (canonical check on `sysretq`/`iretq`, rewritten-frame `iretq`,
// and deterministic scheduler-switch counting for `sse_tls`). Never exposed to
// normal `linux` processes (`allow_test_syscalls == false`).
const SYS_TEST_NONCANON_SYSRET: u64 = 0x1000_0001;
const SYS_TEST_NONCANON_IRET: u64 = 0x1000_0002;
const SYS_TEST_IRET_RETURN: u64 = 0x1000_0003;
const SYS_TEST_PREEMPT_COUNT: u64 = 0x1000_0004;

#[cfg(feature = "ktest")]
const SYS_TEST_RESTART_ONCE: u64 = 0x1000_0005;
/// Observations from the restart test's real syscall and return path.
#[cfg(feature = "ktest")]
struct RestartProbe {
    calls: AtomicU64,
    first_rip: AtomicU64,
    second_rip: AtomicU64,
    cleared: AtomicBool,
    return_rax: AtomicU64,
    return_rip: AtomicU64,
}

#[cfg(feature = "ktest")]
impl RestartProbe {
    const fn new() -> Self {
        Self {
            calls: AtomicU64::new(0),
            first_rip: AtomicU64::new(0),
            second_rip: AtomicU64::new(0),
            cleared: AtomicBool::new(false),
            return_rax: AtomicU64::new(0),
            return_rip: AtomicU64::new(0),
        }
    }

    fn reset(&self) {
        for value in [&self.calls, &self.first_rip, &self.second_rip, &self.return_rax, &self.return_rip] {
            value.store(0, Ordering::SeqCst);
        }
        self.cleared.store(false, Ordering::SeqCst);
    }
}

#[cfg(feature = "ktest")]
static RESTART_PROBE: RestartProbe = RestartProbe::new();

/// Observe the first `SYS_TEST_RESTART_ONCE` call's frame after the hook,
/// just before `sysretq`. This checks the exact rewind without relying on
/// what re-executed code does.
#[cfg(feature = "ktest")]
pub(crate) fn record_restart_return_for_test(nr: u64, frame: &SyscallFrame) {
    if nr == SYS_TEST_RESTART_ONCE && RESTART_PROBE.calls.load(Ordering::SeqCst) == 1 {
        RESTART_PROBE.return_rax.store(frame.rax, Ordering::SeqCst);
        RESTART_PROBE.return_rip.store(frame.rip, Ordering::SeqCst);
        RESTART_PROBE.cleared.store(!sched::current_sigpending(), Ordering::SeqCst);
    }
}

/// Abort any waiting `sse_tls` peer if a user process exits non-zero.
pub(crate) fn note_exit_status(status: i32) {
    if status != 0 {
        SSE_TLS_SYNC.aborted.store(true, Ordering::Release);
    }
}

/// Emergency unwind for MOV SS; ICEBP's overwritten nested IST debug frame.
/// This bypasses signal delivery, logs the diagnostic and ends the current run;
/// C3 (#382) supplies sibling teardown.
pub fn handle_user_exception(frame: &TrapFrame, cr2: u64) -> ! {
    let exit = UserExit::Fault { vector: frame.vector, error_code: frame.error_code, rip: frame.rip, cr2 };
    let (pid, is_test) = record_exit(exit);
    if is_test {
        SSE_TLS_SYNC.aborted.store(true, Ordering::Release);
    }
    warn!(
        target: "user",
        "pid {pid}: fatal user exception {} (vector {}, error {:#x}, rip {:#x}, cr2 {:#x})",
        arch::idt::exception_name(frame.vector),
        frame.vector,
        frame.error_code,
        frame.rip,
        cr2
    );
    // SAFETY: called on the CPU running the active ring-3 context; lock guard
    // from `record_exit` is already dropped (`irq::depth() == 0`).
    unsafe { arch::syscall::unwind_to_kernel() }
}

/// Queue SIGSEGV before attempting a return to a non-user RIP.
pub fn handle_non_canonical_return(rip: u64) {
    crate::linux::signal::force_fault(
        lumen_signal::pending::SigInfo::fault(lumen_signal::Signal::SEGV, general::SI_KERNEL as i32, 0),
        Some(UserFault::NonCanonicalRip(rip)),
    );
}

/// Dispatch a Linux x86-64 ring-3 syscall through `crate::linux::syscall`,
/// and emit the `SYSCALL` trace point (`trace::syscall_entry` /
/// `trace::syscall_exit`, M11 X) once the syscall produces a user-visible
/// result. When Linux tracing is off, `syscall_entry` returns `None` after one
/// relaxed atomic load and a branch.
pub fn dispatch_syscall(frame: &mut SyscallFrame) -> SyscallReturn {
    let trace_ctx = crate::trace::syscall_entry(frame.rax, frame.rip, frame.rsp);
    let mode = linux_syscall::dispatch(frame);
    if let Some(ctx) = trace_ctx {
        crate::trace::syscall_exit(ctx, frame.rax, mode);
    }
    mode
}

/// Test-only syscall hooks invoked ONLY when `Process::allow_test_syscalls`
/// is set (`usertest` runs). Normal `linux` binaries never reach these hooks.
pub(crate) fn dispatch_test_syscall(frame: &mut SyscallFrame) -> Option<SyscallReturn> {
    match frame.rax {
        #[cfg(feature = "ktest")]
        SYS_TEST_RESTART_ONCE => {
            if RESTART_PROBE.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                RESTART_PROBE.first_rip.store(frame.rip, Ordering::SeqCst);
                sched::with_current(sched::Thread::set_sigpending);
                frame.rax = crate::linux::signal::restart_result(lumen_signal::restart::RestartCode::NoIntr);
            } else {
                RESTART_PROBE.second_rip.store(frame.rip, Ordering::SeqCst);
                RESTART_PROBE.cleared.fetch_and(!sched::current_sigpending(), Ordering::SeqCst);
                frame.rax = 0x1337;
            }
            Some(SyscallReturn::Sysret)
        }
        SYS_TEST_NONCANON_SYSRET => {
            // Non-canonical boundary address: bit 47 = 1, bits 48..63 = 0.
            frame.rip = 0x0000_8000_0000_0000;
            Some(SyscallReturn::Sysret)
        }
        SYS_TEST_NONCANON_IRET => {
            frame.rip = 0x0000_8000_0000_0000;
            Some(SyscallReturn::Iret)
        }
        SYS_TEST_IRET_RETURN => {
            frame.rax = 0x1337;
            Some(SyscallReturn::Iret)
        }
        SYS_TEST_PREEMPT_COUNT => {
            if SSE_TLS_SYNC.aborted.load(Ordering::Acquire) {
                frame.rax = u64::MAX;
                return Some(SyscallReturn::Sysret);
            }
            let bit = (frame.rdi & 3) as u8;
            let now_mask = SSE_TLS_SYNC.ready_mask.fetch_or(bit, Ordering::AcqRel) | bit;
            if now_mask != 3 {
                frame.rax = 0;
            } else {
                let cpu = SSE_TLS_SYNC.target_cpu.load(Ordering::Acquire);
                let cur = sched::switch_count(cpu);
                let existing = SSE_TLS_SYNC.base_switches.load(Ordering::Acquire);
                let base = if existing == 0 {
                    let anchor = cur.max(1);
                    match SSE_TLS_SYNC.base_switches.compare_exchange(0, anchor, Ordering::AcqRel, Ordering::Acquire) {
                        Ok(_) => anchor,
                        Err(val) => val,
                    }
                } else {
                    existing
                };
                frame.rax = cur.saturating_sub(base);
            }
            Some(SyscallReturn::Sysret)
        }
        _ => None,
    }
}

/// Virtual layout for raw ring-3 test programs.
const TEST_CODE_VA: u64 = 0x0000_0000_0040_0000;
const TEST_STACK_VA: u64 = 0x0000_0000_0050_0000;
const TEST_DATA_VA: u64 = 0x0000_0000_0060_0000;

/// Result of running one ring-3 user process.
struct RunResult {
    exit: UserExit,
    stdout: Vec<u8>,
    deferred_lstar_db: u64,
    deferred_stub_db: u64,
    #[cfg(feature = "ktest")]
    pid: u32,
    #[cfg(feature = "ktest")]
    traced_syscalls: u64,
}

/// RAII guard for an armed `DR0` execution breakpoint used by the deferred
/// `#DB` test modes; always disarms `DR7`/`DR0`/`DR6` on drop.
struct Dr0Guard(bool);

impl Dr0Guard {
    fn arm(target: Option<u64>) -> Self {
        if let Some(addr) = target {
            arch::write_dr6(0);
            arch::write_dr0(addr);
            arch::write_dr7(0x0000_0001); // L0 = 1, execute breakpoint (RW0=00, LEN0=00)
            Self(true)
        } else {
            Self(false)
        }
    }
}

impl Drop for Dr0Guard {
    fn drop(&mut self) {
        if self.0 {
            arch::write_dr7(0);
            arch::write_dr0(0);
            arch::write_dr6(0);
        }
    }
}

type ResultSlot = Arc<SpinLock<Option<RunResult>>>;

/// Handle to a ring-3 Linux ELF process spawned asynchronously (e.g. a PTY
/// terminal window's session leader). Holds a [`lumen_proc::PidRef`] pinning
/// its session id until dropped so the sid cannot be reused while the window
/// lives.
pub struct SpawnedElf {
    sid: lumen_proc::PidRef,
    join: Option<sched::JoinHandle>,
    result: ResultSlot,
    done: Arc<(AtomicBool, sched::WaitQueue)>,
}

impl SpawnedElf {
    /// The spawned process's Linux PID (also its SID and PGID).
    pub fn pid(&self) -> u32 {
        self.sid.number()
    }

    /// Clone the [`lumen_proc::PidRef`] pinning this process's session id.
    pub fn pid_ref(&self) -> lumen_proc::PidRef {
        self.sid.clone()
    }

    /// The process's exit result if it has already exited. Returns `None`
    /// while the process is still running, and also once [`Self::join`] has
    /// consumed the result.
    pub fn try_exit(&self) -> Option<UserExit> {
        if !self.done.0.load(Ordering::Acquire) {
            return None;
        }
        self.result.lock().as_ref().map(|r| r.exit)
    }

    /// Wait until the process exits or `deadline_ns` passes; true if exited.
    #[cfg(feature = "ktest")]
    pub fn wait_exit_until(&self, deadline_ns: u64) -> bool {
        self.done.1.wait_until_or_deadline(deadline_ns, || self.done.0.load(Ordering::Acquire))
            || self.done.0.load(Ordering::Acquire)
    }

    /// Join the process's user thread (fencing its stack/exit cleanup) and
    /// return its [`UserExit`] if not already taken.
    pub fn join(&mut self) -> Option<UserExit> {
        if let Some(handle) = self.join.take() {
            handle.join_exits();
        }
        self.result.lock().take().map(|r| r.exit)
    }
}

type SpawnReady = Arc<(SpinLock<Option<Result<lumen_proc::PidRef, &'static str>>>, sched::WaitQueue)>;

/// Optional lifecycle hooks for asynchronous ELF spawns (`spawn_elf_process`):
/// `ready` publishes either the retained session-leader `PidRef` or an early
/// setup error before entering ring 3, and `done`/`wake_on_exit` fire on exit.
struct SpawnHooks {
    ready: SpawnReady,
    done: Arc<(AtomicBool, sched::WaitQueue)>,
    wake_on_exit: Option<crate::desktop::Waker>,
}

impl SpawnHooks {
    fn publish_ready(&self, outcome: Result<lumen_proc::PidRef, &'static str>) {
        let prev = self.ready.0.lock().replace(outcome);
        drop(prev);
        self.ready.1.wake_all();
    }

    fn finish(self) {
        self.done.0.store(true, Ordering::Release);
        self.done.1.wake_all();
        if let Some(waker) = self.wake_on_exit {
            waker.wake();
        }
    }
}

/// Spawn a user thread executing `(entry, rsp)` inside `space`, returning
/// `(JoinHandle, result_slot)`. Test programs and DR0 probes are pinned at
/// birth for their CPU-local measurements; ordinary roots may migrate.
/// Refuses `ConsoleIo::Pty` (PTY processes require [`spawn_elf_process`]'s
/// [`SpawnHooks`] to surface controlling-tty setup errors).
#[allow(clippy::too_many_arguments)]
fn spawn_ring3_on(
    cpu: usize,
    name: impl Into<ThreadName>,
    space: Arc<AddressSpace>,
    entry: u64,
    rsp: u64,
    dr0_target: Option<u64>,
    io: ConsoleIo,
    allow_test_syscalls: bool,
    stdin: Vec<u8>,
    exe_path: Option<Arc<[u8]>>,
) -> Result<(sched::JoinHandle, ResultSlot), &'static str> {
    if matches!(io, ConsoleIo::Pty(_)) {
        return Err("ConsoleIo::Pty requires spawn_elf_process");
    }
    spawn_ring3_with_hooks(
        cpu,
        name,
        space,
        entry,
        rsp,
        dr0_target,
        io,
        allow_test_syscalls,
        stdin,
        exe_path.map(|name| (name, None)),
        None,
    )
}

/// Spawn a ring-3 user thread with optional asynchronous lifecycle `hooks`
/// (`SpawnHooks`). For `ConsoleIo::Pty`, the child acquires the controlling
/// PTY and unlocks its slave before signaling `hooks.ready`; any setup failure
/// tears down the registered process and publishes `Err` so the spawner never
/// panics or blocks forever.
#[allow(clippy::too_many_arguments)]
fn spawn_ring3_with_hooks(
    cpu: usize,
    name: impl Into<ThreadName>,
    space: Arc<AddressSpace>,
    entry: u64,
    rsp: u64,
    dr0_target: Option<u64>,
    io: ConsoleIo,
    allow_test_syscalls: bool,
    stdin: Vec<u8>,
    exe_path: Option<(Arc<[u8]>, Option<lumen_vfs::Path>)>,
    hooks: Option<SpawnHooks>,
) -> Result<(sched::JoinHandle, ResultSlot), &'static str> {
    if matches!(io, ConsoleIo::Pty(_)) && hooks.is_none() {
        return Err("ConsoleIo::Pty requires SpawnHooks");
    }
    // Stdio first: a process never starts without fds 0, 1 and 2 (logged).
    let console = crate::tty::ConsoleSession::prepare(&io)?;
    let stdio = Stdio::open_console(&io).map_err(|_| "cannot open the process's stdio")?;
    let result_slot: ResultSlot = Arc::new(SpinLock::new(None));
    let out = result_slot.clone();
    let pinned = allow_test_syscalls || dr0_target.is_some();
    // Snapshot on the spawning thread: the PTY slave belongs to its fsuid,
    // and the new scheduler thread has no Linux credentials until registered.
    let pty_creds = matches!(io, ConsoleIo::Pty(_)).then(crate::vfs::cred::current);
    let no_new_privs = crate::linux::process::try_current_thread()
        .is_some_and(|thread| thread.process().no_new_privs.load(Ordering::Acquire));
    let run = move || {
        let pty = match &io {
            ConsoleIo::Pty(tty) => Some(Arc::clone(tty)),
            _ => None,
        };
        let (name, location) = exe_path.map_or((None, None), |(name, location)| (Some(name), location));
        let pid = register_current(io, allow_test_syscalls, stdin, name, stdio);
        crate::linux::process::set_exe_location(location);
        if let Some(console) = &console {
            console.activate();
        }
        let setup: Result<(), &'static str> = (|| {
            if let Some(creds) = &pty_creds {
                let process = crate::linux::process::current_process();
                process
                    .update_creds(|_| Ok((creds.as_ref().clone(), ())))
                    .map_err(|_| "cannot inherit PTY credentials")?;
                process.no_new_privs.store(no_new_privs, Ordering::Release);
            }
            if let Some(tty) = &pty {
                tty.acquire_leader().map_err(|_| "cannot acquire controlling PTY")?;
                tty.unlock_slave();
            }
            if let Some(hooks) = &hooks {
                let sid = crate::linux::process::retain_pid(pid).ok_or("cannot retain spawned session pid")?;
                hooks.publish_ready(Ok(sid));
            }
            Ok(())
        })();
        if let Err(err) = setup {
            let _ = take_current();
            drop(console);
            if let Some(hooks) = hooks {
                hooks.publish_ready(Err(err));
                hooks.finish();
            }
            return;
        }

        let lstar_before = arch::idt::DEFERRED_LSTAR_DB.load(Ordering::Relaxed);
        let stub_before = arch::idt::DEFERRED_STUB_DB.load(Ordering::Relaxed);
        let _dr0 = Dr0Guard::arm(dr0_target);
        // SAFETY: `sched::spawn_user_on` loaded `space.root()` into CR3,
        // `entry` and `rsp` are mapped inside `space`, and interrupts are on.
        unsafe { arch::syscall::enter_ring3(entry, rsp, 0x0202) };
        drop(_dr0);
        let lstar_after = arch::idt::DEFERRED_LSTAR_DB.load(Ordering::Relaxed);
        let stub_after = arch::idt::DEFERRED_STUB_DB.load(Ordering::Relaxed);

        #[cfg(feature = "ktest")]
        let (traced_pid, traced_syscalls) = {
            let p = crate::linux::process::current_process();
            let pid = p.pid();
            (pid, p.trace_counters().snapshot(pid).syscalls_total)
        };
        let (exit, stdout) = {
            let proc = take_current();
            let exit = proc.exit.expect("ring-3 exited without recording UserExit");
            (exit, proc.stdout)
        };
        drop(console);
        *out.lock() = Some(RunResult {
            exit,
            stdout,
            deferred_lstar_db: lstar_after.saturating_sub(lstar_before),
            deferred_stub_db: stub_after.saturating_sub(stub_before),
            #[cfg(feature = "ktest")]
            pid: traced_pid,
            #[cfg(feature = "ktest")]
            traced_syscalls,
        });
        if let Some(hooks) = hooks {
            hooks.finish();
        }
        // `take_current` took this thread off the space and gave up the
        // process's user of it (torn down, with interrupts on, as the last).
    };
    let handle = if pinned {
        sched::spawn_user_pinned_on(cpu, name, space, run)
    } else {
        sched::spawn_user_on(cpu, name, space, run)
    }
    .map_err(|_| "failed to spawn user thread")?;
    Ok((handle, result_slot))
}

/// Spawn a loaded Linux ELF64 process asynchronously on `io` and wait until
/// its PID, session leader state, and controlling tty (for `ConsoleIo::Pty`)
/// are established before returning [`SpawnedElf`].
pub fn spawn_elf_process(
    name: impl Into<ThreadName>,
    space: Arc<AddressSpace>,
    entry: u64,
    rsp: u64,
    io: ConsoleIo,
    exe_path: Option<(Arc<[u8]>, Option<lumen_vfs::Path>)>,
    wake_on_exit: Option<crate::desktop::Waker>,
) -> Result<SpawnedElf, &'static str> {
    let cpu = arch::cpu_index();
    let ready: SpawnReady = Arc::new((SpinLock::new(None), sched::WaitQueue::new()));
    let done: Arc<(AtomicBool, sched::WaitQueue)> = Arc::new((AtomicBool::new(false), sched::WaitQueue::new()));
    let (handle, result) = spawn_ring3_with_hooks(
        cpu,
        name,
        space,
        entry,
        rsp,
        None,
        io,
        false,
        Vec::new(),
        exe_path,
        Some(SpawnHooks { ready: Arc::clone(&ready), done: Arc::clone(&done), wake_on_exit }),
    )?;
    ready.1.wait_until(|| ready.0.lock().is_some());
    let outcome = ready.0.lock().take().expect("spawn ready published");
    match outcome {
        Ok(sid) => Ok(SpawnedElf { sid, join: Some(handle), result, done }),
        Err(err) => {
            handle.join_exits();
            Err(err)
        }
    }
}

/// Run a loaded Linux ELF64 process in ring 3 with the given interactive
/// console target (`allow_test_syscalls == false`), eligible on every CPU.
/// `serial_in` serializes migrated readers with COM1 IRQ 4.
/// `exe_path` is recorded for `/proc/<pid>/exe` (a binary loaded by path).
/// Returns the exit and free-frame snapshot after fenced runner cleanup.
#[cfg_attr(feature = "ktest", allow(dead_code))]
pub fn run_elf_process(
    name: impl Into<ThreadName>,
    space: Arc<AddressSpace>,
    entry: u64,
    rsp: u64,
    io: ConsoleIo,
    exe_path: Option<(Arc<[u8]>, Option<lumen_vfs::Path>)>,
) -> Result<(UserExit, usize), &'static str> {
    let cpu = arch::cpu_index();
    let (handle, slot) =
        spawn_ring3_with_hooks(cpu, name, space, entry, rsp, None, io, false, Vec::new(), exe_path, None)?;
    Ok(join_and_count_frames(handle, move || {
        let res = slot.lock().take().expect("linux process finished without RunResult");
        res.exit
    }))
}

/// Run raw x86-64 user machine code `code` (with optional `data` mapped at
/// `TEST_DATA_VA`) in ring 3 inside a real [`AddressSpace`] on a user thread.
fn run_ring3_program(
    code: &[u8],
    data: &[u8],
    dr0_target: Option<u64>,
    stdin: Vec<u8>,
) -> Result<RunResult, &'static str> {
    let space = Arc::new(AddressSpace::new().map_err(|_| "out of frames for AddressSpace")?);
    let code_len = (code.len() as u64).max(FRAME_SIZE);
    let data_len = (data.len() as u64).max(FRAME_SIZE);
    space.map_eager_with_bytes(TEST_CODE_VA, code_len, Prot::READ | Prot::EXEC, code).map_err(|_| "map code")?;
    space.map_eager_with_bytes(TEST_STACK_VA, FRAME_SIZE, Prot::READ | Prot::WRITE, &[]).map_err(|_| "map stack")?;
    space.map_eager_with_bytes(TEST_DATA_VA, data_len, Prot::READ | Prot::WRITE, data).map_err(|_| "map data")?;

    let (handle, slot) = spawn_ring3_on(
        arch::cpu_index(),
        "usertest",
        space,
        TEST_CODE_VA,
        TEST_STACK_VA + FRAME_SIZE,
        dr0_target,
        ConsoleIo::Capture,
        true,
        stdin,
        None,
    )?;
    let (result, _) =
        join_and_count_frames(handle, move || slot.lock().take().expect("user thread finished without RunResult"));
    Ok(result)
}

/// The runner's frame-accounting boundary: all begun exits have retired stacks.
pub(crate) fn join_and_count_frames<R>(handle: sched::JoinHandle, finish: impl FnOnce() -> R) -> (R, usize) {
    handle.join_exits();
    let result = finish();
    (result, frame::free_frames())
}

/// Tiny x86-64 machine-code builder for ring-3 test programs.
pub(crate) struct CodeBuf(Vec<u8>);

impl CodeBuf {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }
    #[cfg(feature = "ktest")]
    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.0
    }
    pub(crate) fn bytes(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    pub(crate) fn mov_eax(&mut self, imm: u32) {
        self.0.push(0xb8);
        self.0.extend_from_slice(&imm.to_le_bytes());
    }
    fn mov_ebx(&mut self, imm: u32) {
        self.0.push(0xbb);
        self.0.extend_from_slice(&imm.to_le_bytes());
    }
    pub(crate) fn mov_edx(&mut self, imm: u32) {
        self.0.push(0xba);
        self.0.extend_from_slice(&imm.to_le_bytes());
    }
    pub(crate) fn mov_esi(&mut self, imm: u32) {
        self.0.push(0xbe);
        self.0.extend_from_slice(&imm.to_le_bytes());
    }
    pub(crate) fn mov_edi(&mut self, imm: u32) {
        self.0.push(0xbf);
        self.0.extend_from_slice(&imm.to_le_bytes());
    }
    fn mov_ebp(&mut self, imm: u32) {
        self.0.push(0xbd);
        self.0.extend_from_slice(&imm.to_le_bytes());
    }
    fn mov_r12d(&mut self, imm: u32) {
        self.bytes(&[0x41, 0xbc]);
        self.bytes(&imm.to_le_bytes());
    }
    fn mov_r13d(&mut self, imm: u32) {
        self.bytes(&[0x41, 0xbd]);
        self.bytes(&imm.to_le_bytes());
    }
    fn mov_r14d(&mut self, imm: u32) {
        self.bytes(&[0x41, 0xbe]);
        self.bytes(&imm.to_le_bytes());
    }
    fn mov_r15d(&mut self, imm: u32) {
        self.bytes(&[0x41, 0xbf]);
        self.bytes(&imm.to_le_bytes());
    }
    pub(crate) fn mov_r10d(&mut self, imm: u32) {
        self.bytes(&[0x41, 0xba]);
        self.bytes(&imm.to_le_bytes());
    }
    fn mov_r8d(&mut self, imm: u32) {
        self.bytes(&[0x41, 0xb8]);
        self.bytes(&imm.to_le_bytes());
    }
    fn mov_r9d(&mut self, imm: u32) {
        self.bytes(&[0x41, 0xb9]);
        self.bytes(&imm.to_le_bytes());
    }
    fn mov_rax_u64(&mut self, imm: u64) {
        self.bytes(&[0x48, 0xb8]);
        self.bytes(&imm.to_le_bytes());
    }
    fn mov_rcx_u64(&mut self, imm: u64) {
        self.bytes(&[0x48, 0xb9]);
        self.bytes(&imm.to_le_bytes());
    }
    fn mov_rdi_u64(&mut self, imm: u64) {
        self.bytes(&[0x48, 0xbf]);
        self.bytes(&imm.to_le_bytes());
    }
    fn mov_rsi_u64(&mut self, imm: u64) {
        self.bytes(&[0x48, 0xbe]);
        self.bytes(&imm.to_le_bytes());
    }
    fn mov_rdx_u64(&mut self, imm: u64) {
        self.bytes(&[0x48, 0xba]);
        self.bytes(&imm.to_le_bytes());
    }
    fn mov_r10_u64(&mut self, imm: u64) {
        self.bytes(&[0x49, 0xba]);
        self.bytes(&imm.to_le_bytes());
    }
    fn mov_rbp_u64(&mut self, imm: u64) {
        self.bytes(&[0x48, 0xbd]);
        self.bytes(&imm.to_le_bytes());
    }
    pub(crate) fn exit_group_imm(&mut self, code: u32) {
        self.mov_edi(code);
        self.mov_eax(general::__NR_exit_group);
        self.syscall();
    }
    /// Emit `je +12; exit_group(code)` (skips the 12-byte exit sequence when ZF=1).
    fn fail_if_ne(&mut self, code: u32) {
        self.bytes(&[0x74, 0x0c]); // je +12
        self.exit_group_imm(code);
    }
    /// Emit `test rax, rax; jz +12; exit_group(code)`.
    fn fail_if_rax_nonzero(&mut self, code: u32) {
        self.bytes(&[0x48, 0x85, 0xc0]); // test rax, rax
        self.fail_if_ne(code);
    }
    /// Emit `cmp rax, rcx; je +12; exit_group(code)`.
    fn fail_if_rax_ne_rcx(&mut self, code: u32) {
        self.bytes(&[0x48, 0x39, 0xc8]); // cmp rax, rcx
        self.fail_if_ne(code);
    }
    pub(crate) fn syscall(&mut self) {
        self.bytes(&[0x0f, 0x05]);
    }
    fn ud2(&mut self) {
        self.bytes(&[0x0f, 0x0b]);
    }
}

/// Ring-3 program: writes `"hello from ring3\n"` via `SYS_write`, verifies
/// `rax == 17` and all 6 callee-saved GPRs survive `syscall`/`sysretq`, and
/// exits with status 42 (or 99 if any register was clobbered).
fn program_ok() -> (Vec<u8>, &'static [u8]) {
    let msg = b"hello from ring3\n";
    let mut c = CodeBuf::new();
    // Load callee-saved sentinels.
    c.mov_ebx(0x1111_2222);
    c.mov_ebp(0x3333_4444);
    c.mov_r12d(0x5555_6666);
    c.mov_r13d(0x7777_8888);
    c.mov_r14d(0x9999_aaaa);
    c.mov_r15d(0xbbbb_cccc);
    // write(1, TEST_DATA_VA, msg.len())
    c.mov_eax(general::__NR_write);
    c.mov_edi(1);
    c.mov_esi(TEST_DATA_VA as u32);
    c.mov_edx(msg.len() as u32);
    c.syscall();
    // Verify rax == msg.len() and all callee-saved registers match sentinels.
    c.bytes(&[0x35]); // xor eax, imm32
    c.bytes(&(msg.len() as u32).to_le_bytes());
    c.bytes(&[0x81, 0xf3]); // xor ebx, imm32
    c.bytes(&0x1111_2222u32.to_le_bytes());
    c.bytes(&[0x09, 0xd8]); // or eax, ebx
    c.bytes(&[0x81, 0xf5]); // xor ebp, imm32
    c.bytes(&0x3333_4444u32.to_le_bytes());
    c.bytes(&[0x09, 0xe8]); // or eax, ebp
    c.bytes(&[0x41, 0x81, 0xf4]); // xor r12d, imm32
    c.bytes(&0x5555_6666u32.to_le_bytes());
    c.bytes(&[0x44, 0x09, 0xe0]); // or eax, r12d
    c.bytes(&[0x41, 0x81, 0xf5]); // xor r13d, imm32
    c.bytes(&0x7777_8888u32.to_le_bytes());
    c.bytes(&[0x44, 0x09, 0xe8]); // or eax, r13d
    c.bytes(&[0x41, 0x81, 0xf6]); // xor r14d, imm32
    c.bytes(&0x9999_aaaau32.to_le_bytes());
    c.bytes(&[0x44, 0x09, 0xf0]); // or eax, r14d
    c.bytes(&[0x41, 0x81, 0xf7]); // xor r15d, imm32
    c.bytes(&0xbbbb_ccccu32.to_le_bytes());
    c.bytes(&[0x44, 0x09, 0xf8]); // or eax, r15d
    // edi = (eax == 0) ? 42 : 99
    c.bytes(&[0x85, 0xc0]); // test eax, eax
    c.mov_edi(42);
    c.mov_esi(99);
    c.bytes(&[0x0f, 0x45, 0xfe]); // cmovne edi, esi
    c.mov_eax(general::__NR_exit_group);
    c.syscall();
    c.ud2();
    (c.0, msg)
}

/// Ring-3 program exercising the `iretq` syscall return path (`SYS_TEST_IRET_RETURN`).
fn program_iret() -> Vec<u8> {
    let mut c = CodeBuf::new();
    c.mov_eax(SYS_TEST_IRET_RETURN as u32);
    c.syscall();
    // edi = (eax == 0x1337) ? 7 : 98
    c.bytes(&[0x35]); // xor eax, 0x1337
    c.bytes(&0x1337u32.to_le_bytes());
    c.bytes(&[0x85, 0xc0]); // test eax, eax
    c.mov_edi(7);
    c.mov_esi(98);
    c.bytes(&[0x0f, 0x45, 0xfe]); // cmovne edi, esi
    c.mov_eax(general::__NR_exit);
    c.syscall();
    c.ud2();
    c.0
}

/// Ring-3 `#PF`: read from unmapped user address `0x0000_0000_dead_b000`.
fn program_pf() -> Vec<u8> {
    let mut c = CodeBuf::new();
    c.mov_eax(0xdead_b000);
    c.bytes(&[0x8b, 0x00]); // mov eax, [rax]
    c.ud2();
    c.0
}

/// Ring-3 `#UD`: execute `ud2`.
fn program_ud() -> Vec<u8> {
    let mut c = CodeBuf::new();
    c.ud2();
    c.0
}

/// Ring-3 `#GP`: execute privileged `cli` (with `IOPL = 0`).
fn program_gp() -> Vec<u8> {
    let mut c = CodeBuf::new();
    c.bytes(&[0xfa]); // cli
    c.ud2();
    c.0
}

/// Ring-3 `#BP`: execute `int3` (must kill user process, not resume kernel ktest).
fn program_bp() -> Vec<u8> {
    let mut c = CodeBuf::new();
    c.bytes(&[0xcc]); // int3
    c.ud2();
    c.0
}

/// Ring-3 `#DB`: set `RFLAGS.TF = 1` and single-step a `nop`.
fn program_db() -> Vec<u8> {
    let mut c = CodeBuf::new();
    c.bytes(&[0x9c]); // pushfq
    c.bytes(&[0x81, 0x0c, 0x24, 0x00, 0x01, 0x00, 0x00]); // or dword ptr [rsp], 0x100 (TF)
    c.bytes(&[0x9d]); // popfq
    c.bytes(&[0x90, 0x90]); // nop; nop
    c.ud2();
    c.0
}

/// CVE-2018-8897: `MOV SS; SYSCALL` with `TF = 1`, deferring `#DB` onto
/// `LSTAR` (`lumen_syscall_entry`) on `IST_DEBUG`.
fn program_cve_db() -> Vec<u8> {
    let mut c = CodeBuf::new();
    // If the syscall were erroneously executed instead of aborted by the
    // pending debug trap, the process would exit(77) rather than fault(1).
    c.mov_edi(77);
    c.mov_eax(general::__NR_exit);
    c.bytes(&[0x8c, 0xd1]); // mov cx, ss
    c.bytes(&[0x9c]); // pushfq
    c.bytes(&[0x81, 0x0c, 0x24, 0x00, 0x01, 0x00, 0x00]); // or dword ptr [rsp], 0x100 (TF)
    c.bytes(&[0x9d]); // popfq
    c.bytes(&[0x8e, 0xd1]); // mov ss, cx (suppresses #DB for 1 instruction)
    c.syscall(); // #DB delivered at LSTAR (CS = KERNEL_CODE, RSP = user RSP)
    c.ud2();
    c.0
}

/// CVE-2018-8897: `MOV SS; INT3` with `TF = 1`, deferring `#DB` onto IDT
/// vector 3's stub entry before `lumen_isr_common`'s `swapgs`.
fn program_movss_bp() -> Vec<u8> {
    let mut c = CodeBuf::new();
    c.bytes(&[0x8c, 0xd1]); // mov cx, ss
    c.bytes(&[0x9c]); // pushfq
    c.bytes(&[0x81, 0x0c, 0x24, 0x00, 0x01, 0x00, 0x00]); // or dword ptr [rsp], 0x100 (TF)
    c.bytes(&[0x9d]); // popfq
    c.bytes(&[0x8e, 0xd1]); // mov ss, cx (suppresses #DB for 1 instruction)
    c.bytes(&[0xcc]); // int3 (#DB delivered at IDT stub 3 before `swapgs`)
    c.ud2();
    c.0
}

/// Ring-3 test triggering a non-canonical `rip` (`0x0000_8000_0000_0000`) on
/// the `sysretq` or `iretq` return path.
fn program_noncanon(iret_path: bool) -> Vec<u8> {
    let mut c = CodeBuf::new();
    c.mov_eax(if iret_path { SYS_TEST_NONCANON_IRET as u32 } else { SYS_TEST_NONCANON_SYSRET as u32 });
    c.syscall();
    c.ud2();
    c.0
}

/// A little-endian x86-64 ELF64 image of `len` bytes for tests: an `e_type`
/// header, `phdrs` (`(p_type, p_flags, p_offset, p_vaddr, p_filesz,
/// p_memsz)`) right after it, then each `(offset, bytes)` patch.
pub(crate) fn build_elf_with_phdrs(
    e_type: u16,
    entry: u64,
    phdrs: &[(u32, u32, u64, u64, u64, u64)],
    len: usize,
    patches: &[(usize, &[u8])],
) -> Vec<u8> {
    let mut img = vec![0u8; len];
    img[0..4].copy_from_slice(&ELF_MAGIC);
    img[4] = ELFCLASS64;
    img[5] = ELFDATA2LSB;
    img[6] = EV_CURRENT;
    img[0x10..0x12].copy_from_slice(&e_type.to_le_bytes());
    img[0x12..0x14].copy_from_slice(&EM_X86_64.to_le_bytes());
    img[0x14..0x18].copy_from_slice(&u32::from(EV_CURRENT).to_le_bytes());
    img[0x18..0x20].copy_from_slice(&entry.to_le_bytes());
    img[0x20..0x28].copy_from_slice(&(ELF_EHDR_SIZE as u64).to_le_bytes());
    img[0x34..0x36].copy_from_slice(&(ELF_EHDR_SIZE as u16).to_le_bytes());
    img[0x36..0x38].copy_from_slice(&PHDR_MIN_SIZE.to_le_bytes());
    img[0x38..0x3a].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());

    for (idx, &(p_type, flags, off, va, filesz, memsz)) in phdrs.iter().enumerate() {
        let o = ELF_EHDR_SIZE + idx * usize::from(PHDR_MIN_SIZE);
        img[o..o + 4].copy_from_slice(&p_type.to_le_bytes());
        img[o + 4..o + 8].copy_from_slice(&flags.to_le_bytes());
        img[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
        img[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
        img[o + 24..o + 32].copy_from_slice(&va.to_le_bytes());
        img[o + 32..o + 40].copy_from_slice(&filesz.to_le_bytes());
        img[o + 40..o + 48].copy_from_slice(&memsz.to_le_bytes());
        img[o + 48..o + 56].copy_from_slice(&FRAME_SIZE.to_le_bytes());
    }
    for &(off, bytes) in patches {
        img[off..off + bytes.len()].copy_from_slice(bytes);
    }
    img
}

/// Exercise malformed/W+X/overlapping/kernel-half/PT_INTERP/RELRO-W+X ELF
/// rejections through `AddressSpace::from_elf`, verifying zero frame and heap
/// leaks across all rejections.
fn run_bad_elf_tests(ctx: &mut Ctx<'_>) {
    // Pre-build all bad ELF images before measuring frames/heap so test fixture
    // allocation itself isn't counted as a loader leak.
    let bad_truncated = b"\x7fELF\x02\x01\x01".to_vec();
    let bad_wx = build_elf_with_phdrs(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_W | PF_X, 0x100, 0x40_1000, 0x10, 0x10)],
        0x1000,
        &[],
    );
    let bad_overlap = build_elf_with_phdrs(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x100, 0x40_1000, 0x200, 0x200), (PT_LOAD, PF_R, 0x200, 0x40_1100, 0x200, 0x200)],
        0x1000,
        &[],
    );
    let bad_kernel_half = build_elf_with_phdrs(
        ET_EXEC,
        0xffff_8000_0000_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x100, 0xffff_8000_0000_1000, 0x10, 0x10)],
        0x1000,
        &[],
    );
    let bad_interp = build_elf_with_phdrs(
        ET_EXEC,
        0x40_1000,
        &[(PT_INTERP, PF_R, 0x100, 0x40_0100, 0x20, 0x20), (PT_LOAD, PF_R | PF_X, 0x100, 0x40_1000, 0x10, 0x10)],
        0x1000,
        &[],
    );
    let bad_shared_wx = build_elf_with_phdrs(
        ET_EXEC,
        0x40_1000,
        &[
            (PT_LOAD, PF_R | PF_X, 0x100, 0x40_1000, 0x400, 0x400),
            (PT_LOAD, PF_R | PF_W, 0x500, 0x40_1400, 0x400, 0x400),
        ],
        0x1000,
        &[],
    );
    // Passes `LoadedElf::parse` but places PT_LOAD inside the reserved stack +
    // guard region, exercising `commit_loaded_elf` rejection + AddressSpace::drop.
    let bad_stack_overlap = build_elf_with_phdrs(
        ET_EXEC,
        USER_STACK_BOTTOM,
        &[(PT_LOAD, PF_R | PF_X, 0x100, USER_STACK_BOTTOM, 0x10, 0x10)],
        0x1000,
        &[],
    );

    type BadElfCase<'a> = (&'static str, &'a [u8], fn(&UserVmError) -> bool);
    let cases: [BadElfCase<'_>; 7] = [
        ("truncated", &bad_truncated, |e| matches!(e, UserVmError::Elf(ElfLoadError::Truncated))),
        ("wx", &bad_wx, |e| matches!(e, UserVmError::Elf(ElfLoadError::WritableAndExecutable { .. }))),
        ("overlap", &bad_overlap, |e| matches!(e, UserVmError::Elf(ElfLoadError::OverlappingSegments { .. }))),
        ("kernel_half", &bad_kernel_half, |e| matches!(e, UserVmError::Elf(ElfLoadError::AddressOutOfRange { .. }))),
        ("pt_interp", &bad_interp, |e| matches!(e, UserVmError::Elf(ElfLoadError::DynamicInterpreterUnsupported))),
        ("shared_wx", &bad_shared_wx, |e| {
            matches!(e, UserVmError::Elf(ElfLoadError::SharedPageWritableAndExecutable { .. }))
        }),
        ("stack_overlap", &bad_stack_overlap, |e| {
            matches!(e, UserVmError::Layout(crate::mm::user_vm::LayoutClash::MainOnStack))
        }),
    ];

    // Pre-warm kernel heap before measuring so first-time heap expansion is
    // not counted as a loader leak.
    let _warm: Vec<u8> = vec![0u8; 8192];
    drop(_warm);

    let frames_before = frame::free_frames();
    let heap_before = heap::stats().used;
    let mut rejected = 0usize;
    for (name, img, check) in cases {
        match AddressSpace::from_elf(img, &[b"/bad"], &[], b"/bad", [0; 16]) {
            Err(err) if check(&err) => rejected += 1,
            Err(err) => {
                return ctx.fail(format_args!("usertest: bad_elf {name}: unexpected error {err}"));
            }
            Ok((space, _)) => {
                space.teardown();
                return ctx.fail(format_args!("usertest: bad_elf {name}: unexpectedly accepted"));
            }
        }
    }
    let frames_after = frame::free_frames();
    let heap_after = heap::stats().used;
    let leaked_frames = frames_before as i64 - frames_after as i64;
    let leaked_heap = heap_after as i64 - heap_before as i64;
    let _ = writeln!(
        ctx.out,
        "usertest: bad_elf rejected={rejected} leaked_frames={leaked_frames} leaked_heap={leaked_heap}"
    );
}

/// Ring-3 machine code (loaded as a real static ELF64) exercising:
/// `mmap` (2 pages lazy RW), demand-paged `#PF` zero-fill, `mprotect(PROT_NONE)`
/// -> `mprotect(PROT_READ|PROT_WRITE)` preserving data, byte-granular `brk`
/// grow/shrink/invalid, and `munmap` freeing frames. Exits 0 on success.
fn program_mmap_brk() -> Vec<u8> {
    const SENT0: u64 = 0x1122_3344_5566_7788;
    const SENT1: u64 = 0xaabb_ccdd_eeff_0011;
    const BRK0: u64 = 0xdead_beef_cafe_babe;
    const BRK1: u64 = 0x55aa_55aa_55aa_55aa;

    let mut c = CodeBuf::new();
    // 1. rbx = mmap(0, 2*4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
    c.mov_eax(general::__NR_mmap);
    c.mov_edi(0);
    c.mov_esi(2 * FRAME_SIZE as u32);
    c.mov_edx(general::PROT_READ | general::PROT_WRITE);
    c.mov_r10d(general::MAP_PRIVATE | general::MAP_ANONYMOUS);
    c.mov_r8d(u32::MAX);
    c.mov_r9d(0);
    c.syscall();
    // Check rax > 0 (not negative errno): test rax, rax; jns +12; exit_group(1)
    c.bytes(&[0x48, 0x85, 0xc0]);
    c.bytes(&[0x79, 0x0c]);
    c.exit_group_imm(1);
    c.bytes(&[0x48, 0x89, 0xc3]); // mov rbx, rax

    // 2. Verify demand-paged zero-fill on page 0 and page 1.
    c.bytes(&[0x48, 0x8b, 0x03]); // mov rax, [rbx]
    c.fail_if_rax_nonzero(2);
    c.bytes(&[0x48, 0x8b, 0x83]); // mov rax, [rbx + 4096]
    c.bytes(&(FRAME_SIZE as u32).to_le_bytes());
    c.fail_if_rax_nonzero(3);

    // 3. Write sentinels into page 0 and page 1.
    c.mov_rcx_u64(SENT0);
    c.bytes(&[0x48, 0x89, 0x0b]); // mov [rbx], rcx
    c.mov_rcx_u64(SENT1);
    c.bytes(&[0x48, 0x89, 0x8b]); // mov [rbx + 4096], rcx
    c.bytes(&(FRAME_SIZE as u32).to_le_bytes());

    // 4. mprotect(rbx, 4096, PROT_NONE) -> 0
    c.mov_eax(general::__NR_mprotect);
    c.bytes(&[0x48, 0x89, 0xdf]); // mov rdi, rbx
    c.mov_esi(FRAME_SIZE as u32);
    c.mov_edx(general::PROT_NONE);
    c.syscall();
    c.fail_if_rax_nonzero(4);

    // 5. mprotect(rbx, 4096, PROT_READ|PROT_WRITE) -> 0
    c.mov_eax(general::__NR_mprotect);
    c.bytes(&[0x48, 0x89, 0xdf]); // mov rdi, rbx
    c.mov_esi(FRAME_SIZE as u32);
    c.mov_edx(general::PROT_READ | general::PROT_WRITE);
    c.syscall();
    c.fail_if_rax_nonzero(5);

    // 6. Verify page 0 sentinel survived PROT_NONE round-trip and page 1 is intact.
    c.bytes(&[0x48, 0x8b, 0x03]); // mov rax, [rbx]
    c.mov_rcx_u64(SENT0);
    c.fail_if_rax_ne_rcx(6);
    c.bytes(&[0x48, 0x8b, 0x83]); // mov rax, [rbx + 4096]
    c.bytes(&(FRAME_SIZE as u32).to_le_bytes());
    c.mov_rcx_u64(SENT1);
    c.fail_if_rax_ne_rcx(7);

    // 7. rbp = brk(0) (initial_brk)
    c.mov_eax(general::__NR_brk);
    c.mov_edi(0);
    c.syscall();
    c.bytes(&[0x48, 0x89, 0xc5]); // mov rbp, rax

    // 8. brk(rbp + 137) -> exact rbp + 137
    c.mov_eax(general::__NR_brk);
    c.bytes(&[0x48, 0x8d, 0xbd]); // lea rdi, [rbp + 137]
    c.bytes(&137u32.to_le_bytes());
    c.syscall();
    c.bytes(&[0x48, 0x89, 0xf9]); // mov rcx, rdi (rdi preserved across syscall; rcx clobbered)
    c.fail_if_rax_ne_rcx(8);

    // 9. Verify brk page 0 demand-paged zero-fill, write BRK0.
    c.bytes(&[0x48, 0x8b, 0x85]); // mov rax, [rbp + 0]
    c.bytes(&0u32.to_le_bytes());
    c.fail_if_rax_nonzero(9);
    c.mov_rcx_u64(BRK0);
    c.bytes(&[0x48, 0x89, 0x8d]); // mov [rbp + 0], rcx
    c.bytes(&0u32.to_le_bytes());

    // 10. brk(rbp + 4096 + 500) -> exact, verify zero-fill on page 1, write BRK1.
    c.mov_eax(general::__NR_brk);
    c.bytes(&[0x48, 0x8d, 0xbd]); // lea rdi, [rbp + 4596]
    c.bytes(&(FRAME_SIZE as u32 + 500).to_le_bytes());
    c.syscall();
    c.bytes(&[0x48, 0x89, 0xf9]); // mov rcx, rdi
    c.fail_if_rax_ne_rcx(10);
    c.bytes(&[0x48, 0x8b, 0x85]); // mov rax, [rbp + 4096]
    c.bytes(&(FRAME_SIZE as u32).to_le_bytes());
    c.fail_if_rax_nonzero(11);
    c.mov_rcx_u64(BRK1);
    c.bytes(&[0x48, 0x89, 0x8d]); // mov [rbp + 4096], rcx
    c.bytes(&(FRAME_SIZE as u32).to_le_bytes());

    // 11. Shrink brk back to rbp + 137 -> exact, page 0 data still intact.
    c.mov_eax(general::__NR_brk);
    c.bytes(&[0x48, 0x8d, 0xbd]); // lea rdi, [rbp + 137]
    c.bytes(&137u32.to_le_bytes());
    c.syscall();
    c.bytes(&[0x48, 0x89, 0xf9]); // mov rcx, rdi
    c.fail_if_rax_ne_rcx(12);
    c.bytes(&[0x48, 0x8b, 0x85]); // mov rax, [rbp + 0]
    c.bytes(&0u32.to_le_bytes());
    c.mov_rcx_u64(BRK0);
    c.fail_if_rax_ne_rcx(13);

    // 12. Invalid brk(rbp - 16) returns unchanged rbp + 137.
    c.mov_eax(general::__NR_brk);
    c.bytes(&[0x48, 0x8d, 0xbd]); // lea rdi, [rbp - 16]
    c.bytes(&(-16i32 as u32).to_le_bytes());
    c.syscall();
    c.bytes(&[0x48, 0x8d, 0x8d]); // lea rcx, [rbp + 137]
    c.bytes(&137u32.to_le_bytes());
    c.fail_if_rax_ne_rcx(14);

    // 13. munmap(rbx, 2*4096) -> 0
    c.mov_eax(general::__NR_munmap);
    c.bytes(&[0x48, 0x89, 0xdf]); // mov rdi, rbx
    c.mov_esi(2 * FRAME_SIZE as u32);
    c.syscall();
    c.fail_if_rax_nonzero(15);

    // 14. Clean exit(0).
    c.exit_group_imm(0);
    c.ud2();
    c.0
}

fn run_mmap_brk_test(ctx: &mut Ctx<'_>) {
    let code = program_mmap_brk();
    let elf = build_elf_with_phdrs(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, code.len() as u64, code.len() as u64)],
        0x2000,
        &[(0x1000, &code)],
    );
    // Pre-warm heap so thread/slot metadata reuses existing heap pages.
    let _warm: Vec<u8> = vec![0u8; 8192];
    drop(_warm);

    let frames_before = frame::free_frames();
    let (space, prog) = match AddressSpace::from_elf(&elf, &[b"/mmap_brk"], &[], b"/mmap_brk", [0x11; 16]) {
        Ok(loaded) => loaded,
        Err(e) => return ctx.fail(format_args!("usertest: mmap_brk load failed: {e}")),
    };
    let space = Arc::new(space);
    let (handle, slot) = match spawn_ring3_on(
        arch::cpu_index(),
        "mmap-brk",
        space,
        prog.entry,
        prog.rsp,
        None,
        ConsoleIo::Capture,
        true,
        Vec::new(),
        None,
    ) {
        Ok(pair) => pair,
        Err(e) => return ctx.fail(format_args!("usertest: mmap_brk spawn failed: {e}")),
    };
    handle.join();
    let result = slot.lock().take().expect("mmap-brk finished without RunResult");
    drop(slot);
    let frames_after = frame::free_frames();
    let leaked_frames = frames_before as i64 - frames_after as i64;
    match result.exit {
        UserExit::Exited(status) => {
            let _ = writeln!(ctx.out, "usertest: mmap_brk exit={status} leaked_frames={leaked_frames}");
        }
        other => {
            ctx.fail(format_args!("usertest: mmap_brk unexpected exit {other:?} leaked_frames={leaked_frames}"));
        }
    }
}

/// Ring-3 machine code + data for one worker in the concurrent same-CPU
/// SSE (`xmm0`–`xmm7`) + TLS (`IA32_FS_BASE` / `%fs:0`) preemption test.
fn program_sse_tls(worker_bit: u32, tls_offset: u64, seed: u8, min_preempts: u8) -> (Vec<u8>, Vec<u8>) {
    // Data page layout at TEST_DATA_VA:
    //   [0x000..0x080]: 8 x 16-byte distinct expected patterns for xmm0..xmm7
    //   [0x080..0x088]: scratch u64 for arch_prctl(ARCH_GET_FS)
    //   [tls_offset..tls_offset+24]: TLS block (fs:0 = sentinel0, fs:8 = sentinel1, fs:16 = iter)
    let mut data = vec![0u8; 0x300];
    for reg in 0..8usize {
        for b in 0..16usize {
            data[reg * 16 + b] = seed.wrapping_add((reg as u8).wrapping_mul(17)).wrapping_add(b as u8);
        }
    }
    let tls_addr = TEST_DATA_VA + tls_offset;
    let getfs_scratch = TEST_DATA_VA + 0x80;
    let tls_sent0 = u64::from_le_bytes([seed; 8]) ^ 0x1357_2468_9bdf_0246;
    let tls_sent1 = !tls_sent0;

    let mut c = CodeBuf::new();
    // 1. arch_prctl(ARCH_SET_FS, tls_addr) -> 0
    c.mov_eax(general::__NR_arch_prctl);
    c.mov_edi(ARCH_SET_FS);
    c.mov_rsi_u64(tls_addr);
    c.syscall();
    c.fail_if_rax_nonzero(1);

    // 2. arch_prctl(ARCH_GET_FS, getfs_scratch) -> 0 and *getfs_scratch == tls_addr
    c.mov_eax(general::__NR_arch_prctl);
    c.mov_edi(ARCH_GET_FS);
    c.mov_rsi_u64(getfs_scratch);
    c.syscall();
    c.fail_if_rax_nonzero(2);
    c.mov_rbp_u64(TEST_DATA_VA);
    c.bytes(&[0x48, 0x8b, 0x85]); // mov rax, [rbp + 0x80]
    c.bytes(&0x80u32.to_le_bytes());
    c.mov_rcx_u64(tls_addr);
    c.fail_if_rax_ne_rcx(3);

    // 3. rbx = 0; initialize %fs:0, %fs:8, %fs:16.
    c.bytes(&[0x31, 0xdb]); // xor ebx, ebx
    c.mov_rcx_u64(tls_sent0);
    c.bytes(&[0x64, 0x48, 0x89, 0x4b, 0x00]); // mov fs:[rbx + 0], rcx
    c.mov_rcx_u64(tls_sent1);
    c.bytes(&[0x64, 0x48, 0x89, 0x4b, 0x08]); // mov fs:[rbx + 8], rcx
    c.bytes(&[0x48, 0x31, 0xc9]); // xor rcx, rcx
    c.bytes(&[0x64, 0x48, 0x89, 0x4b, 0x10]); // mov fs:[rbx + 16], rcx
    c.bytes(&[0x4d, 0x31, 0xe4]); // xor r12, r12 (expected local counter)

    // 4. Load xmm0..xmm7 ONCE from [rbp + k*16]; never reloaded inside loop.
    for k in 0..8u8 {
        c.bytes(&[0xf3, 0x0f, 0x6f, 0x45 | (k << 3), k * 16]); // movdqu xmmK, [rbp + k*16]
    }

    // 5. Loop verifying xmm0..xmm7 and %fs:0/%fs:8/%fs:16 across >= min_preempts switches.
    let loop_top = c.0.len();
    for k in 0..8u8 {
        // movdqu xmm8, [rbp + k*16]
        c.bytes(&[0xf3, 0x44, 0x0f, 0x6f, 0x45, k * 16]);
        // pcmpeqb xmm8, xmmK
        c.bytes(&[0x66, 0x44, 0x0f, 0x74, 0xc0 | k]);
        // pmovmskb eax, xmm8
        c.bytes(&[0x66, 0x41, 0x0f, 0xd7, 0xc0]);
        // cmp eax, 0xffff; je +12; exit_group(10 + k)
        c.bytes(&[0x3d, 0xff, 0xff, 0x00, 0x00]);
        c.fail_if_ne(10 + u32::from(k));
    }

    // Verify %fs:0 == tls_sent0, %fs:8 == tls_sent1, %fs:16 == r12, then increment both.
    c.bytes(&[0x64, 0x48, 0x8b, 0x43, 0x00]); // mov rax, fs:[rbx + 0]
    c.mov_rcx_u64(tls_sent0);
    c.fail_if_rax_ne_rcx(20);
    c.bytes(&[0x64, 0x48, 0x8b, 0x43, 0x08]); // mov rax, fs:[rbx + 8]
    c.mov_rcx_u64(tls_sent1);
    c.fail_if_rax_ne_rcx(21);
    c.bytes(&[0x64, 0x48, 0x8b, 0x43, 0x10]); // mov rax, fs:[rbx + 16]
    c.bytes(&[0x4c, 0x39, 0xe0]); // cmp rax, r12
    c.fail_if_ne(22);
    c.bytes(&[0x49, 0xff, 0xc4]); // inc r12
    c.bytes(&[0x64, 0x4c, 0x89, 0x63, 0x10]); // mov fs:[rbx + 16], r12

    // Short busy spin while holding live xmm0..xmm7 and %fs so timer ticks fire in ring 3.
    c.bytes(&[0xb9]); // mov ecx, 2000
    c.bytes(&2000u32.to_le_bytes());
    c.bytes(&[0xf3, 0x90]); // pause
    c.bytes(&[0xff, 0xc9]); // dec ecx
    c.bytes(&[0x75, 0xfa]); // jnz -6

    // Check how many real scheduler switches have occurred since both workers entered ring 3.
    c.mov_eax(SYS_TEST_PREEMPT_COUNT as u32);
    c.mov_edi(worker_bit);
    c.syscall();
    c.bytes(&[0x48, 0x83, 0xf8, min_preempts]); // cmp rax, min_preempts
    let disp = (loop_top as i64 - (c.0.len() as i64 + 6)) as i32;
    c.bytes(&[0x0f, 0x82]); // jb loop_top
    c.bytes(&disp.to_le_bytes());

    c.exit_group_imm(0);
    c.ud2();
    (c.0, data)
}

fn run_sse_tls_test(ctx: &mut Ctx<'_>) {
    const MIN_PREEMPTS: u8 = 6;
    // Pin BOTH user processes to the same CPU (prefer AP 1 if online so serial
    // shell I/O never competes; otherwise CPU 0).
    let target_cpu = if sched::running_on(1) { 1 } else { arch::cpu_index() };

    let (code_a, data_a) = program_sse_tls(1, 0x100, 0x21, MIN_PREEMPTS);
    let (code_b, data_b) = program_sse_tls(2, 0x200, 0x97, MIN_PREEMPTS);

    let _warm: Vec<u8> = vec![0u8; 8192];
    drop(_warm);

    let frames_before = frame::free_frames();
    SSE_TLS_SYNC.ready_mask.store(0, Ordering::Release);
    SSE_TLS_SYNC.aborted.store(false, Ordering::Release);
    SSE_TLS_SYNC.base_switches.store(0, Ordering::Release);
    SSE_TLS_SYNC.target_cpu.store(target_cpu, Ordering::Release);

    let make_space = |code: &[u8], data: &[u8]| -> Result<Arc<AddressSpace>, &'static str> {
        let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
        space.map_eager_with_bytes(TEST_CODE_VA, FRAME_SIZE, Prot::READ | Prot::EXEC, code).map_err(|_| "map code")?;
        space
            .map_eager_with_bytes(TEST_STACK_VA, FRAME_SIZE, Prot::READ | Prot::WRITE, &[])
            .map_err(|_| "map stack")?;
        space.map_eager_with_bytes(TEST_DATA_VA, FRAME_SIZE, Prot::READ | Prot::WRITE, data).map_err(|_| "map data")?;
        Ok(space)
    };

    let space_a = match make_space(&code_a, &data_a) {
        Ok(s) => s,
        Err(e) => return ctx.fail(format_args!("usertest: sse_tls space_a: {e}")),
    };
    let space_b = match make_space(&code_b, &data_b) {
        Ok(s) => s,
        Err(e) => return ctx.fail(format_args!("usertest: sse_tls space_b: {e}")),
    };

    let (ha, slot_a) = match spawn_ring3_on(
        target_cpu,
        "sse-tls-a",
        space_a,
        TEST_CODE_VA,
        TEST_STACK_VA + FRAME_SIZE,
        None,
        ConsoleIo::Capture,
        true,
        Vec::new(),
        None,
    ) {
        Ok(p) => p,
        Err(e) => return ctx.fail(format_args!("usertest: sse_tls spawn A: {e}")),
    };
    let (hb, slot_b) = match spawn_ring3_on(
        target_cpu,
        "sse-tls-b",
        space_b,
        TEST_CODE_VA,
        TEST_STACK_VA + FRAME_SIZE,
        None,
        ConsoleIo::Capture,
        true,
        Vec::new(),
        None,
    ) {
        Ok(p) => p,
        Err(e) => {
            SSE_TLS_SYNC.aborted.store(true, Ordering::Release);
            ha.join();
            return ctx.fail(format_args!("usertest: sse_tls spawn B: {e}"));
        }
    };

    ha.join();
    hb.join();

    let base = SSE_TLS_SYNC.base_switches.load(Ordering::Acquire);
    let switches = if base > 0 { sched::switch_count(target_cpu).saturating_sub(base) } else { 0 };
    let res_a = slot_a.lock().take().expect("sse-tls-a finished without RunResult");
    let res_b = slot_b.lock().take().expect("sse-tls-b finished without RunResult");
    drop(slot_a);
    drop(slot_b);

    let frames_after = frame::free_frames();
    let leaked_frames = frames_before as i64 - frames_after as i64;

    match (res_a.exit, res_b.exit) {
        (UserExit::Exited(ea), UserExit::Exited(eb)) => {
            let _ = writeln!(
                ctx.out,
                "usertest: sse_tls cpu={target_cpu} exit_a={ea} exit_b={eb} switches={switches} leaked_frames={leaked_frames}"
            );
        }
        (ea, eb) => {
            ctx.fail(format_args!(
                "usertest: sse_tls unexpected exit a={ea:?} b={eb:?} switches={switches} leaked_frames={leaked_frames}"
            ));
        }
    }
}

/// Ring-3 program exercising every pointer-taking M6 syscall with null,
/// kernel-half, and unmapped user pointers (`-EFAULT`), plus unknown syscall
/// (`-ENOSYS`), closed-fd operations (`-EBADF`), invalid arguments
/// (`-EINVAL`/`-ERANGE`/`-ESRCH`/`-ENOTTY`), and zero-length iovec skipping.
fn program_bad_ptrs() -> (Vec<u8>, Vec<u8>) {
    const NULL_VA: u64 = 0;
    const LOW_BAD_VA: u64 = 0x1000;
    const KERNEL_VA: u64 = 0xffff_8000_0000_0000;
    const UNMAPPED_VA: u64 = TEST_DATA_VA + FRAME_SIZE;

    let valid_buf = TEST_DATA_VA;
    let iov_bad_unmapped = TEST_DATA_VA + 0x20;
    let iov_bad_kernel = TEST_DATA_VA + 0x30;
    let iov_skip_zero = TEST_DATA_VA + 0x40;
    let valid_out = TEST_DATA_VA + 0x100;

    let mut data = vec![0u8; 0x300];
    data[0..4].copy_from_slice(b"ok!\n");
    // iov_bad_unmapped: { base = UNMAPPED_VA, len = 4 }
    data[0x20..0x28].copy_from_slice(&UNMAPPED_VA.to_le_bytes());
    data[0x28..0x30].copy_from_slice(&4u64.to_le_bytes());
    // iov_bad_kernel: { base = KERNEL_VA, len = 4 }
    data[0x30..0x38].copy_from_slice(&KERNEL_VA.to_le_bytes());
    data[0x38..0x40].copy_from_slice(&4u64.to_le_bytes());
    // iov_skip_zero: [ { base = 0, len = 0 }, { base = valid_buf, len = 4 } ]
    data[0x40..0x48].copy_from_slice(&0u64.to_le_bytes());
    data[0x48..0x50].copy_from_slice(&0u64.to_le_bytes());
    data[0x50..0x58].copy_from_slice(&valid_buf.to_le_bytes());
    data[0x58..0x60].copy_from_slice(&4u64.to_le_bytes());

    let efault = -(errno::EFAULT as i64) as u64;
    let enosys = -(errno::ENOSYS as i64) as u64;
    let ebadf = -(errno::EBADF as i64) as u64;
    let einval = -(errno::EINVAL as i64) as u64;
    let erange = -(errno::ERANGE as i64) as u64;
    let esrch = -(errno::ESRCH as i64) as u64;
    let enotty = -(errno::ENOTTY as i64) as u64;

    let mut c = CodeBuf::new();
    let mut step = 1u32;
    let mut check_syscall = |c: &mut CodeBuf, nr: u32, a1: u64, a2: u64, a3: u64, a4: u64, expect: u64| {
        c.mov_eax(nr);
        c.mov_rdi_u64(a1);
        c.mov_rsi_u64(a2);
        c.mov_rdx_u64(a3);
        c.mov_r10_u64(a4);
        c.syscall();
        c.mov_rcx_u64(expect);
        c.fail_if_rax_ne_rcx(step);
        step += 1;
    };

    for bad in [NULL_VA, KERNEL_VA, UNMAPPED_VA] {
        // 1. read / write
        check_syscall(&mut c, general::__NR_read, 0, bad, 4, 0, efault);
        check_syscall(&mut c, general::__NR_write, 1, bad, 4, 0, efault);
        // 2. readv / writev (bad iov array pointer)
        check_syscall(&mut c, general::__NR_readv, 0, bad, 1, 0, efault);
        check_syscall(&mut c, general::__NR_writev, 1, bad, 1, 0, efault);
        // 3. fstat
        check_syscall(&mut c, general::__NR_fstat, 1, bad, 0, 0, efault);
        // 4. ioctl TCGETS / TCSETS / TIOCGWINSZ
        check_syscall(&mut c, general::__NR_ioctl, 1, u64::from(ioctl::TCGETS), bad, 0, efault);
        check_syscall(&mut c, general::__NR_ioctl, 1, u64::from(ioctl::TCSETS), bad, 0, efault);
        check_syscall(&mut c, general::__NR_ioctl, 1, u64::from(ioctl::TIOCGWINSZ), bad, 0, efault);
        // 5. uname / getcwd
        check_syscall(&mut c, general::__NR_uname, bad, 0, 0, 0, efault);
        check_syscall(&mut c, general::__NR_getcwd, bad, 64, 0, 0, efault);
        // 6. arch_prctl(ARCH_GET_FS)
        check_syscall(&mut c, general::__NR_arch_prctl, u64::from(ARCH_GET_FS), bad, 0, 0, efault);
        // 7. clock_gettime
        check_syscall(&mut c, general::__NR_clock_gettime, u64::from(general::CLOCK_MONOTONIC), bad, 0, 0, efault);
        // 8. getrandom / poll
        check_syscall(&mut c, general::__NR_getrandom, bad, 8, 0, 0, efault);
        check_syscall(&mut c, general::__NR_poll, bad, 1, 0, 0, efault);
    }

    // Optional-pointer syscalls (where NULL means "omitted"): test non-null
    // invalid addresses below USER_MIN, in the kernel half, and unmapped user VA.
    for bad in [LOW_BAD_VA, KERNEL_VA, UNMAPPED_VA] {
        // 9. rt_sigaction (act and oldact)
        check_syscall(&mut c, general::__NR_rt_sigaction, 15, bad, 0, 8, efault);
        check_syscall(&mut c, general::__NR_rt_sigaction, 15, 0, bad, 8, efault);
        // 10. rt_sigprocmask (set and oldset)
        check_syscall(&mut c, general::__NR_rt_sigprocmask, u64::from(general::SIG_SETMASK), bad, 0, 8, efault);
        check_syscall(&mut c, general::__NR_rt_sigprocmask, u64::from(general::SIG_SETMASK), 0, bad, 8, efault);
        // 11. prlimit64 (new and old)
        check_syscall(&mut c, general::__NR_prlimit64, 0, u64::from(general::RLIMIT_STACK), bad, 0, efault);
        check_syscall(&mut c, general::__NR_prlimit64, 0, u64::from(general::RLIMIT_STACK), 0, bad, efault);
    }

    // Valid iov array with bad iov_base (both unmapped user page and kernel address).
    check_syscall(&mut c, general::__NR_readv, 0, iov_bad_unmapped, 1, 0, efault);
    check_syscall(&mut c, general::__NR_readv, 0, iov_bad_kernel, 1, 0, efault);
    check_syscall(&mut c, general::__NR_writev, 1, iov_bad_unmapped, 1, 0, efault);
    check_syscall(&mut c, general::__NR_writev, 1, iov_bad_kernel, 1, 0, efault);

    // Zero-length iovec with null iov_base must be skipped cleanly.
    check_syscall(&mut c, general::__NR_writev, 1, iov_skip_zero, 2, 0, 4);
    check_syscall(&mut c, general::__NR_readv, 0, iov_skip_zero, 2, 0, 4);

    // Writing through a syscall to a mapped read-only user page (TEST_CODE_VA, R-X)
    // must fault via CR0.WP + `.lumen_fixup` and return -EFAULT.
    check_syscall(&mut c, general::__NR_uname, TEST_CODE_VA, 0, 0, 0, efault);

    // Unknown syscall returns -ENOSYS (-38), including on repeated calls (once-per-boot log).
    check_syscall(&mut c, 999, 0, 0, 0, 0, enosys);
    check_syscall(&mut c, 999, 0, 0, 0, 0, enosys);

    // Invalid argument checks.
    check_syscall(&mut c, general::__NR_getcwd, valid_out, 1, 0, 0, erange);
    check_syscall(&mut c, general::__NR_getcwd, valid_out, 64, 0, 0, 2);
    check_syscall(&mut c, general::__NR_ioctl, 1, 0x9999, valid_out, 0, enotty);
    check_syscall(&mut c, general::__NR_arch_prctl, u64::from(ARCH_SET_FS), KERNEL_VA, 0, 0, einval);
    check_syscall(&mut c, general::__NR_clock_gettime, 99, valid_out, 0, 0, einval);
    check_syscall(&mut c, general::__NR_clock_gettime, u64::from(general::CLOCK_REALTIME), valid_out, 0, 0, 0);
    check_syscall(&mut c, general::__NR_getrandom, valid_out, 8, 0x8000, 0, einval);
    check_syscall(
        &mut c,
        general::__NR_getrandom,
        valid_out,
        8,
        u64::from(general::GRND_RANDOM | general::GRND_INSECURE),
        0,
        einval,
    );
    check_syscall(&mut c, general::__NR_getrandom, valid_out, 8, 0, 0, 8);
    check_syscall(&mut c, general::__NR_prlimit64, 999_999, u64::from(general::RLIMIT_STACK), 0, valid_out, esrch);
    check_syscall(&mut c, general::__NR_prlimit64, 0, u64::from(general::RLIM_NLIMITS), 0, valid_out, einval);
    check_syscall(&mut c, general::__NR_prlimit64, 0, u64::from(general::RLIMIT_STACK), 0, valid_out, 0);
    check_syscall(&mut c, general::__NR_rt_sigaction, u64::from(general::SIGKILL), valid_out, 0, 8, einval);
    check_syscall(&mut c, general::__NR_rt_sigaction, u64::from(general::SIGSTOP), valid_out, 0, 8, einval);

    // Closed-fd checks: close(2) -> 0, then write/fstat/ioctl/read/close(2) -> -EBADF.
    check_syscall(&mut c, general::__NR_close, 2, 0, 0, 0, 0);
    check_syscall(&mut c, general::__NR_close, 2, 0, 0, 0, ebadf);
    check_syscall(&mut c, general::__NR_write, 2, valid_buf, 4, 0, ebadf);
    check_syscall(&mut c, general::__NR_fstat, 2, valid_out, 0, 0, ebadf);
    check_syscall(&mut c, general::__NR_ioctl, 2, u64::from(ioctl::TCGETS), valid_out, 0, ebadf);
    check_syscall(&mut c, general::__NR_read, 2, valid_out, 4, 0, ebadf);

    // close(0) -> 0, then read/readv(0) -> -EBADF.
    check_syscall(&mut c, general::__NR_close, 0, 0, 0, 0, 0);
    check_syscall(&mut c, general::__NR_read, 0, valid_out, 4, 0, ebadf);
    check_syscall(&mut c, general::__NR_readv, 0, iov_skip_zero, 2, 0, ebadf);

    // A number past `u32::MAX` whose low 32 bits are `getpid`'s: -ENOSYS, not
    // routed by its low half (`check_syscall` sets only `eax`).
    c.mov_rax_u64((1 << 32) | u64::from(general::__NR_getpid));
    c.mov_rdi_u64(0);
    c.mov_rsi_u64(0);
    c.mov_rdx_u64(0);
    c.mov_r10_u64(0);
    c.syscall();
    c.mov_rcx_u64(enosys);
    c.fail_if_rax_ne_rcx(step);

    c.exit_group_imm(0);
    c.ud2();
    (c.0, data)
}

fn run_bad_ptrs_test(ctx: &mut Ctx<'_>) {
    let (code, data) = program_bad_ptrs();
    let _warm: Vec<u8> = vec![0u8; 16 * 1024];
    drop(_warm);

    let frames_before = frame::free_frames();
    // Pre-seed stdin so read/readv bad-pointer cases attempt copy_to_user and
    // exercise .lumen_fixup even on unmapped user pages.
    let result = match run_ring3_program(&code, &data, None, vec![b'A'; 64]) {
        Ok(r) => r,
        Err(e) => return ctx.fail(format_args!("usertest: bad_ptrs {e}")),
    };
    let exit = result.exit;
    drop(result);
    let frames_after = frame::free_frames();
    let leaked_frames = frames_before as i64 - frames_after as i64;
    match exit {
        UserExit::Exited(status) => {
            let _ = writeln!(ctx.out, "usertest: bad_ptrs exit={status} leaked_frames={leaked_frames}");
        }
        other => {
            ctx.fail(format_args!("usertest: bad_ptrs unexpected exit {other:?} leaked_frames={leaked_frames}"));
        }
    }
}

/// Shell command: `usertest <ok|iret|pf|ud|gp|bp|db|cve_db|lstar_db|movss_bp|stub_db|noncanon|noncanon-iret|bad_elf|mmap_brk|sse_tls|bad_ptrs>`.
pub fn command(ctx: &mut Ctx<'_>, args: &[String]) {
    const USAGE: &str = "usage: usertest <ok|iret|pf|ud|gp|bp|db|cve_db|lstar_db|movss_bp|stub_db|noncanon|noncanon-iret|bad_elf|mmap_brk|sse_tls|bad_ptrs>";
    let [kind] = args else {
        return ctx.fail(USAGE);
    };
    match kind.as_str() {
        "bad_elf" => return run_bad_elf_tests(ctx),
        "mmap_brk" => return run_mmap_brk_test(ctx),
        "sse_tls" => return run_sse_tls_test(ctx),
        "bad_ptrs" => return run_bad_ptrs_test(ctx),
        _ => {}
    }
    let (code, data, dr0_target): (Vec<u8>, &[u8], Option<u64>) = match kind.as_str() {
        "ok" => {
            let (code, data) = program_ok();
            (code, data, None)
        }
        "iret" => (program_iret(), &[], None),
        "pf" => (program_pf(), &[], None),
        "ud" => (program_ud(), &[], None),
        "gp" => (program_gp(), &[], None),
        "bp" => (program_bp(), &[], None),
        "db" => (program_db(), &[], None),
        "cve_db" => (program_cve_db(), &[], None),
        "lstar_db" => (program_cve_db(), &[], Some(arch::syscall::entry_addr())),
        "movss_bp" => (program_movss_bp(), &[], None),
        "stub_db" => (program_movss_bp(), &[], Some(arch::idt::stub_entry_addr(3))),
        "noncanon" => (program_noncanon(false), &[], None),
        "noncanon-iret" => (program_noncanon(true), &[], None),
        _ => return ctx.fail(USAGE),
    };
    let result = match run_ring3_program(&code, data, dr0_target, Vec::new()) {
        Ok(r) => r,
        Err(e) => return ctx.fail(format_args!("usertest: {e}")),
    };
    match result.exit {
        UserExit::Exited(status) => {
            let text = core::str::from_utf8(&result.stdout).unwrap_or("<non-utf8>").trim_end_matches('\n');
            let _ = writeln!(ctx.out, "usertest: exit={status} stdout=\"{text}\"");
        }
        UserExit::Signaled(sig) => {
            let _ = writeln!(ctx.out, "usertest: exit={} signal={}", result.exit.status(), sig.number());
        }
        UserExit::Fault { vector, error_code, rip, cr2 } => {
            let signal = result.exit.signal().unwrap().number();
            let _ = writeln!(
                ctx.out,
                "usertest: exit={} signal={} vector={vector} ({}) error={error_code:#x} rip={rip:#x} cr2={cr2:#x} deferred_lstar={} deferred_stub={}",
                result.exit.status(),
                signal,
                arch::idt::exception_name(vector),
                result.deferred_lstar_db,
                result.deferred_stub_db
            );
        }
        UserExit::NonCanonicalRip(rip) => {
            let _ = writeln!(ctx.out, "usertest: exit=139 signal=11 non-canonical rip={rip:#x}");
        }
        UserExit::BusError { rip, cr2 } => {
            let _ = writeln!(ctx.out, "usertest: bus error rip={rip:#x} cr2={cr2:#x}");
        }
    }
}

crate::ktest!(
    fn bad_user_pointer_returns_efault() {
        use crate::{kassert, kassert_eq};

        // Sanity: .lumen_fixup has entries for both user-copy assembly routines.
        let fixup_start = &raw const __lumen_fixup_start as usize;
        let fixup_end = &raw const __lumen_fixup_end as usize;
        kassert!(fixup_end > fixup_start);
        kassert_eq!((fixup_end - fixup_start) % core::mem::size_of::<FixupEntry>(), 0);

        let mut buf = [0u8; 16];

        // 1. len == 0 returns Ok(()) even with null or kernel pointers (POSIX).
        kassert_eq!(copy_from_user(&mut [], 0), Ok(()));
        kassert_eq!(copy_to_user(0, &[]), Ok(()));
        kassert_eq!(copy_from_user(&mut [], 0xffff_ffff_8000_0000), Ok(()));
        kassert_eq!(copy_to_user(0xffff_ffff_8000_0000, &[]), Ok(()));

        // 2. Bounds rejections before touching memory: null, < USER_MIN,
        //    >= USER_MAX, kernel half, straddling USER_MAX, u64 wraparound.
        let bad_addrs = [
            0u64,
            0x1000,
            USER_MIN - 1,
            USER_MAX,
            USER_MAX - 4,
            0x0000_8000_0000_0000,
            0xffff_8000_0000_0000,
            0xffff_ffff_8000_0000,
            u64::MAX - 4,
            u64::MAX,
        ];
        for addr in bad_addrs {
            kassert_eq!(copy_from_user(&mut buf, addr), Err(CopyError::Fault));
            kassert_eq!(copy_to_user(addr, &buf), Err(CopyError::Fault));
        }
        kassert_eq!(copy_cstr_from_user(0, 16), Err(CopyError::Fault));
        kassert_eq!(copy_cstr_from_user(USER_MIN - 1, 16), Err(CopyError::Fault));
        kassert_eq!(copy_cstr_from_user(USER_MAX, 16), Err(CopyError::Fault));
        kassert_eq!(copy_cstr_from_user(0xffff_ffff_8000_0000, 16), Err(CopyError::Fault));

        // 3. Live user page table tests exercising `.lumen_fixup` on real `#PF`s
        //    through a real `AddressSpace` + `UserSpaceGuard`.
        let _warm: Vec<u8> = vec![0u8; 4096];
        drop(_warm);
        let free_before = frame::free_frames();
        {
            let space = Arc::new(AddressSpace::new().map_err(|_| "out of frames for AddressSpace")?);
            let rw_va = TEST_DATA_VA;
            let unmapped_va = TEST_DATA_VA + FRAME_SIZE;
            let ro_va = TEST_DATA_VA + 2 * FRAME_SIZE;

            space.map_eager_with_bytes(rw_va, FRAME_SIZE, Prot::READ | Prot::WRITE, &[]).map_err(|_| "map USER_RW")?;
            let mut ro_page = vec![0u8; FRAME_SIZE as usize];
            ro_page[..12].copy_from_slice(b"readonly-ok\0");
            // Place a NUL-terminated string right at the end of the RO page
            // (next page is unmapped) and an unterminated string right after.
            ro_page[FRAME_SIZE as usize - 5..].copy_from_slice(b"edge\0");
            space.map_eager_with_bytes(ro_va, FRAME_SIZE, Prot::READ, &ro_page).map_err(|_| "map USER_RO")?;
            drop(ro_page);

            let _active = sched::UserSpaceGuard::enter(space.clone());

            // Valid RW copy_to_user + copy_from_user round-trip.
            let payload = b"hello-lumen-uaccess";
            kassert_eq!(copy_to_user(rw_va, payload), Ok(()));
            let mut read_back = [0u8; 19];
            kassert_eq!(copy_from_user(&mut read_back, rw_va), Ok(()));
            kassert_eq!(&read_back, payload);

            // Unmapped user page -> `#PF` caught by `.lumen_fixup` -> Fault (EFAULT).
            kassert_eq!(copy_from_user(&mut buf, unmapped_va), Err(CopyError::Fault));
            kassert_eq!(copy_to_user(unmapped_va, &buf), Err(CopyError::Fault));

            // Straddling mapped RW page into unmapped page -> Fault via `.lumen_fixup`.
            let straddle = rw_va + FRAME_SIZE - 4;
            kassert_eq!(copy_from_user(&mut buf, straddle), Err(CopyError::Fault));
            kassert_eq!(copy_to_user(straddle, &buf), Err(CopyError::Fault));

            // Read-only user page: read succeeds, write faults via CR0.WP + `.lumen_fixup`.
            let mut ro_read = [0u8; 11];
            kassert_eq!(copy_from_user(&mut ro_read, ro_va), Ok(()));
            kassert_eq!(&ro_read, b"readonly-ok");
            kassert_eq!(copy_to_user(ro_va, b"nope"), Err(CopyError::Fault));

            // copy_cstr_from_user: valid, empty, page-edge, multi-chunk (> 256 bytes), TooLong, unmapped fault.
            kassert_eq!(copy_cstr_from_user(ro_va, 64), Ok(b"readonly-ok".to_vec()));
            kassert_eq!(copy_cstr_from_user(ro_va + 11, 0), Ok(Vec::new()));
            kassert_eq!(copy_cstr_from_user(ro_va + FRAME_SIZE - 5, 64), Ok(b"edge".to_vec()));
            kassert_eq!(copy_cstr_from_user(ro_va, 4), Err(CopyError::TooLong));
            kassert_eq!(copy_cstr_from_user(unmapped_va, 64), Err(CopyError::Fault));
            // Multi-chunk (> 256-byte internal buffer) C string round-trip and TooLong boundary.
            let mut long_src = [b'x'; 601];
            for (i, slot) in long_src[..600].iter_mut().enumerate() {
                *slot = b'a' + (i % 26) as u8;
            }
            long_src[600] = 0;
            kassert_eq!(copy_to_user(rw_va, &long_src), Ok(()));
            kassert_eq!(copy_cstr_from_user(rw_va, 600), Ok(long_src[..600].to_vec()));
            kassert_eq!(copy_cstr_from_user(rw_va, 599), Err(CopyError::TooLong));
            // Unterminated bytes running off the RW page into the unmapped page.
            kassert_eq!(copy_to_user(rw_va + FRAME_SIZE - 4, b"ABCD"), Ok(()));
            kassert_eq!(copy_cstr_from_user(rw_va + FRAME_SIZE - 4, 64), Err(CopyError::Fault));

            drop(_active);
            space.teardown();
        }

        // Kernel root restored and zero leaked frames/tables.
        kassert_eq!(arch::paging::active_root(), paging::kernel_root());
        kassert_eq!(frame::free_frames(), free_before);
        Ok(())
    }
);

crate::ktest!(
    fn exe_path_reaches_the_process() {
        use crate::linux::process::{active_pids, process_exe_path};
        use crate::{kassert, kassert_eq};

        const PATH: &str = "/ktest/exe-path";
        // Spin until the kernel writes a non-zero word at TEST_DATA_VA, then exit 0.
        let mut c = CodeBuf::new();
        c.bytes(&[0xf3, 0x90]); // loop: pause
        c.bytes(&[0x48, 0xb8]); // mov rax, TEST_DATA_VA
        c.bytes(&TEST_DATA_VA.to_le_bytes());
        c.bytes(&[0x48, 0x8b, 0x00]); // mov rax, [rax]
        c.bytes(&[0x48, 0x85, 0xc0]); // test rax, rax
        c.bytes(&[0x74, 0xec]); // jz loop (-20)
        c.exit_group_imm(0);
        c.ud2();

        let space = Arc::new(AddressSpace::new().map_err(|_| "out of frames for AddressSpace")?);
        space.map_eager_with_bytes(TEST_CODE_VA, FRAME_SIZE, Prot::READ | Prot::EXEC, &c.0).map_err(|_| "map code")?;
        space
            .map_eager_with_bytes(TEST_STACK_VA, FRAME_SIZE, Prot::READ | Prot::WRITE, &[])
            .map_err(|_| "map stack")?;
        space.map_eager_with_bytes(TEST_DATA_VA, FRAME_SIZE, Prot::READ | Prot::WRITE, &[]).map_err(|_| "map data")?;
        let (handle, slot) = spawn_ring3_on(
            arch::cpu_index(),
            "exe-path",
            space.clone(),
            TEST_CODE_VA,
            TEST_STACK_VA + FRAME_SIZE,
            None,
            ConsoleIo::Capture,
            true,
            Vec::new(),
            Some(Arc::from(PATH.as_bytes())),
        )?;

        // While it spins, its process (the only one) carries the path, read
        // from the kernel side.
        let deadline = crate::time::now_ns() + 5_000_000_000;
        let mut seen = None;
        while seen.is_none() && crate::time::now_ns() < deadline {
            let pids = active_pids();
            seen = pids.first().map(|&pid| (pid, process_exe_path(pid)));
            if seen.is_none() {
                sched::yield_now();
            }
        }
        // Let it exit whatever was seen, so the thread always ends: from
        // inside its space, holding a process user of it meanwhile (the
        // process, on this CPU, may exit as soon as the flag is set; see
        // `with_process_user`). It is still waiting for the flag, so the
        // space isn't retired yet, and has two users while this thread is
        // in it. The join comes before any check, so the thread always ends.
        let released = crate::linux::process::with_process_user(&space, || {
            (space.users(), copy_to_user(TEST_DATA_VA, &1u64.to_le_bytes()))
        });
        handle.join();
        let exit = slot.lock().take().map(|r| r.exit);
        kassert_eq!(released, Some((2, Ok(()))));
        let (pid, path) = seen.ok_or("the process never registered")?;
        kassert_eq!(path.as_deref(), Some(PATH.as_bytes()));
        kassert!(matches!(exit, Some(UserExit::Exited(0))));
        kassert_eq!(process_exe_path(pid), None);
        // The last user given up (here or by the takedown) tore it down.
        kassert_eq!(space.users(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn nofault_access_answers_fault_without_paging_in() {
        // Under a held `SpinLock` (interrupts off, `irq::depth() > 0`):
        // unmapped and not-yet-faulted pages answer `Fault` for either
        // access; read-only and copy-on-write pages do so for the exchange
        // only. Nothing is mapped by the attempt;
        // a mapped page's read and exchange work. `fault_in_writable` on a
        // not-yet-faulted page and on a copy-on-write page leaves the leaf
        // writable with its Dirty bit clear and the word unchanged (nothing
        // stored), after which the exchange succeeds; and an incrementer on
        // another CPU, exchanging on the same word while this CPU faults it
        // in over and over, ends with the count exact.
        use crate::mm::user_vm::{file_vm_leaf, ktest_any_leaf as leaf};
        use crate::{kassert, kassert_eq};
        const P: u64 = FRAME_SIZE;
        const RW: Prot = Prot::READ.union(Prot::WRITE);
        const MAPPED: u64 = TEST_DATA_VA;
        const UNMAPPED: u64 = TEST_DATA_VA + P;
        const LAZY: u64 = TEST_DATA_VA + 2 * P;
        const RO: u64 = TEST_DATA_VA + 3 * P;
        const COW: u64 = TEST_DATA_VA + 4 * P;
        const FAULT_INS: u32 = 2_000;

        let read = |addr: u64| -> Result<u32, &'static str> {
            let mut w = [0u8; 4];
            copy_from_user(&mut w, addr).map_err(|_| "copy the word out")?;
            Ok(u32::from_le_bytes(w))
        };
        let space = Arc::new(AddressSpace::new().map_err(|_| "out of frames for AddressSpace")?);
        let lazy_flags = u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS | general::MAP_FIXED_NOREPLACE);
        let mapped = space
            .mmap_anon(LAZY, P, RW, lazy_flags, crate::mm::user_vm::MapLock::UNLIMITED)
            .map(|_| ())
            .and_then(|()| space.map_eager_with_bytes(RO, P, Prot::READ, &9u32.to_le_bytes()))
            .and_then(|()| space.map_eager_with_bytes(COW, P, RW, &5u32.to_le_bytes()));
        if mapped.is_err() {
            space.teardown();
            return Err("map the test pages");
        }
        let checked = (|| -> crate::ktest::TestResult {
            // The copy-on-write page: shared with a child (count 2,
            // read-only in both). The mapped page comes after, the
            // parent's alone.
            let child = space.fork_copy().map_err(|_| "fork_copy")?;
            space.map_eager_with_bytes(MAPPED, P, RW, &41u32.to_le_bytes()).map_err(|_| "map the mapped page")?;
            let _active = sched::UserSpaceGuard::enter(space.clone());
            kassert!(!leaf(&space, COW)?.writable);

            let held = SpinLock::new(());
            let (unmapped, lazy, ro, cow, ro_read) = {
                let _guard = held.lock();
                (
                    (read_u32_nofault(UNMAPPED), cmpxchg_u32(UNMAPPED, 0, 1)),
                    (read_u32_nofault(LAZY), cmpxchg_u32(LAZY, 0, 1)),
                    cmpxchg_u32(RO, 9, 10),
                    cmpxchg_u32(COW, 5, 6),
                    read_u32_nofault(RO),
                )
            };
            kassert_eq!(unmapped, (Err(Fault), Err(Fault)));
            kassert_eq!(lazy, (Err(Fault), Err(Fault)));
            kassert_eq!(ro, Err(Fault));
            kassert_eq!(cow, Err(Fault));
            kassert_eq!(ro_read, Ok(9));
            // Nothing mapped or changed by the attempts.
            kassert!(file_vm_leaf(&space, UNMAPPED).is_none() && file_vm_leaf(&space, LAZY).is_none());
            kassert!(!leaf(&space, COW)?.writable);
            kassert_eq!(read(RO)?, 9);
            kassert_eq!(read(COW)?, 5);

            // A mapped page: read and exchange (a failed compare stores
            // nothing).
            {
                let _guard = held.lock();
                kassert_eq!(read_u32_nofault(MAPPED), Ok(41));
                kassert_eq!(cmpxchg_u32(MAPPED, 41, 42), Ok(41));
                kassert_eq!(cmpxchg_u32(MAPPED, 41, 43), Ok(42));
            }
            kassert_eq!(read(MAPPED)?, 42);
            // Misaligned, kernel and out-of-range words: refused unread.
            for addr in [MAPPED + 2, 0, USER_MIN - 4, USER_MAX, 0xffff_ffff_8000_0000] {
                kassert_eq!(read_u32_nofault(addr), Err(Fault));
                kassert_eq!(cmpxchg_u32(addr, 42, 0), Err(Fault));
            }
            kassert_eq!(fault_in_writable(UNMAPPED), Err(FaultIn::Fault));
            kassert_eq!(fault_in_writable(RO), Err(FaultIn::Fault));
            kassert_eq!(fault_in_writable(0xffff_ffff_8000_0000), Err(FaultIn::Fault));

            // Faulted in for a write, storing nothing: writable, still
            // clean, the word as it was; then the exchange works.
            for (addr, was) in [(LAZY, 0u32), (COW, 5)] {
                kassert_eq!(fault_in_writable(addr), Ok(()));
                let l = leaf(&space, addr)?;
                kassert!(l.writable && !l.dirty);
                kassert_eq!(read_u32_nofault(addr), Ok(was));
                kassert!(!leaf(&space, addr)?.dirty);
                kassert_eq!(cmpxchg_u32(addr, was, was + 1), Ok(was));
            }
            // The child keeps the copy-on-write page's old word.
            drop(_active);
            {
                let _child = sched::UserSpaceGuard::enter(child.clone());
                kassert_eq!(read(COW)?, 5);
            }
            drop(child);

            // The race: the lazy page (writable now) counted up on another
            // CPU, its own tally kept, while this one faults it in a fixed
            // number of times; any store by the fault-in would lose
            // increments. The incrementer stops when told (or gives up if
            // it can't fault the page in), and is joined before any check.
            let _active = sched::UserSpaceGuard::enter(space.clone());
            kassert_eq!(cmpxchg_u32(LAZY, 1, 0), Ok(1));
            #[derive(Default)]
            struct Race {
                started: AtomicBool,
                stop: AtomicBool,
                tally: AtomicU64,
                gave_up: AtomicBool,
            }
            let race = Arc::new(Race::default());
            let (s, r) = (space.clone(), race.clone());
            let cpu = *sched::running_cpus().iter().rfind(|&&c| c != arch::cpu_index()).ok_or("no other CPU")?;
            let incrementer = sched::spawn_on(cpu, "nofault-inc", move || {
                let _active = sched::UserSpaceGuard::enter(s);
                r.started.store(true, Ordering::Release);
                let mut tally = 0u64;
                'count: while !r.stop.load(Ordering::Acquire) {
                    loop {
                        let seen = read_u32_nofault(LAZY).unwrap_or(0);
                        match cmpxchg_u32(LAZY, seen, seen.wrapping_add(1)) {
                            Ok(found) if found == seen => break,
                            Ok(_) => {}
                            Err(Fault) => {
                                if fault_in_writable(LAZY).is_err() {
                                    r.gave_up.store(true, Ordering::Release);
                                    break 'count;
                                }
                            }
                        }
                    }
                    tally += 1;
                }
                r.tally.store(tally, Ordering::Release);
            })
            .map_err(|_| "spawn the incrementer")?;
            let started = sched::yield_until(|| race.started.load(Ordering::Acquire));
            let mut failed_fault_ins = 0u32;
            for _ in 0..FAULT_INS {
                if fault_in_writable(LAZY).is_err() {
                    failed_fault_ins += 1;
                }
            }
            race.stop.store(true, Ordering::Release);
            sched::join_bounded(incrementer)?;
            let tally = race.tally.load(Ordering::Acquire);
            crate::ktest::diag(format_args!("{FAULT_INS} fault-ins raced {tally} increments"));
            kassert!(started);
            kassert_eq!(failed_fault_ins, 0);
            kassert!(!race.gave_up.load(Ordering::Acquire));
            kassert_eq!(read_u32_nofault(LAZY).map(u64::from), Ok(tally));
            Ok(())
        })();
        space.teardown();
        checked
    }
);

crate::ktest!(
    fn interrupt_return_to_ring3_clears_sigpending() {
        // A ring-3 process spinning on another CPU (no syscall) is raised a
        // signal: the syscall-exit hook's interrupt side, at its next
        // return to ring 3 from an interrupt (the timer's), finds nothing
        // to deliver and clears `sigpending`. Then a word ends the spin.
        use crate::kassert;
        let mut c = CodeBuf::new();
        c.bytes(&[0xf3, 0x90]); // loop: pause
        c.bytes(&[0x48, 0xb8]); // mov rax, TEST_DATA_VA
        c.bytes(&TEST_DATA_VA.to_le_bytes());
        c.bytes(&[0x48, 0x8b, 0x00]); // mov rax, [rax]
        c.bytes(&[0x48, 0x85, 0xc0]); // test rax, rax
        c.bytes(&[0x74, 0xec]); // jz loop (-20)
        c.exit_group_imm(0);
        c.ud2();
        let space = Arc::new(AddressSpace::new().map_err(|_| "out of frames for AddressSpace")?);
        space.map_eager_with_bytes(TEST_CODE_VA, FRAME_SIZE, Prot::READ | Prot::EXEC, &c.0).map_err(|_| "map code")?;
        space
            .map_eager_with_bytes(TEST_STACK_VA, FRAME_SIZE, Prot::READ | Prot::WRITE, &[])
            .map_err(|_| "map stack")?;
        space.map_eager_with_bytes(TEST_DATA_VA, FRAME_SIZE, Prot::READ | Prot::WRITE, &[]).map_err(|_| "map data")?;
        let cpu = *sched::running_cpus().iter().rfind(|&&c| c != arch::cpu_index()).ok_or("no other CPU")?;
        let (handle, slot) = spawn_ring3_on(
            cpu,
            "hook-spin",
            space.clone(),
            TEST_CODE_VA,
            TEST_STACK_VA + FRAME_SIZE,
            None,
            ConsoleIo::Capture,
            true,
            Vec::new(),
            None,
        )?;
        // Wait for registration (listing alone does not prove ring-3 entry),
        // then raise. The program spins without syscalls until released.
        let registered = sched::yield_until(|| !crate::linux::process::active_pids().is_empty());
        crate::linux::signal::raise_for_test(handle.thread(), lumen_signal::Signal::USR1);
        let cleared = sched::yield_until(|| !handle.thread().sigpending());
        // End it whatever was seen (see `exe_path_reaches_the_process`).
        let released =
            crate::linux::process::with_process_user(&space, || copy_to_user(TEST_DATA_VA, &1u64.to_le_bytes()));
        handle.join();
        let exit = slot.lock().take().map(|r| r.exit);
        kassert!(registered);
        kassert!(cleared);
        kassert!(released == Some(Ok(())));
        kassert!(matches!(exit, Some(UserExit::Exited(0))));
        Ok(())
    }
);

crate::ktest!(
    fn syscall_return_restarts_once_through_sysret() {
        use crate::{kassert, kassert_eq};
        RESTART_PROBE.reset();
        let mut c = CodeBuf::new();
        c.mov_eax(SYS_TEST_RESTART_ONCE as u32);
        c.mov_edi(0);
        c.bytes(&[0xff, 0xc7]); // inc edi: replaying more than syscall changes this
        let syscall_rip = TEST_CODE_VA + c.0.len() as u64;
        c.syscall();
        // Both real sysretq returns must resume this same two-byte syscall
        // exactly once. Check the marker and that inc edi ran only once.
        c.bytes(&[0x35]); // xor eax, 0x1337
        c.bytes(&0x1337u32.to_le_bytes());
        c.bytes(&[0x83, 0xf7, 0x01]); // xor edi, 1
        c.bytes(&[0x09, 0xf8]); // or eax, edi
        c.bytes(&[0x89, 0xc7]); // mov edi, eax (exit 0 only on success)
        c.mov_eax(general::__NR_exit_group);
        c.syscall();
        c.ud2();
        let space = Arc::new(AddressSpace::new().map_err(|_| "out of frames")?);
        space.map_eager_with_bytes(TEST_CODE_VA, FRAME_SIZE, Prot::READ | Prot::EXEC, &c.0).map_err(|_| "map code")?;
        space
            .map_eager_with_bytes(TEST_STACK_VA, FRAME_SIZE, Prot::READ | Prot::WRITE, &[])
            .map_err(|_| "map stack")?;
        let (handle, slot) = spawn_ring3_on(
            arch::cpu_index(),
            "restart-once",
            space,
            TEST_CODE_VA,
            TEST_STACK_VA + FRAME_SIZE,
            None,
            ConsoleIo::Capture,
            true,
            Vec::new(),
            None,
        )?;
        // Deleting the hook leaves its sigpending loop spinning. Bound the
        // observation, then release that broken loop solely for cleanup.
        let returned = sched::yield_until(|| slot.lock().is_some());
        if !returned {
            handle.thread().clear_sigpending_for_test();
        }
        handle.join();
        let exit = slot.lock().take().map(|r| r.exit);
        kassert!(returned);
        kassert_eq!(
            (RESTART_PROBE.return_rax.load(Ordering::SeqCst), RESTART_PROBE.return_rip.load(Ordering::SeqCst)),
            (SYS_TEST_RESTART_ONCE, syscall_rip)
        );
        kassert_eq!(RESTART_PROBE.calls.load(Ordering::SeqCst), 2);
        kassert_eq!(RESTART_PROBE.first_rip.load(Ordering::SeqCst), syscall_rip + 2);
        kassert_eq!(RESTART_PROBE.second_rip.load(Ordering::SeqCst), syscall_rip + 2);
        kassert!(RESTART_PROBE.cleared.load(Ordering::SeqCst));
        kassert!(matches!(exit, Some(UserExit::Exited(0))));
        Ok(())
    }
);

crate::ktest!(
    fn linux_trace_restarted_syscall_records_once() {
        use crate::arch::syscall::SyscallFrame;
        use crate::linux::process::{PendingTraceSyscall, current_process, current_thread, in_test_process};
        use crate::linux::signal::{RestartBlock, exit_to_user, interrupted_with, restart_result};
        use crate::trace::{LinuxFilter, LinuxFilterGuard};
        use crate::{kassert, kassert_eq};
        use lumen_signal::restart::{RESTART_SYSCALL, RestartCode, SyscallExit};
        use lumen_trace::kind::Syscall;

        let drain_syscalls = |heads: &[u64; arch::MAX_CPUS], pid: u32| -> Result<Vec<Syscall>, &'static str> {
            let events = crate::trace::linux_events_since(heads, pid).map_err(|_| "linux_events_since")?;
            Ok(events.iter().filter_map(Syscall::decode).collect())
        };

        let _guard = LinuxFilterGuard::set(LinuxFilter::All);
        let cpu = arch::cpu_index();
        let since = crate::trace::linux_heads();

        // 1. Real ring-3 SYS_TEST_RESTART_ONCE: dispatched twice via sysret rewind,
        //    followed by exit_group(0). Must record ONE syscall event (ret 0x1337)
        //    and a process counter of 1 (no -ERESTARTNOINTR, no exit_group).
        RESTART_PROBE.reset();
        let mut c = CodeBuf::new();
        c.mov_eax(SYS_TEST_RESTART_ONCE as u32);
        c.syscall();
        c.bytes(&[0x35]); // xor eax, 0x1337
        c.bytes(&0x1337u32.to_le_bytes());
        c.bytes(&[0x89, 0xc7]); // mov edi, eax
        c.mov_eax(general::__NR_exit_group);
        c.syscall();
        c.ud2();
        let space = Arc::new(AddressSpace::new().map_err(|_| "out of frames")?);
        space.map_eager_with_bytes(TEST_CODE_VA, FRAME_SIZE, Prot::READ | Prot::EXEC, &c.0).map_err(|_| "map code")?;
        space
            .map_eager_with_bytes(TEST_STACK_VA, FRAME_SIZE, Prot::READ | Prot::WRITE, &[])
            .map_err(|_| "map stack")?;
        let (handle, slot) = spawn_ring3_on(
            cpu,
            "trace-restart",
            space,
            TEST_CODE_VA,
            TEST_STACK_VA + FRAME_SIZE,
            None,
            ConsoleIo::Capture,
            true,
            Vec::new(),
            None,
        )?;
        let returned = sched::yield_until(|| slot.lock().is_some());
        if !returned {
            handle.thread().clear_sigpending_for_test();
        }
        handle.join();
        let run = slot.lock().take().ok_or("missing RunResult")?;
        kassert!(returned);
        kassert_eq!(RESTART_PROBE.calls.load(Ordering::SeqCst), 2);
        kassert!(matches!(run.exit, UserExit::Exited(0)));
        kassert_eq!(run.traced_syscalls, 1);

        let syscalls = drain_syscalls(&since, run.pid)?;
        kassert_eq!(syscalls.len(), 1);
        kassert_eq!(syscalls[0].nr, SYS_TEST_RESTART_ONCE);
        kassert_eq!(syscalls[0].ret, 0x1337);
        kassert!(syscalls[0].ticks > 0);

        // 2. Restart via restart_syscall (219) credits original nr (nanosleep=35),
        //    and exit_to_user turning a restart code into -EINTR records once with -EINTR.
        in_test_process(move |pid| {
            fn resume_ok(_: &RestartBlock) -> u64 {
                42
            }
            let proc = current_process();
            let thread = current_thread();
            let since = crate::trace::linux_heads();
            let generation = crate::trace::linux_generation();

            // Simulate nanosleep (35) deferred with RestartBlock, resumed via 219 at same (rip, rsp).
            let _ = interrupted_with(RestartBlock { resume: resume_ok, deadline: None, args: [0; 4] });
            let start = arch::rdtsc();
            let rip = 0x40_1202;
            let rsp = 0x7fff_1000;
            thread.set_pending_trace_syscall(PendingTraceSyscall {
                nr: u64::from(general::__NR_nanosleep),
                start,
                rip,
                rsp,
                generation,
            });
            let mut frame = SyscallFrame { rax: RESTART_SYSCALL, rip, rsp, ..Default::default() };
            let _ = dispatch_syscall(&mut frame);
            kassert_eq!(frame.rax, 42);
            kassert!(!thread.has_pending_trace_syscall());
            let snap = proc.trace_counters().snapshot(pid);
            kassert_eq!(snap.syscalls_total, 1);
            kassert_eq!(snap.syscalls.as_slice(), &[(general::__NR_nanosleep, 1)]);

            // Simulate futex (202) deferred, converted to -EINTR by exit_to_user (rip < 2).
            thread.set_pending_trace_syscall(PendingTraceSyscall {
                nr: u64::from(general::__NR_futex),
                start: arch::rdtsc(),
                rip: 0,
                rsp,
                generation,
            });
            let mut eintr_frame = SyscallFrame { rax: restart_result(RestartCode::Sys), rip: 0, ..Default::default() };
            let _ = exit_to_user(&mut eintr_frame, SyscallExit::new(u64::from(general::__NR_futex)));
            kassert_eq!(eintr_frame.rax, (-(crate::linux::errno::EINTR as i64)) as u64);
            kassert!(!thread.has_pending_trace_syscall());
            let snap = proc.trace_counters().snapshot(pid);
            kassert_eq!(snap.syscalls_total, 2);
            kassert_eq!(snap.syscalls.as_slice(), &[(general::__NR_nanosleep, 1), (general::__NR_futex, 1)]);

            let evs = drain_syscalls(&since, pid)?;
            kassert_eq!(evs.len(), 2);
            kassert_eq!((evs[0].nr, evs[0].ret), (u64::from(general::__NR_nanosleep), 42));
            kassert_eq!(
                (evs[1].nr, evs[1].ret),
                (u64::from(general::__NR_futex), -(crate::linux::errno::EINTR as i64))
            );
            Ok(())
        })?
    }
);

crate::ktest!(
    fn linux_trace_signal_handler_eintr_and_sa_restart() {
        use crate::arch::gdt;
        use crate::arch::syscall::SyscallFrame;
        use crate::linux::process::{
            self, KTEST_USER_LEN, KTEST_USER_VA, KernelSigaction, PendingTraceSyscall, current_process, current_thread,
            in_test_process,
        };
        use crate::linux::signal::{exit_to_user, restart_result};
        use crate::trace::{LinuxFilter, LinuxFilterGuard};
        use crate::{kassert, kassert_eq};
        use lumen_signal::Signal;
        use lumen_signal::pending::{SenderClass, SigInfo};
        use lumen_signal::restart::{RestartCode, SyscallExit};
        use lumen_trace::kind::Syscall;

        let drain_syscalls = |heads: &[u64; arch::MAX_CPUS], pid: u32| -> Result<Vec<Syscall>, &'static str> {
            let events = crate::trace::linux_events_since(heads, pid).map_err(|_| "linux_events_since")?;
            Ok(events.iter().filter_map(Syscall::decode).collect())
        };

        in_test_process(move |pid| {
            let proc = current_process();
            let thread = current_thread();
            let _guard = LinuxFilterGuard::set(LinuxFilter::Pid(pid));
            let saved_blocked = thread.blocked();
            let orig_rip = 0x40_0202;
            let orig_rsp = KTEST_USER_VA + KTEST_USER_LEN;

            // Leg 1: USR1 handler WITHOUT SA_RESTART resolves -ERESTARTSYS to -EINTR
            // inside `resolve_restart` (Handler arm), recording one -EINTR event, count 1,
            // and clearing the pending entry.
            let action = KernelSigaction {
                handler: 0x40_0000,
                restorer: 0x40_0100,
                flags: u64::from(general::SA_RESTORER),
                mask: 0,
            };
            let saved_action = process::set_current_action(Signal::USR1, action);
            process::send_thread(None, thread.tid(), Some(SigInfo::new(Signal::USR1, 0)), SenderClass::Other)
                .map_err(|_| "send USR1")?;
            let generation = crate::trace::linux_generation();
            thread.set_pending_trace_syscall(PendingTraceSyscall {
                nr: u64::from(general::__NR_futex),
                start: arch::rdtsc(),
                rip: orig_rip,
                rsp: orig_rsp,
                generation,
            });
            let mut frame = SyscallFrame {
                rip: orig_rip,
                rsp: orig_rsp,
                cs: u64::from(gdt::USER_CODE),
                ss: u64::from(gdt::USER_DATA),
                rflags: 0x202,
                rax: restart_result(RestartCode::Sys),
                ..Default::default()
            };
            let heads = crate::trace::linux_heads();
            kassert!(exit_to_user(&mut frame, SyscallExit::new(u64::from(general::__NR_futex))));
            kassert_eq!(frame.rip, action.handler);
            kassert!(!thread.has_pending_trace_syscall());
            let evs = drain_syscalls(&heads, pid)?;
            kassert_eq!(evs.len(), 1);
            kassert_eq!(
                (evs[0].nr, evs[0].ret),
                (u64::from(general::__NR_futex), -(crate::linux::errno::EINTR as i64))
            );
            kassert_eq!(proc.trace_counters().snapshot(pid).syscalls_total, 1);

            // Leg 1 delivered USR1 without SA_NODEFER, which added USR1 to the
            // blocked mask; restore the mask (since no rt_sigreturn runs here)
            // before Leg 2.
            thread.set_blocked(saved_blocked);
            sched::clear_current_sigpending();

            // Leg 2: USR1 handler WITH SA_RESTART keeps the pending entry alive.
            // The handler invokes the SAME syscall from the same shared `syscall` RIP
            // at a different RSP, and an unrelated syscall runs at the same (RIP, RSP):
            // neither steals the pending entry; the re-run at (orig_rip, orig_rsp) does
            // and gets the full duration from `orig_start`.
            let restart_action = KernelSigaction {
                handler: 0x40_0000,
                restorer: 0x40_0100,
                flags: u64::from(general::SA_RESTORER | general::SA_RESTART),
                mask: 0,
            };
            let _ = process::set_current_action(Signal::USR1, restart_action);
            let orig_start = arch::rdtsc();
            let _ = sched::sleep(5_000_000);
            process::send_thread(None, thread.tid(), Some(SigInfo::new(Signal::USR1, 0)), SenderClass::Other)
                .map_err(|_| "send USR1 restart")?;
            thread.set_pending_trace_syscall(PendingTraceSyscall {
                nr: u64::from(general::__NR_getppid),
                start: orig_start,
                rip: orig_rip,
                rsp: orig_rsp,
                generation: crate::trace::linux_generation(),
            });
            let mut rframe = SyscallFrame {
                rip: orig_rip,
                rsp: orig_rsp,
                cs: u64::from(gdt::USER_CODE),
                ss: u64::from(gdt::USER_DATA),
                rflags: 0x202,
                rax: restart_result(RestartCode::Sys),
                ..Default::default()
            };
            let heads = crate::trace::linux_heads();
            kassert!(exit_to_user(&mut rframe, SyscallExit::new(u64::from(general::__NR_getppid))));
            kassert_eq!(rframe.rip, restart_action.handler);
            kassert!(rframe.rsp != orig_rsp);
            kassert!(thread.has_pending_trace_syscall());
            kassert!(drain_syscalls(&heads, pid)?.is_empty());

            // Handler makes the same syscall (`getppid`) at its own stack `rframe.rsp`.
            let handler_before = arch::rdtsc();
            let mut h_frame = SyscallFrame {
                rax: u64::from(general::__NR_getppid),
                rip: orig_rip,
                rsp: rframe.rsp,
                ..Default::default()
            };
            let _ = dispatch_syscall(&mut h_frame);
            let handler_after = arch::rdtsc();
            kassert!(thread.has_pending_trace_syscall());

            // An unrelated syscall (`getpid`) at the exact same `(orig_rip, orig_rsp)`
            // must also leave the pending `getppid` entry untouched.
            let mut other_frame = SyscallFrame {
                rax: u64::from(general::__NR_getpid),
                rip: orig_rip,
                rsp: orig_rsp,
                ..Default::default()
            };
            let _ = dispatch_syscall(&mut other_frame);
            kassert!(thread.has_pending_trace_syscall());

            // Now the original `getppid` re-runs at `(orig_rip, orig_rsp)` after sigreturn.
            let mut rerun_frame = SyscallFrame {
                rax: u64::from(general::__NR_getppid),
                rip: orig_rip,
                rsp: orig_rsp,
                ..Default::default()
            };
            let _ = dispatch_syscall(&mut rerun_frame);
            kassert!(!thread.has_pending_trace_syscall());

            let evs = drain_syscalls(&heads, pid)?;
            kassert_eq!(evs.len(), 3);
            kassert_eq!(evs[0].nr, u64::from(general::__NR_getppid));
            kassert!(evs[0].ticks <= handler_after.saturating_sub(handler_before));
            kassert_eq!(evs[1].nr, u64::from(general::__NR_getpid));
            kassert_eq!(evs[2].nr, u64::from(general::__NR_getppid));
            kassert!(evs[2].ticks >= handler_after.saturating_sub(orig_start));

            // Restore blocked mask and pending state after Leg 2's handler delivery.
            thread.set_blocked(saved_blocked);
            sched::clear_current_sigpending();

            // Leg 3: a filter change bumps generation; any stale pending entry is
            // dropped rather than credited on Off -> On.
            let stale_start = arch::rdtsc();
            let _ = sched::sleep(2_000_000);
            thread.set_pending_trace_syscall(PendingTraceSyscall {
                nr: u64::from(general::__NR_getppid),
                start: stale_start,
                rip: orig_rip,
                rsp: orig_rsp,
                generation: crate::trace::linux_generation(),
            });
            crate::trace::set_linux_filter(LinuxFilter::Off);
            crate::trace::set_linux_filter(LinuxFilter::Pid(pid));
            let heads = crate::trace::linux_heads();
            let before = arch::rdtsc();
            let mut fresh_frame = SyscallFrame {
                rax: u64::from(general::__NR_getppid),
                rip: orig_rip,
                rsp: orig_rsp,
                ..Default::default()
            };
            let _ = dispatch_syscall(&mut fresh_frame);
            let after = arch::rdtsc();
            kassert!(!thread.has_pending_trace_syscall());
            let evs = drain_syscalls(&heads, pid)?;
            kassert_eq!(evs.len(), 1);
            kassert!(evs[0].ticks <= after.saturating_sub(before));

            if let Some(prev) = saved_action {
                let _ = process::set_current_action(Signal::USR1, prev);
            }
            thread.set_blocked(saved_blocked);
            sched::clear_current_sigpending();
            Ok(())
        })?
    }
);
