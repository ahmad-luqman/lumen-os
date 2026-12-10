//! Small CPU helpers.

use core::arch::asm;

/// Halt this CPU forever with interrupts disabled.
pub fn halt_forever() -> ! {
    loop {
        // SAFETY: cli/hlt only stop this CPU.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) }
    }
}

macro_rules! read_cr {
    ($name:ident, $reg:literal) => {
        pub fn $name() -> u64 {
            let v: u64;
            // SAFETY: reading a control register has no side effects in ring 0.
            unsafe { asm!(concat!("mov {}, ", $reg), out(reg) v, options(nomem, nostack, preserves_flags)) }
            v
        }
    };
}
read_cr!(read_cr0, "cr0");
read_cr!(read_cr2, "cr2");
read_cr!(read_cr3, "cr3");
read_cr!(read_cr4, "cr4");

/// Current frame pointer (valid because we build with frame pointers forced).
#[inline(always)]
pub fn read_rbp() -> u64 {
    let v: u64;
    // SAFETY: reads a register.
    unsafe { asm!("mov {}, rbp", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

#[allow(dead_code)] // HAL surface
#[inline(always)]
pub fn read_rsp() -> u64 {
    let v: u64;
    // SAFETY: reads a register.
    unsafe { asm!("mov {}, rsp", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

/// The time-stamp counter, in raw ticks (`time` calibrates its frequency).
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: rdtsc is unprivileged and side-effect free.
    unsafe { asm!("lfence", "rdtsc", out("eax") lo, out("edx") hi, options(nostack, preserves_flags)) }
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Read a model-specific register.
///
/// # Safety
/// `msr` must exist on this CPU (reading an unknown MSR raises #GP).
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: the caller guarantees the MSR exists; rdmsr has no other effect.
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) }
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Write a model-specific register.
///
/// # Safety
/// `msr` must exist and `value` must be valid for it; the effect is whatever
/// that MSR controls.
pub unsafe fn wrmsr(msr: u32, value: u64) {
    // SAFETY: delegated to the caller.
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nostack, preserves_flags))
    }
}

/// `cpuid` leaf `leaf`, subleaf `subleaf`, as `(eax, ebx, ecx, edx)`.
pub fn cpuid_count(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let r = core::arch::x86_64::__cpuid_count(leaf, subleaf);
    (r.eax, r.ebx, r.ecx, r.edx)
}

/// `cpuid` leaf `leaf`, subleaf 0, as `(eax, ebx, ecx, edx)`.
pub fn cpuid(leaf: u32) -> (u32, u32, u32, u32) {
    cpuid_count(leaf, 0)
}

/// Wait until every earlier instruction has finished before any later one
/// starts. It runs `cpuid`, which Intel and AMD both define as serializing
/// (under KVM it also exits to the hypervisor). [`rdtsc`] alone isn't
/// ordered against its neighbours: put this between two reads that must
/// come in program order.
#[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first user: a ktest
pub fn serialize() {
    // The result is unused: this relies on core's `__cpuid_count` being an
    // `asm!` block not marked `pure`, so the compiler keeps it, and keeps it
    // in order with the `rdtsc` asm around it (the built ktest kernel shows
    // `rdtsc; cpuid; call since_boot_ns; cpuid; rdtsc`).
    let _ = cpuid(0);
}

/// Proof that the CPU [`Rdrand::detect`] ran on has RDRAND (`cpuid` leaf 1,
/// ECX bit 30): only `detect` makes one, so [`Rdrand::try_once`] never runs
/// the instruction on a machine without it (that would be #UD, a crash
/// report). Not tied to one CPU: Lumen takes every CPU of a machine to have
/// the same features (QEMU's do), so a token is used on any of them.
#[derive(Clone, Copy, Debug)]
pub struct Rdrand(());

impl Rdrand {
    /// `Some` if the CPU this runs on has RDRAND.
    pub fn detect() -> Option<Rdrand> {
        (cpuid(1).2 & (1 << 30) != 0).then_some(Rdrand(()))
    }

    /// One RDRAND attempt: `None` when the CPU had no random number ready
    /// (the caller retries: `lumen_rand::retry`).
    pub fn try_once(self) -> Option<u64> {
        let v: u64;
        let ok: u8;
        // SAFETY: RDRAND only writes a register and the flags (clobbered:
        // no `preserves_flags`); the token proves the CPU has it.
        unsafe { asm!("rdrand {v}", "setc {ok}", v = out(reg) v, ok = out(reg_byte) ok, options(nomem, nostack)) };
        (ok != 0).then_some(v)
    }
}

/// This CPU's APIC id, as the MADT lists it: the 32-bit x2APIC id (`cpuid`
/// leaf 0xB) where the CPU reports one, else the 8-bit initial APIC id
/// (leaf 1).
pub fn apic_id() -> u32 {
    if cpuid(0).0 >= 0xb && cpuid(0xb).1 != 0 { cpuid(0xb).3 } else { cpuid(1).1 >> 24 }
}

macro_rules! write_cr {
    ($name:ident, $reg:literal) => {
        /// Write the control register.
        ///
        /// # Safety
        /// The new value must keep the CPU in a state the kernel can run in
        /// (paging, protection and caching bits).
        pub unsafe fn $name(v: u64) {
            // SAFETY: delegated to the caller. Not `nomem`: changing paging
            // or protection changes what memory accesses mean.
            unsafe { asm!(concat!("mov ", $reg, ", {}"), in(reg) v, options(nostack, preserves_flags)) }
        }
    };
}
write_cr!(write_cr0, "cr0");
write_cr!(write_cr3, "cr3");
write_cr!(write_cr4, "cr4");

/// Read debug status before acknowledging a debug exception.
pub fn read_dr6() -> u64 {
    let value;
    // SAFETY: DR6 is readable in ring 0 and reading it changes no state.
    unsafe {
        asm!("mov {}, dr6", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Write debug status register `DR6` (e.g. clearing trap bits after `#DB`).
pub fn write_dr6(v: u64) {
    // SAFETY: writing DR6 in ring 0 updates only debug status flags.
    unsafe { asm!("mov dr6, {}", in(reg) v, options(nomem, nostack, preserves_flags)) }
}

/// Write debug address register `DR0` (used to arm/clear a kernel debug
/// breakpoint when verifying the `IST_DEBUG` / `LSTAR` `#DB` handoff).
pub fn write_dr0(v: u64) {
    // SAFETY: writing DR0 in ring 0 updates only breakpoint address 0.
    unsafe { asm!("mov dr0, {}", in(reg) v, options(nomem, nostack, preserves_flags)) }
}

/// Write debug control register `DR7`.
pub fn write_dr7(v: u64) {
    // SAFETY: writing DR7 in ring 0 configures hardware debug breakpoints.
    unsafe { asm!("mov dr7, {}", in(reg) v, options(nomem, nostack, preserves_flags)) }
}

/// Continue on another stack: point `rsp` at `top` and call `entry`, which
/// never returns. A frame record (the caller's `rbp` and return address) is
/// planted at the top of the new stack, so the frame-pointer chain runs from
/// `entry` back into the caller's frames on the old stack and backtraces stay
/// whole.
///
/// # Safety
/// `top` is the 16-byte-aligned top of a mapped stack that nothing else uses
/// and that is never freed; the old stack is never reused while that chain
/// can still be walked.
#[unsafe(naked)]
pub unsafe extern "C" fn switch_stack(top: u64, entry: extern "C" fn() -> !) -> ! {
    core::arch::naked_asm!(
        "mov rax, [rsp]", // our return address, into the caller
        "mov rsp, rdi",
        "push rax", // frame record: return address ...
        "push rbp", // ... and the caller's frame pointer
        "mov rbp, rsp",
        "call rsi", // rsp is 16-byte aligned here, as calls require
        "ud2",
    )
}

/// Leave the bootloader's address space for good (an application processor):
/// load the page tables at `root`, flush every TLB entry (also global ones,
/// which the bootloader's tables may set), point `rsp` at `top` and call
/// `entry`, which never returns. Nothing touches the old stack after the CR3
/// load: it may not be mapped in the new tables. The frame chain ends here
/// (`rbp` = 0), so a backtrace never walks into the bootloader's stack.
///
/// # Safety
/// `root` maps the whole running kernel (code, data, and `top`'s stack) as
/// the boot CPU uses it, with EFER.NXE on (its entries use NX); `top` is the
/// 16-byte-aligned top of a mapped stack that nothing else uses and that is
/// never freed.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_kernel_space(root: u64, top: u64, entry: extern "C" fn() -> !) -> ! {
    core::arch::naked_asm!(
        "mov cr3, rdi",
        "mov rax, cr4", // clear, then restore CR4.PGE (bit 7): flushes global entries if set
        "mov rcx, rax",
        "btr rcx, 7",
        "mov cr4, rcx",
        "mov cr4, rax",
        "mov rsp, rsi",
        "xor ebp, ebp",
        "call rdx", // rsp is 16-byte aligned here, as calls require
        "ud2",
    )
}
