//! Interrupt controllers: the legacy 8259 PICs remapped and masked, this
//! CPU's local APIC enabled, every I/O APIC input masked; drivers route the
//! ones they use ([`route_isa_irq`]). Vectors and dispatch are in
//! `arch::idt`.

use alloc::vec::Vec;
use core::fmt;

use log::{info, warn};
use lumen_mm::PhysAddr;

use crate::arch::apic::{Polarity, RedirectionEntry, Trigger};
use crate::arch::{apic, idt, pic};
use crate::mm::paging;
use crate::sync::SpinLock;

/// An I/O APIC, the first global system interrupt it handles, and which of
/// its inputs are routed (a bit each: `apic::MAX_INPUTS` fit).
struct IoApic {
    regs: apic::IoApic,
    gsi_base: u32,
    routed: u128,
}

const _: () = assert!(apic::MAX_INPUTS <= u128::BITS);

impl IoApic {
    /// Its input for global system interrupt `gsi`, if it has one.
    fn input(&self, gsi: u32) -> Option<u32> {
        gsi.checked_sub(self.gsi_base).filter(|&i| i < self.regs.entries())
    }

    fn is_routed(&self, input: u32) -> bool {
        self.routed & (1 << input) != 0
    }
}

/// The I/O APIC with an input for `gsi`, and that input.
fn find_input(io_apics: &mut [IoApic], gsi: u32) -> Option<(&mut IoApic, u32)> {
    io_apics.iter_mut().find_map(|io| io.input(gsi).map(|input| (io, input)))
}

/// ISA interrupt `irq`'s GSI and MADT INTI flags: its interrupt override's,
/// else `irq` itself and 0 (the bus's default: edge, active high).
fn isa_gsi(irq: u8) -> (u32, u16) {
    let info = crate::acpi::info();
    let ov = info.and_then(|i| i.overrides.iter().find(|o| o.bus == 0 && o.irq == irq));
    ov.map_or((u32::from(irq), 0), |o| (o.gsi, o.flags))
}

static IO_APICS: SpinLock<Vec<IoApic>> = SpinLock::new(Vec::new());

/// Set up the interrupt controllers. Interrupts stay off; needs `map_mmio`
/// and the heap, and ACPI's description if there is one. Panics if the
/// local APIC can't be used (the kernel can't keep time without it), or an
/// I/O APIC ACPI lists can't be mapped (its address is then wrong, and
/// leaving its inputs as firmware set them would be worse).
pub fn init() {
    pic::remap_and_mask();
    let base = apic::apic_base();
    assert!(base.enabled, "the local APIC is disabled in IA32_APIC_BASE");
    assert!(!base.x2apic, "the local APIC is in x2APIC mode; only xAPIC (memory-mapped) is supported");
    let info = crate::acpi::info();
    if let Some(madt) = info.map(|i| i.local_apic).filter(|&a| a != 0 && a != base.phys) {
        warn!(target: "irq", "the MADT puts the local APIC at {madt:#x}, IA32_APIC_BASE at {:#x}: using the latter", base.phys);
    }
    let virt = map(base.phys, "local APIC");
    // SAFETY: `virt` maps this CPU's local APIC registers for good, and it is
    // in xAPIC mode (asserted above).
    unsafe { apic::set_lapic(virt) };

    let mut io_apics = IO_APICS.lock();
    let mut inputs = 0;
    for io in info.map_or(&[][..], |i| &i.io_apics) {
        let virt = map(u64::from(io.address), "I/O APIC");
        // SAFETY: `virt` maps this I/O APIC's registers for good, and only
        // this module drives it.
        let mut regs = unsafe { apic::IoApic::new(virt) };
        regs.mask_all();
        inputs += regs.entries();
        io_apics.push(IoApic { regs, gsi_base: io.gsi_base, routed: 0 });
    }
    if io_apics.is_empty() {
        warn!(target: "irq", "no I/O APIC known: device interrupts can't be routed");
    }
    info!(
        target: "irq",
        "local APIC {} at {:#x}; 8259 PICs masked; {} I/O APIC inputs masked",
        apic::lapic_id(),
        base.phys,
        inputs
    );
}

/// An ISA interrupt routed to the boot CPU: only [`route_isa_irq`] makes
/// one, so [`set_masked`] can only unmask an input with a handler. Routes
/// are never undone, so a copy stays valid (if unrouting is ever added,
/// `Route` must stop being `Copy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    irq: u8,
    gsi: u32,
    vector: u8,
    trigger: Trigger,
    polarity: Polarity,
}

impl Route {
    pub fn irq(self) -> u8 {
        self.irq
    }

    /// Its global system interrupt (the MADT may override `irq`'s).
    pub fn gsi(self) -> u32 {
        self.gsi
    }

    pub fn vector(self) -> u8 {
        self.vector
    }

    /// The input's trigger mode: edge (ISA's), or level where a MADT
    /// override says so (its interrupt then comes again after the EOI for
    /// as long as the device holds the line up).
    pub fn trigger(self) -> Trigger {
        self.trigger
    }

    /// The input's polarity: active high (ISA's), or low where a MADT
    /// override says so.
    pub fn polarity(self) -> Polarity {
        self.polarity
    }
}

/// Why [`route_isa_irq`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteError {
    /// No I/O APIC has an input for the GSI (none at all without ACPI).
    NoInput(u32),
    /// The GSI is past the I/O APIC vectors (`IOAPIC_BASE + gsi` >
    /// `IOAPIC_LAST`).
    NoVector(u32),
    /// The input (or its vector) is routed already.
    Taken(u32),
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            RouteError::NoInput(gsi) => write!(f, "no I/O APIC input for GSI {gsi}"),
            RouteError::NoVector(gsi) => write!(f, "GSI {gsi} has no vector"),
            RouteError::Taken(gsi) => write!(f, "GSI {gsi} is routed already"),
        }
    }
}

/// Route ISA interrupt `irq` to the boot CPU on vector `IOAPIC_BASE + gsi`,
/// with `handler` registered for it, and leave it **masked**: the driver
/// unmasks it ([`set_masked`]) once its device is ready. The MADT's
/// interrupt override for `irq`, if any, gives the GSI, polarity and
/// trigger; without one the GSI is `irq`, active high and edge triggered
/// (ISA). Only on the boot CPU (asserted): its APIC id is the destination,
/// and drivers rely on every I/O APIC interrupt arriving there.
pub fn route_isa_irq(irq: u8, handler: fn()) -> Result<Route, RouteError> {
    assert_eq!(crate::arch::cpu_index(), 0, "I/O APIC interrupts are routed from (and to) the boot CPU");
    let (gsi, flags) = isa_gsi(irq);
    let vector = u8::try_from(gsi)
        .ok()
        .and_then(|g| idt::IOAPIC_BASE.checked_add(g))
        .filter(|&v| v <= idt::IOAPIC_LAST)
        .ok_or(RouteError::NoVector(gsi))?;
    let mut io_apics = IO_APICS.lock();
    let (io, input) = find_input(&mut io_apics, gsi).ok_or(RouteError::NoInput(gsi))?;
    if io.is_routed(input) {
        return Err(RouteError::Taken(gsi));
    }
    match idt::set_irq_handler(vector, handler) {
        Ok(()) => {}
        Err(idt::HandlerError::Taken) => return Err(RouteError::Taken(gsi)),
        Err(idt::HandlerError::NotAnIoApicVector) => unreachable!("{vector:#x} was checked to be an I/O APIC vector"),
    }
    let dest = u8::try_from(apic::lapic_id()).expect("the boot CPU's APIC id fits an I/O APIC destination");
    let entry = RedirectionEntry::isa(vector, dest, flags, true);
    io.regs.set_entry(input, entry);
    io.routed |= 1 << input;
    Ok(Route { irq, gsi, vector, trigger: entry.trigger(), polarity: entry.polarity() })
}

/// Mask or unmask a routed input.
pub fn set_masked(route: Route, masked: bool) {
    let mut io_apics = IO_APICS.lock();
    let (io, input) = find_input(&mut io_apics, route.gsi).expect("a route has an input");
    assert!(io.is_routed(input), "GSI {} isn't routed", route.gsi);
    io.regs.update_entry(input, |e| e.set_masked(masked));
}

/// An I/O APIC input as it is programmed now (for the shell's `irqs`).
#[derive(Clone, Copy, Debug)]
pub struct Input {
    /// Its global system interrupt.
    pub gsi: u32,
    pub entry: RedirectionEntry,
    /// Whether a driver routed it ([`route_isa_irq`]); the others stay
    /// masked.
    pub routed: bool,
}

/// Every I/O APIC input, in GSI order per I/O APIC, read from the I/O
/// APICs.
pub fn inputs() -> Vec<Input> {
    let mut io_apics = IO_APICS.lock();
    let mut all = Vec::new();
    for io in io_apics.iter_mut() {
        for i in 0..io.regs.entries() {
            all.push(Input { gsi: io.gsi_base + i, entry: io.regs.entry(i), routed: io.is_routed(i) });
        }
    }
    all
}

/// Whether ISA interrupt `irq`'s input (after the MADT's override) is
/// routed and unmasked.
#[cfg(feature = "ktest")]
pub fn is_unmasked_isa(irq: u8) -> bool {
    routed_entry(isa_gsi(irq).0).is_some_and(|e| !e.masked())
}

/// The entry of `gsi`'s input, if it is routed.
#[cfg(feature = "ktest")]
fn routed_entry(gsi: u32) -> Option<RedirectionEntry> {
    let mut io_apics = IO_APICS.lock();
    find_input(&mut io_apics, gsi).filter(|(io, i)| io.is_routed(*i)).map(|(io, i)| io.regs.entry(i))
}

/// Map a page of controller registers (uncached), or panic naming it.
fn map(phys: u64, what: &str) -> u64 {
    let addr = PhysAddr::new(phys).unwrap_or_else(|| panic!("{what} at {phys:#x}: not a physical address"));
    paging::map_mmio(addr, 4096).unwrap_or_else(|e| panic!("mapping the {what} at {phys:#x}: {e}")).as_u64()
}

/// An input of `io` that nothing routes, for tests to program.
#[cfg(feature = "ktest")]
fn scratch_input(io: &IoApic) -> Result<u32, &'static str> {
    (0..io.regs.entries()).rev().find(|&i| !io.is_routed(i)).ok_or("no unrouted input")
}

crate::ktest!(
    fn controllers_are_masked() {
        // Every I/O APIC input but the keyboard's (the routing ktests leave
        // theirs masked).
        use crate::{kassert, kassert_eq};
        kassert_eq!(pic::masks(), 0xffff);
        let keyboard = crate::keyboard::route().map(Route::gsi);
        let mut io_apics = IO_APICS.lock();
        kassert!(!io_apics.is_empty());
        for io in io_apics.iter_mut() {
            for i in 0..io.regs.entries() {
                kassert!(Some(io.gsi_base + i) == keyboard || io.regs.entry(i).masked());
            }
        }
        kassert!(apic::lapic_ready());
        kassert_eq!(apic::lapic_id(), crate::arch::apic_id());
        Ok(())
    }
);

crate::ktest!(
    fn redirection_entries_encode_the_madt_flags() {
        // MADT INTI flags: bits 0-1 polarity (0b11 active low), bits 2-3
        // trigger (0b11 level); 0b00 and 0b01 are the bus's default and
        // active high / edge.
        use crate::kassert_eq;
        const LOW: u64 = 1 << 13;
        const LEVEL: u64 = 1 << 15;
        let e = |flags| RedirectionEntry::isa(0x51, 0, flags, false).bits();
        kassert_eq!(e(0b0000), 0x51);
        kassert_eq!(e(0b0001), 0x51);
        kassert_eq!(e(0b0011), 0x51 | LOW);
        kassert_eq!(e(0b0100), 0x51);
        kassert_eq!(e(0b1100), 0x51 | LEVEL);
        kassert_eq!(e(0b1111), 0x51 | LOW | LEVEL);
        kassert_eq!(e(0b1101), 0x51 | LEVEL);
        kassert_eq!(RedirectionEntry::isa(0x60, 3, 0, true).bits(), 0x60 | 1 << 16 | 3 << 56);
        Ok(())
    }
);

crate::ktest!(
    fn redirection_entry_roundtrip() {
        // Every field set to a non-default value encodes where the 82093AA
        // datasheet puts it, survives a write to an unrouted input and a
        // read back (masked, so nothing fires), and the read-only bits read
        // back clear; `update_entry` changes one field and keeps the rest.
        use crate::arch::apic::{Delivery, Polarity, Trigger};
        use crate::{kassert, kassert_eq};
        let mut e = RedirectionEntry::MASKED_DEFAULT;
        e.set_vector(0xa5);
        e.set_delivery(Delivery::LowestPriority);
        e.set_logical(true);
        e.set_polarity(Polarity::ActiveLow);
        e.set_trigger(Trigger::Level);
        e.set_destination(0x0f);
        kassert_eq!(e.bits(), 0xa5 | 0b001 << 8 | 1 << 11 | 1 << 13 | 1 << 15 | 1 << 16 | 0x0f << 56);
        let mut io_apics = IO_APICS.lock();
        let io = io_apics.first_mut().ok_or("no I/O APIC")?;
        let input = scratch_input(io)?;
        let regs = &mut io.regs;
        let old = regs.entry(input);
        regs.set_entry(input, e);
        let read = regs.entry(input);
        let updated = regs.update_entry(input, |r| r.set_vector(0x5a));
        let reread = regs.entry(input);
        regs.set_entry(input, old);
        let restored = regs.entry(input);
        drop(io_apics);
        kassert_eq!(read.vector(), 0xa5);
        kassert_eq!(read.delivery(), Some(Delivery::LowestPriority));
        kassert!(read.logical());
        kassert_eq!((read.polarity(), read.trigger()), (Polarity::ActiveLow, Trigger::Level));
        kassert!(read.masked());
        kassert_eq!(read.destination(), 0x0f);
        kassert!(!read.remote_irr() && !read.delivery_pending());
        let mut want = read;
        want.set_vector(0x5a);
        kassert_eq!((updated, reread), (want, want));
        kassert_eq!(restored, old);
        Ok(())
    }
);

crate::ktest!(
    fn mask_all_masks_an_unmasked_input() {
        // Firmware (and QEMU at reset) leaves inputs masked, so unmask an
        // unrouted one first. The held lock keeps interrupts off, and every
        // entry (the routed ones too) is restored before it drops (an edge
        // on the scratch input meanwhile would be latched and taken
        // afterwards, as an unexpected interrupt; one on the keyboard's,
        // masked for a moment, would be lost: no keys come in the ktests).
        use crate::kassert_eq;
        let mut io_apics = IO_APICS.lock();
        let io = io_apics.first_mut().ok_or("no I/O APIC")?;
        let input = scratch_input(io)?;
        let regs = &mut io.regs;
        let saved: Vec<RedirectionEntry> = (0..regs.entries()).map(|i| regs.entry(i)).collect();
        regs.set_entry(input, RedirectionEntry::isa(idt::IOAPIC_BASE + input as u8, 0, 0, false));
        let unmasked = regs.entry(input).masked();
        regs.mask_all();
        let all_masked = (0..regs.entries()).all(|i| regs.entry(i).masked());
        for (i, e) in saved.into_iter().enumerate() {
            regs.set_entry(i as u32, e);
        }
        drop(io_apics);
        kassert_eq!((unmasked, all_masked), (false, true));
        Ok(())
    }
);

crate::ktest!(
    fn routing_takes_the_madt_override_and_refuses_twice() {
        // ISA IRQ 0 (the PIT) is overridden to GSI 2 on QEMU's q35: routed
        // there, masked, on vector IOAPIC_BASE + 2 to this CPU; routing it
        // again, or the keyboard's IRQ 1, is refused. (It stays routed and
        // masked for the rest of the run: nothing unmasks it.)
        use crate::{kassert, kassert_eq};
        fn nothing() {}
        let route = route_isa_irq(0, nothing).map_err(|e| {
            crate::ktest::diag(format_args!("{e}"));
            "routing IRQ 0 failed"
        })?;
        kassert_eq!(
            route,
            Route {
                irq: 0,
                gsi: 2,
                vector: idt::IOAPIC_BASE + 2,
                trigger: Trigger::Edge,
                polarity: Polarity::ActiveHigh
            }
        );
        let entry = routed_entry(2).ok_or("no input for GSI 2")?;
        kassert!(entry.masked());
        kassert_eq!((entry.vector(), u32::from(entry.destination())), (route.vector, apic::lapic_id()));
        kassert_eq!(route_isa_irq(0, nothing), Err(RouteError::Taken(2)));
        kassert_eq!(route_isa_irq(1, nothing), Err(RouteError::Taken(1)));
        // IRQ 9 (ACPI's SCI) is overridden level triggered, active high
        // (flags 0b1101): the override's level trigger reaches the entry
        // (its polarity is also the default), and its route says so (#120:
        // `serial_in` won't use a level-triggered IRQ 4). It stays routed
        // and masked too.
        let sci = route_isa_irq(9, nothing).map_err(|_| "routing IRQ 9 failed")?;
        let entry = routed_entry(sci.gsi).ok_or("no input for IRQ 9")?;
        kassert_eq!((entry.trigger(), entry.polarity(), entry.masked()), (Trigger::Level, Polarity::ActiveHigh, true));
        kassert_eq!((sci.trigger(), sci.polarity()), (Trigger::Level, Polarity::ActiveHigh));
        Ok(())
    }
);

crate::ktest!(
    fn device_vectors_are_not_fatal() {
        // A vector nothing handles (an unused one, an I/O APIC vector with
        // no handler, an MSI vector nothing claimed), or an 8259 line other
        // than IRQ 7 and 15, is counted as unexpected (and reported the
        // first time: an MSI vector as an error, a device only sends one it
        // was given); the spurious vectors (the local APIC's, the 8259s' IRQ
        // 7 and 15) only counted; a local APIC error counted and logged. All
        // return. The MSI vectors raised are the last two, which the
        // allocator (lowest first) hasn't handed out on the ktest machine.
        use crate::arch::idt;
        use crate::{kassert, kassert_eq};
        kassert!(!idt::msi_claimed(idt::MSI_LAST) && !idt::msi_claimed(idt::MSI_LAST - 1));
        let before = idt::strays();
        // SAFETY: software interrupts on vectors the dispatcher handles and
        // returns from; no register is clobbered (the entry stub saves all).
        unsafe {
            core::arch::asm!(
                "int {unused}", "int {unused}", "int {spurious}", "int {pic7}", "int {pic15}", "int {error}", "int {pic1}",
                "int {ioapic}", "int {msi_top}", "int {msi_top}", "int {msi_below}",
                unused = const idt::UNUSED,
                ioapic = const idt::IOAPIC_LAST,
                msi_top = const idt::MSI_LAST,
                msi_below = const idt::MSI_LAST - 1,
                spurious = const idt::SPURIOUS,
                pic7 = const idt::PIC_SPURIOUS_MASTER,
                pic15 = const idt::PIC_SPURIOUS_SLAVE,
                error = const idt::LAPIC_ERROR,
                pic1 = const idt::PIC_BASE + 1,
            );
        }
        let after = idt::strays();
        kassert_eq!(after.unexpected, before.unexpected + 7);
        kassert_eq!(after.spurious, before.spurious + 3);
        kassert_eq!(after.lapic_errors, before.lapic_errors + 1);
        Ok(())
    }
);

crate::ktest!(
    fn an_unexpected_storm_is_reported_sparsely() {
        // 2048 interrupts on a free vector: reported at the 1st, 1024th and
        // 2048th only (test_ktest counts the lines), each counted. Raised on
        // another CPU when there is one: each is a trace event on the CPU
        // that takes it, and 2048 on the boot CPU, where the ktests run,
        // would fill half its ring (the boot timeline's ktests no longer
        // mind, `ktest::FIRST` running them first, but the newest events a
        // crash report prints would be mostly these).
        use crate::arch::idt;
        use crate::kassert_eq;
        const V: u8 = idt::UNUSED + 1;
        fn storm() {
            for _ in 0..2048 {
                // SAFETY: a software interrupt on a vector the dispatcher
                // handles and returns from; the entry stub saves every
                // register.
                unsafe { core::arch::asm!("int {v}", v = const V) };
            }
        }
        let before = idt::strays().unexpected;
        let here = crate::arch::cpu_index();
        let other = (0..crate::arch::MAX_CPUS).rev().find(|&c| c != here && crate::sched::running_on(c));
        match other.map(|cpu| crate::sched::spawn_on(cpu, "storm", storm)) {
            Some(Ok(t)) => t.join(),
            _ => storm(),
        }
        kassert_eq!(idt::strays().unexpected, before + 2048);
        Ok(())
    }
);

crate::ktest!(
    fn msi_vector_delivered_by_the_apic_is_eoid() {
        // A fixed self-IPI on an MSI vector arrives like a device's message
        // would: through the local APIC, so the dispatcher must EOI it (with
        // the EOI missing it stays in service and blocks every vector up to
        // 0xef, its priority class and below, the timer included). Nothing
        // claimed this one (the third from the top), so it is reported as an
        // error.
        use crate::arch::{apic, idt};
        use crate::{kassert, kassert_eq};
        const V: u8 = idt::MSI_LAST - 2;
        kassert!(!idt::msi_claimed(V));
        kassert!(crate::arch::irq::enabled());
        let before = idt::vector_count(V);
        kassert!(apic::send_ipi(apic::lapic_id(), V));
        let deadline = crate::time::now_ns() + 1_000_000_000;
        while idt::vector_count(V) == before && crate::time::now_ns() < deadline {
            core::hint::spin_loop();
        }
        let in_service = apic::in_service(V);
        if in_service {
            // Unblock the CPU so the failure is reported, not a timeout.
            apic::eoi();
        }
        kassert_eq!(idt::vector_count(V), before + 1);
        kassert!(!in_service);
        Ok(())
    }
);

crate::ktest!(
    fn a_claimed_msi_vector_runs_its_handler() {
        // A vector the allocator hands out (the lowest free: every one
        // below it is claimed) runs its handler when it arrives through the
        // local APIC, which is EOI'd, not counted unexpected; the next claim
        // gets the next vector up.
        use core::sync::atomic::{AtomicU64, Ordering};

        use crate::arch::{apic, idt};
        use crate::{kassert, kassert_eq};
        static RAN: AtomicU64 = AtomicU64::new(0);
        let v = idt::claim_msi_vector(|| {
            RAN.fetch_add(1, Ordering::Relaxed);
        })
        .map_err(|_| "no MSI vector left")?;
        kassert!((idt::MSI_BASE..=idt::MSI_LAST).contains(&v) && idt::msi_claimed(v));
        kassert!((idt::MSI_BASE..v).all(idt::msi_claimed));
        let before = (RAN.load(Ordering::Relaxed), idt::vector_count(v), idt::strays().unexpected);
        kassert!(apic::send_ipi(apic::lapic_id(), v));
        let deadline = crate::time::now_ns() + 1_000_000_000;
        while RAN.load(Ordering::Relaxed) == before.0 && crate::time::now_ns() < deadline {
            core::hint::spin_loop();
        }
        let in_service = apic::in_service(v);
        if in_service {
            apic::eoi();
        }
        kassert_eq!(
            (RAN.load(Ordering::Relaxed), idt::vector_count(v), idt::strays().unexpected),
            (before.0 + 1, before.1 + 1, before.2)
        );
        kassert!(!in_service);
        let next = idt::claim_msi_vector(|| {}).map_err(|_| "no MSI vector left")?;
        kassert_eq!(next, v + 1);
        Ok(())
    }
);

crate::ktest!(
    fn msix_vector_delivered() {
        // virtio-rng's MSI-X vector (bound at boot on the ktest machine):
        // its device has table entry 0 for configuration changes and its
        // queue (`msix_config` and `queue_msix_vector` read back 0, not
        // NO_VECTOR: mapped after `begin_init`'s reset, which unmaps them);
        // MSI-X is on, INTx off. A request makes the device return a
        // buffer: its message arrives on the vector (so the entry is
        // unmasked) and its handler runs (rng's doorbell rings); `fill`
        // can return first, so the test waits for the ring.
        use crate::{kassert, kassert_eq};
        // Give-up deadline for the MSI-X doorbell ring (the assertion is on
        // the confirmed ring, not on time).
        const RING_WAIT_NS: u64 = 5_000_000_000;
        let addr = crate::rng::ktest_device().ok_or("no virtio-rng bound")?;
        let v = crate::pci::interrupt_vectors()
            .into_iter()
            .find(|r| r.pci == addr)
            .ok_or("virtio-rng has no MSI-X vector")?;
        kassert_eq!(v.entry, 0);
        kassert_eq!(crate::rng::ktest_vectors(), Some((0, 0)));
        let (control, command) = crate::pci::ktest_control(addr).ok_or("no MSI-X capability")?;
        kassert_eq!(
            control & (lumen_pci::msix::CONTROL_ENABLE | lumen_pci::msix::CONTROL_FUNCTION_MASK),
            lumen_pci::msix::CONTROL_ENABLE
        );
        kassert!(command & lumen_pci::command::INTX_DISABLE != 0);
        let before = crate::rng::stats();
        let (count, rings) = (crate::arch::idt::vector_count(v.vector), crate::rng::ktest_rings());
        let mut buf = [0u8; 64];
        crate::rng::fill(&mut buf).map_err(|_| "fill refused")?;
        let start = crate::time::now_ns();
        let rings_at_return = crate::rng::ktest_rings();
        let after = crate::rng::stats();
        let virtio_on = crate::rng::sources().virtio;
        let diag = |wake: Option<crate::virtio::Wake>, waited_ms: u64, after_count: u64, after_rings: u64| {
            crate::ktest::diag(format_args!(
                "msix_vector_delivered: vec {:#x} count {count}->{after_count}, rings {rings}->{after_rings}, \
                 wake {wake:?}, waited {waited_ms} ms, virtio {virtio_on}, requests {}->{}, posts {}->{}, busy {}->{}",
                v.vector, before.requests, after.requests, before.posts, after.posts, before.busy, after.busy,
            ));
        };
        // `busy` unchanged: no caller collided with the device during the
        // request (ours or another's; conservative), so this `fill` took it;
        // `requests` rising: it made a request; `posts` rising: it posted a
        // buffer (`Device::one` posts none past its deadline);
        // `sources().virtio` still on: the request didn't fail and lose the
        // device (a seeded pool would still let `fill` return Ok).
        if after.busy != before.busy || after.requests <= before.requests || after.posts <= before.posts || !virtio_on {
            diag(None, 0, crate::arch::idt::vector_count(v.vector), rings_at_return);
        }
        kassert_eq!(after.busy, before.busy);
        kassert!(after.requests > before.requests);
        kassert!(after.posts > before.posts);
        kassert!(virtio_on);
        // `rng::fill` -> `StatusHandle::wait_for` checks `queue.can_pop()`
        // before blocking on the doorbell. QEMU writes the used ring before
        // it sends the MSI-X message, and a vCPU polling `can_pop()` can see
        // the used-ring entry first (most likely under KVM), so `fill` can return before
        // the interrupt runs. Wait until the doorbell rings, bounded by a
        // give-up deadline; `BELL.ring()` (AcqRel) runs after `VECTOR_COUNTS`
        // is bumped in `idt::dispatch`, so once `ktest_rings()` (Acquire)
        // rises both counts are visible.
        let deadline = start.saturating_add(RING_WAIT_NS);
        // `wake` is what the last wait returned: `CannotBlock` if this thread
        // spun instead of blocking (the counts say whether it rang).
        let wake = loop {
            let wake = crate::rng::ktest_wait_ring(rings, deadline);
            if wake != crate::virtio::Wake::CannotBlock
                || crate::rng::ktest_rings() > rings
                || crate::time::now_ns() >= deadline
            {
                break wake;
            }
            core::hint::spin_loop();
        };
        let waited_ns = crate::time::now_ns().saturating_sub(start);
        let after_count = crate::arch::idt::vector_count(v.vector);
        let after_rings = crate::rng::ktest_rings();
        // Seen locally and in a failed run's artifacts (CI keeps ktest.tap
        // only on failure); an upper bound (it includes the wake-up), and
        // counted per vector, not per request.
        if rings_at_return == rings && after_rings > rings {
            crate::ktest::diag(format_args!(
                "msix_vector_delivered: the ring was seen at most {} us after fill returned (wake {wake:?})",
                waited_ns / 1_000,
            ));
        }
        if after_count <= count || after_rings <= rings {
            diag(Some(wake), waited_ns / 1_000_000, after_count, after_rings);
        }
        kassert!(after_count > count);
        kassert!(after_rings > rings);
        Ok(())
    }
);
