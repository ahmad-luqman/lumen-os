//! Owned contiguous DMA memory with explicit device completion and probe accounting.
use super::frame;
use crate::sync::SpinLock;
use lumen_mm::{FRAME_SIZE, PhysFrame};
use lumen_pci::PciAddr;

/// One probe of one function by one driver row (`drivers::probe_all`):
/// runs the probing thread, or a thread made during the attempt (one the
/// probe spawned), hands out meanwhile are its, so a declined row's
/// leftovers aren't charged to the next row. Runs older threads hand out
/// meanwhile (a bound driver's thread re-posting its buffers, like the
/// tablet's) aren't charged to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub addr: PciAddr,
    id: u64,
    /// The probing thread's id (`None` before this CPU's threads run).
    thread: Option<u64>,
    /// Threads with at least this id were made during the attempt.
    watermark: u64,
}

impl Attempt {
    /// Whether a run handed out now by this thread is the attempt's.
    pub(crate) fn charges_this_thread(&self) -> bool {
        let me = this_thread();
        me == self.thread || me.is_some_and(|id| id >= self.watermark)
    }
}

/// The running thread's id, lock-free (`None` before this CPU's threads
/// are set up).
fn this_thread() -> Option<u64> {
    crate::sched::running_here().map(|(id, _)| id)
}

/// Exclusive physical end-address constraint on the whole run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(not(feature = "ktest"), allow(dead_code, reason = "native DMA API for the next driver lanes"))]
pub enum DmaLimit {
    Any,
    Below4G,
    Below(u64),
}
/// Completion policy and independent allocation budget for an owned run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(not(feature = "ktest"), allow(dead_code, reason = "native DMA API for the next driver lanes"))]
pub enum DmaOwner {
    Device(PciAddr),
    CpuOnly,
    Passthrough(Passthrough),
}

/// Only the checked boot reservation can supply this owner to `DmaRun::alloc`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Passthrough(());

const PASSTHROUGH: DmaOwner = DmaOwner::Passthrough(Passthrough(()));
/// Why no DMA run was allocated; failed reservations release their table slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DmaError {
    ZeroPages,
    NoMemory,
    NoMemoryBelowLimit,
    TableFull,
}

static PROBE: SpinLock<(u64, Option<Attempt>)> = SpinLock::new((0, None));
// Reserve independent budgets: leaked native buffers must never starve virtio.
// Virtio is the only production CpuOnly user: its TABLE < RUNS implies room here.
const CPU_RUNS: usize = crate::virtio::RUNS;
const NATIVE_RUNS: usize = 256;
const PASSTHROUGH_SLOT: usize = CPU_RUNS + NATIVE_RUNS;
static RUNS: SpinLock<[Option<Option<Attempt>>; PASSTHROUGH_SLOT + 1]> = SpinLock::new([None; PASSTHROUGH_SLOT + 1]);
/// Start accounting runs made by this probing thread or its newly spawned threads.
pub fn begin_probe(addr: PciAddr) -> Attempt {
    let mut p = PROBE.lock();
    p.0 += 1;
    let a = Attempt { addr, id: p.0, thread: this_thread(), watermark: crate::sched::next_thread_id() };
    p.1 = Some(a);
    a
}
/// Stop attributing newly allocated runs to the current probe.
pub fn end_probe() {
    PROBE.lock().1 = None;
}
pub fn outstanding_runs() -> usize {
    RUNS.lock().iter().flatten().count()
}
pub fn outstanding_runs_of(a: Attempt) -> usize {
    RUNS.lock().iter().flatten().filter(|owner| **owner == Some(a)).count()
}
#[cfg(feature = "ktest")]
pub fn outstanding_runs_of_function(addr: PciAddr) -> usize {
    RUNS.lock().iter().flatten().filter(|owner| owner.is_some_and(|a| a.addr == addr)).count()
}

fn reserve(
    table: &mut [Option<Option<Attempt>>],
    owner: DmaOwner,
    attempt: Option<Attempt>,
) -> Result<usize, DmaError> {
    let range = match owner {
        DmaOwner::Passthrough(_) => PASSTHROUGH_SLOT..PASSTHROUGH_SLOT + 1,
        DmaOwner::CpuOnly => 0..CPU_RUNS,
        DmaOwner::Device(_) => CPU_RUNS..CPU_RUNS + NATIVE_RUNS,
    };
    let slot = range.into_iter().find(|&i| table[i].is_none()).ok_or(DmaError::TableFull)?;
    table[slot] = Some(attempt);
    Ok(slot)
}

/// A zeroed, page-aligned run. Drop stops unfinished native devices before
/// reuse and retains unfinished passthrough blocks indefinitely.
#[derive(Debug)]
#[must_use = "dropping an unfinished Device run stops the device DMA"]
pub struct DmaRun {
    first: PhysFrame,
    count: usize,
    slot: usize,
    owner: DmaOwner,
    done: bool,
}
#[cfg_attr(not(feature = "ktest"), allow(dead_code, reason = "native DMA API for the next driver lanes"))]
impl DmaRun {
    /// Allocate exclusive, zeroed contiguous pages satisfying the limit and owner budget.
    pub fn alloc(pages: usize, limit: DmaLimit, owner: DmaOwner) -> Result<Self, DmaError> {
        if pages == 0 {
            return Err(DmaError::ZeroPages);
        }
        if pages.checked_mul(FRAME_SIZE as usize).is_none() {
            return Err(DmaError::NoMemory);
        }
        let attempt = PROBE.lock().1.filter(Attempt::charges_this_thread);
        let slot = reserve(&mut *RUNS.lock(), owner, attempt)?;
        let first = match limit {
            DmaLimit::Any => frame::alloc_contiguous(pages, 1),
            DmaLimit::Below4G => frame::alloc_contiguous_below(pages, 1, 1 << 32),
            DmaLimit::Below(limit) => frame::alloc_contiguous_below(pages, 1, limit),
        };
        let Some(first) = first else {
            RUNS.lock()[slot] = None;
            return Err(match limit {
                DmaLimit::Any => DmaError::NoMemory,
                DmaLimit::Below4G | DmaLimit::Below(_) => DmaError::NoMemoryBelowLimit,
            });
        };
        let run = Self { first, count: pages, slot, owner, done: owner == DmaOwner::CpuOnly };
        // SAFETY: the allocator returned exclusive usable RAM mapped by the HHDM.
        unsafe { core::ptr::write_bytes(run.as_mut_ptr(), 0, run.len()) };
        Ok(run)
    }
    pub(crate) fn cpu_alloc(pages: usize) -> Result<Self, DmaError> {
        Self::alloc(pages, DmaLimit::Any, DmaOwner::CpuOnly)
    }
    /// Number of owned contiguous pages.
    pub fn pages(&self) -> usize {
        self.count
    }
    pub fn phys(&self) -> u64 {
        self.first.as_u64()
    }
    pub fn as_mut_ptr(&self) -> *mut u8 {
        super::phys_to_virt(self.first.start()).as_mut_ptr()
    }
    pub(crate) fn ptr(&self) -> *mut u8 {
        self.as_mut_ptr()
    }
    pub(crate) fn len(&self) -> usize {
        self.pages() * FRAME_SIZE as usize
    }
    /// Assert that completion or a confirmed reset removed every device reference.
    pub fn device_done(&mut self) {
        self.done = true;
    }
    pub fn leak_for_failed_device(self, why: &str) {
        log::warn!(target: "dma", "leaking {} pages at {:#x}: {why}", self.count, self.phys());
        core::mem::forget(self);
    }
}
impl Drop for DmaRun {
    fn drop(&mut self) {
        if !self.done && self.owner == PASSTHROUGH {
            log::warn!(target: "dma", "unfinished passthrough block dropped; keeping {} pages", self.count);
            return;
        }
        if !self.done
            && let DmaOwner::Device(addr) = self.owner
        {
            log::warn!(target: "dma", "{addr}: unfinished DMA run dropped; disabling bus mastering");
            if !stop_dma(addr) {
                log::warn!(target: "dma", "{addr}: bus mastering still on; leaking {} pages", self.count);
                return;
            }
        }
        RUNS.lock()[self.slot] = None;
        // SAFETY: this run owns the frames. Completion or read-back bus-master
        // disable excludes device access; CpuOnly is unseen by devices or obeys
        // virtio's completion/reset-before-free drop-order contract.
        unsafe { frame::free_contiguous(self.first, self.count) }
            .unwrap_or_else(|e| panic!("free DMA phys={:#x} count={}: {e:?}", self.phys(), self.count));
    }
}

crate::ktest!(
    fn dma_cpu_and_completed_device_runs_are_freed() {
        use crate::kassert_eq;
        let before = outstanding_runs();
        let run = DmaRun::alloc(2, DmaLimit::Below4G, DmaOwner::CpuOnly).map_err(|_| "alloc")?;
        crate::kassert!(run.phys() + run.len() as u64 <= 1 << 32);
        kassert_eq!(outstanding_runs(), before + 1);
        let phys = PhysFrame::from_u64(run.phys()).ok_or("frame")?;
        drop(run);
        for offset in 0..2 {
            crate::kassert!(!frame::is_allocated(
                PhysFrame::from_u64(phys.as_u64() + offset * FRAME_SIZE).ok_or("frame")?
            ));
        }
        let addr = PciAddr::new(0, 0x80, 31, 7).ok_or("addr")?;
        let mut run = DmaRun::alloc(2, DmaLimit::Any, DmaOwner::Device(addr)).map_err(|_| "alloc")?;
        let phys = PhysFrame::from_u64(run.phys()).ok_or("frame")?;
        run.device_done();
        drop(run);
        for offset in 0..2 {
            crate::kassert!(!frame::is_allocated(
                PhysFrame::from_u64(phys.as_u64() + offset * FRAME_SIZE).ok_or("frame")?
            ));
        }
        kassert_eq!(outstanding_runs(), before);
        Ok(())
    }
);
crate::ktest!(
    fn dma_reallocated_frames_are_zeroed() {
        let mut held = alloc::vec::Vec::with_capacity(128);
        let run = DmaRun::alloc(2, DmaLimit::Any, DmaOwner::CpuOnly).map_err(|_| "alloc")?;
        let phys = run.phys();
        // SAFETY: exclusive allocated run covers the entire slice.
        unsafe { core::ptr::write_bytes(run.as_mut_ptr(), 0xa5, run.len()) };
        drop(run);
        let mut reused = false;
        for _ in 0..128 {
            let run = DmaRun::alloc(1, DmaLimit::Any, DmaOwner::CpuOnly).map_err(|_| "realloc")?;
            // SAFETY: exclusive allocated run covers the entire slice.
            let bytes = unsafe { core::slice::from_raw_parts(run.as_mut_ptr(), run.len()) };
            crate::kassert!(bytes.iter().all(|&b| b == 0));
            reused |= (phys..phys + 2 * FRAME_SIZE).contains(&run.phys());
            held.push(run);
            if reused {
                break;
            }
        }
        crate::kassert!(reused);
        Ok(())
    }
);
crate::ktest!(
    fn dma_leaked_run_is_not_reused() {
        let addr = PciAddr::new(0, 0x80, 31, 7).ok_or("addr")?;
        let run = DmaRun::alloc(1, DmaLimit::Any, DmaOwner::Device(addr)).map_err(|_| "alloc")?;
        let phys = run.phys();
        run.leak_for_failed_device("ktest deliberate leak");
        for _ in 0..16 {
            let run = DmaRun::alloc(1, DmaLimit::Any, DmaOwner::CpuOnly).map_err(|_| "alloc")?;
            crate::kassert!(run.phys() != phys);
        }
        Ok(())
    }
);

// Only the fake test owner is overridden; real devices always use PCI readback.
#[cfg(feature = "ktest")]
static REFUSE_STOP: SpinLock<Option<PciAddr>> = SpinLock::new(None);
fn stop_dma(addr: PciAddr) -> bool {
    #[cfg(feature = "ktest")]
    if *REFUSE_STOP.lock() == Some(addr) {
        return false;
    }
    crate::pci::stop_dma(addr)
}
crate::ktest!(
    fn dma_each_table_half_has_an_independent_budget() {
        let addr = PciAddr::new(0, 0x80, 31, 6).ok_or("addr")?;
        // Exercise the CPU budget on a local table: live virtio must retain its slots.
        let mut local = [None; PASSTHROUGH_SLOT + 1];
        for i in 0..CPU_RUNS {
            crate::kassert_eq!(reserve(&mut local, DmaOwner::CpuOnly, None), Ok(i));
        }
        crate::kassert_eq!(reserve(&mut local, DmaOwner::CpuOnly, None), Err(DmaError::TableFull));
        crate::kassert_eq!(reserve(&mut local, DmaOwner::Device(addr), None), Ok(CPU_RUNS));
        let available = RUNS.lock()[CPU_RUNS..PASSTHROUGH_SLOT].iter().filter(|s| s.is_none()).count();
        let mut held = alloc::vec::Vec::with_capacity(available);
        for _ in 0..available {
            let mut run = DmaRun::alloc(1, DmaLimit::Any, DmaOwner::Device(addr)).map_err(|_| "fill native half")?;
            run.device_done(); // Fake device never sees these addresses.
            held.push(run);
        }
        crate::kassert_eq!(DmaRun::alloc(1, DmaLimit::Any, DmaOwner::Device(addr)).unwrap_err(), DmaError::TableFull);
        let independent = DmaRun::alloc(1, DmaLimit::Any, DmaOwner::CpuOnly).map_err(|_| "virtio half starved")?;
        drop(independent);
        drop(held);
        crate::kassert_eq!(RUNS.lock()[CPU_RUNS..PASSTHROUGH_SLOT].iter().filter(|s| s.is_none()).count(), available);
        Ok(())
    }
);
crate::ktest!(
    fn dma_impossible_below_4g_releases_reserved_slot() {
        use core::sync::atomic::Ordering;
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                frame::LOW_MEM.store(self.0, Ordering::Release);
            }
        }
        let _restore = Restore(frame::LOW_MEM.load(Ordering::Acquire));
        let before = outstanding_runs();
        crate::kassert_eq!(DmaRun::alloc(0, DmaLimit::Any, DmaOwner::CpuOnly).unwrap_err(), DmaError::ZeroPages);
        crate::kassert_eq!(
            DmaRun::alloc((1usize << 32) / FRAME_SIZE as usize + 1, DmaLimit::Below4G, DmaOwner::CpuOnly).unwrap_err(),
            DmaError::NoMemoryBelowLimit
        );
        crate::kassert_eq!(outstanding_runs(), before);
        Ok(())
    }
);
crate::ktest!(
    fn dma_failed_stop_keeps_frames_and_slot() {
        let addr = PciAddr::new(0, 0x80, 31, 5).ok_or("addr")?;
        let before = outstanding_runs();
        let run = DmaRun::alloc(1, DmaLimit::Any, DmaOwner::Device(addr)).map_err(|_| "alloc")?;
        let (first, slot) = (run.first, run.slot);
        *REFUSE_STOP.lock() = Some(addr);
        drop(run);
        *REFUSE_STOP.lock() = None;
        let kept_frame = frame::is_allocated(first);
        let kept_slot = RUNS.lock()[slot].is_some();
        let counted = outstanding_runs();
        // Test-only reclamation: this fake owner never received the address.
        if kept_frame && kept_slot {
            drop(DmaRun { first, count: 1, slot, owner: DmaOwner::Device(addr), done: true });
        }
        crate::kassert!(kept_frame && kept_slot);
        crate::kassert_eq!(counted, before + 1);
        crate::kassert_eq!(outstanding_runs(), before);
        Ok(())
    }
);

fn passthrough_pages(mib: usize, usable: usize) -> Result<usize, &'static str> {
    if !lumen_vfio::DMA_MIB.contains(&mib) {
        return Err(lumen_vfio::DMA_SIZE_ERROR);
    }
    let pages = mib * (1024 * 1024 / FRAME_SIZE as usize);
    if pages > usable / 4 {
        return Err("exceeds a quarter of usable RAM");
    }
    Ok(pages)
}

/// One boot-lifetime block outside both driver budgets.
pub(crate) fn passthrough_block(mib: usize) -> Result<DmaRun, &'static str> {
    alloc_passthrough(passthrough_pages(mib, frame::usable_frames())?)
}

fn alloc_passthrough(pages: usize) -> Result<DmaRun, &'static str> {
    DmaRun::alloc(pages, DmaLimit::Below4G, PASSTHROUGH).map_err(|_| "no contiguous DMA block below 4 GiB")
}

crate::ktest!(
    fn passthrough_quarter_and_budget() {
        let pages = 128 * 256;
        crate::kassert_eq!(passthrough_pages(128, pages * 4), Ok(pages));
        crate::kassert!(passthrough_pages(128, pages * 4 - 1).is_err());
        crate::kassert!(passthrough_pages(512, 768 * 256).is_err());
        let mut table = [Some(None); PASSTHROUGH_SLOT + 1];
        table[PASSTHROUGH_SLOT] = None;
        crate::kassert_eq!(reserve(&mut table, DmaOwner::CpuOnly, None), Err(DmaError::TableFull));
        let addr = PciAddr::new(0, 0, 0, 0).ok_or("addr")?;
        crate::kassert_eq!(reserve(&mut table, DmaOwner::Device(addr), None), Err(DmaError::TableFull));
        crate::kassert_eq!(reserve(&mut table, PASSTHROUGH, None), Ok(PASSTHROUGH_SLOT));
        table[..PASSTHROUGH_SLOT].fill(None);
        crate::kassert_eq!(reserve(&mut table, PASSTHROUGH, None), Err(DmaError::TableFull));
        Ok(())
    }
);
crate::ktest!(
    fn passthrough_block_owns_every_frame() {
        // The TAP boot can be fragmented after the heap growth tests.
        // Exercise the boot allocator with a small contiguous run.
        let mut block = alloc_passthrough(8)?;
        block.device_done(); // No device sees the test block.
        crate::kassert_eq!(block.pages(), 8);
        let end = block.phys() + block.len() as u64;
        crate::kassert!(end <= 1 << 32);
        // SAFETY: this test exclusively owns the run and no device sees it.
        let bytes = unsafe { core::slice::from_raw_parts(block.as_mut_ptr(), block.len()) };
        crate::kassert!(bytes.iter().all(|&b| b == 0));
        for p in (block.phys()..end).step_by(FRAME_SIZE as usize) {
            crate::kassert!(frame::is_allocated(PhysFrame::from_u64(p).ok_or("frame")?));
        }
        let other = DmaRun::cpu_alloc(4).map_err(|_| "cpu allocation")?;
        crate::kassert!(other.phys() >= end || other.phys() + other.len() as u64 <= block.phys());
        crate::kassert_eq!(DmaRun::alloc(1, DmaLimit::Below4G, PASSTHROUGH).unwrap_err(), DmaError::TableFull);
        Ok(())
    }
);

crate::ktest!(
    fn unfinished_passthrough_drop_retains_frames_and_slot() {
        // A synthetic run avoids dependence on a boot-sized contiguous free range.
        let run = alloc_passthrough(8)?;
        let (first, count, slot) = (run.first, run.count, run.slot);
        drop(run);
        let retained = (0..count)
            .all(|i| PhysFrame::from_u64(first.as_u64() + i as u64 * FRAME_SIZE).is_some_and(frame::is_allocated));
        let occupied = RUNS.lock()[PASSTHROUGH_SLOT].is_some();
        // The fake never learned the address. Reclaim only after confirming
        // ownership, so either test order leaves the single boot slot free.
        if retained && occupied {
            drop(DmaRun { first, count, slot, owner: PASSTHROUGH, done: true });
        }
        crate::kassert!(retained);
        crate::kassert!(occupied);
        crate::kassert_eq!(slot, PASSTHROUGH_SLOT);
        crate::kassert!(RUNS.lock()[slot].is_none());
        Ok(())
    }
);
