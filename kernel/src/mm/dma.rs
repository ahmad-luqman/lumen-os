//! Owned contiguous DMA memory with explicit device completion and probe accounting.
use super::frame;
use crate::sync::SpinLock;
use lumen_mm::{FRAME_SIZE, FreeError, PhysFrame};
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(not(feature = "ktest"), allow(dead_code, reason = "native DMA API for the next driver lanes"))]
pub enum DmaLimit {
    Any,
    Below4G,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(not(feature = "ktest"), allow(dead_code, reason = "native DMA API for the next driver lanes"))]
pub enum DmaOwner {
    Device(PciAddr),
    CpuOnly,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DmaError {
    NoMemory,
    NoMemoryBelowLimit,
    TableFull,
}

static PROBE: SpinLock<(u64, Option<Attempt>)> = SpinLock::new((0, None));
static RUNS: SpinLock<[Option<Option<Attempt>>; 512]> = SpinLock::new([None; 512]);
pub fn begin_probe(addr: PciAddr) -> Attempt {
    let mut p = PROBE.lock();
    p.0 += 1;
    let a = Attempt { addr, id: p.0, thread: this_thread(), watermark: crate::sched::next_thread_id() };
    p.1 = Some(a);
    a
}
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

/// A zeroed, page-aligned run; unfinished device ownership disables bus mastering before reuse.
#[derive(Debug)]
pub struct DmaRun {
    first: PhysFrame,
    pub(crate) count: usize,
    slot: usize,
    owner: DmaOwner,
    done: bool,
}
#[cfg_attr(not(feature = "ktest"), allow(dead_code, reason = "native DMA API for the next driver lanes"))]
impl DmaRun {
    pub fn alloc(pages: usize, limit: DmaLimit, owner: DmaOwner) -> Result<Self, DmaError> {
        if pages == 0 || pages.checked_mul(FRAME_SIZE as usize).is_none() {
            return Err(DmaError::NoMemory);
        }
        let attempt = PROBE.lock().1.filter(Attempt::charges_this_thread);
        let slot = {
            let mut table = RUNS.lock();
            let slot = table.iter().position(Option::is_none).ok_or(DmaError::TableFull)?;
            table[slot] = Some(attempt);
            slot
        };
        let first = match limit {
            DmaLimit::Any => frame::alloc_contiguous(pages, 1),
            DmaLimit::Below4G => frame::alloc_contiguous_below(pages, 1, 1 << 32),
        };
        let Some(first) = first else {
            RUNS.lock()[slot] = None;
            return Err(match limit {
                DmaLimit::Any => DmaError::NoMemory,
                DmaLimit::Below4G => DmaError::NoMemoryBelowLimit,
            });
        };
        let run = Self { first, count: pages, slot, owner, done: owner == DmaOwner::CpuOnly };
        // SAFETY: the allocator returned exclusive usable RAM mapped by the HHDM.
        unsafe { core::ptr::write_bytes(run.as_mut_ptr(), 0, run.len()) };
        Ok(run)
    }
    pub(crate) fn cpu_alloc(pages: usize) -> Option<Self> {
        Self::alloc(pages, DmaLimit::Any, DmaOwner::CpuOnly).ok()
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
        self.count * FRAME_SIZE as usize
    }
    /// Assert that completion or a confirmed reset removed every device reference.
    pub fn device_done(&mut self) {
        self.done = true;
    }
    pub fn leak_for_failed_device(self, why: &str) {
        log::warn!(target: "dma", "leaking {} pages at {:#x}: {why}", self.count, self.phys());
        core::mem::forget(self);
    }
    pub(crate) fn free(self) -> Result<(), FreeError> {
        drop(self);
        Ok(())
    }
}
impl Drop for DmaRun {
    fn drop(&mut self) {
        if !self.done
            && let DmaOwner::Device(addr) = self.owner
        {
            log::warn!(target: "dma", "{addr}: unfinished DMA run dropped; disabling bus mastering");
            if !crate::pci::stop_dma(addr) {
                log::warn!(target: "dma", "{addr}: bus mastering still on; leaking {} pages", self.count);
                return;
            }
        }
        RUNS.lock()[self.slot] = None;
        // SAFETY: this run owns the frames, and completion or read-back bus-master disable excludes device access.
        unsafe { frame::free_contiguous(self.first, self.count) }.expect("owned DMA frames");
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
        let run = DmaRun::alloc(1, DmaLimit::Any, DmaOwner::CpuOnly).map_err(|_| "alloc")?;
        let phys = run.phys();
        run.leak_for_failed_device("ktest deliberate leak");
        for _ in 0..16 {
            let run = DmaRun::alloc(1, DmaLimit::Any, DmaOwner::CpuOnly).map_err(|_| "alloc")?;
            crate::kassert!(run.phys() != phys);
        }
        Ok(())
    }
);
