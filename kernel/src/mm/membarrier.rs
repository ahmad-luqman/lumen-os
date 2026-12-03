//! Lock-free private expedited memory barriers, independent of the TLB board.

use core::sync::atomic::{AtomicU64, Ordering, fence};

use super::tlb::wait_for_ipis;
use super::user_vm::AddressSpace;
use crate::arch::percpu::MAX_CPUS;
use crate::{arch, smp};

const _: () = assert!(MAX_CPUS <= 64);

static MEMBARRIER_ACKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Fence and acknowledge without taking any lock, including during a remote wait.
pub fn on_ipi() {
    fence(Ordering::SeqCst);
    MEMBARRIER_ACKS[arch::cpu_index()].fetch_add(1, Ordering::SeqCst);
}

fn send(cpu: usize) -> bool {
    let lapic = smp::online_lapic_id(cpu).expect("active membarrier CPU is online");
    arch::apic::send_ipi(lapic, arch::idt::MEMBARRIER)
}

/// Fence every CPU running `space`; no lock may be held and interrupts must be enabled.
/// Switching away also completes a target, and switching in supplies its own barrier.
pub fn private_expedited(space: &AddressSpace) {
    let _ = barrier(space);
}

fn barrier(space: &AddressSpace) -> u64 {
    crate::crash::halt_if_stopping_elsewhere();
    debug_assert!(arch::irq::enabled() && arch::irq::depth() == 0);
    fence(Ordering::SeqCst);
    let targets = space.active_mask() & !(1u64 << arch::cpu_index());
    let mut seen = [0; MAX_CPUS];
    // Snapshot every count before any sends: one delivered IPI can serve
    // concurrent callers whose preceding fences are both already ordered.
    for (cpu, count) in seen.iter_mut().enumerate() {
        if targets & (1u64 << cpu) != 0 {
            *count = MEMBARRIER_ACKS[cpu].load(Ordering::Acquire);
        }
    }
    let mut sent = 0u64;
    for cpu in 0..MAX_CPUS {
        let bit = 1u64 << cpu;
        if targets & bit != 0 && send(cpu) {
            sent |= bit;
        }
    }
    wait_for_ipis(
        space,
        targets,
        sent,
        |cpu| MEMBARRIER_ACKS[cpu].load(Ordering::Acquire) != seen[cpu],
        send,
        |remaining, unsent, first, secs| {
            if first {
                log::warn!(target: "mm", "cpus {remaining:#x} haven't answered membarrier within 2 s (unsent {unsent:#x}, still waiting)");
            } else {
                log::warn!(target: "mm", "cpus {remaining:#x} still haven't answered membarrier after {secs} s (unsent {unsent:#x})");
            }
        },
    );
    fence(Ordering::SeqCst);
    targets
}

/// Run against a pinned remote worker; only a try with no remote context switch
/// counts. Stop and join the worker on every result, including a failed syscall.
#[cfg(feature = "ktest")]
pub(crate) fn check_remote_ack(
    space: alloc::sync::Arc<AddressSpace>,
    mut call: impl FnMut() -> Result<u64, &'static str>,
) -> crate::ktest::TestResult {
    use crate::{kassert, sched};
    use alloc::sync::Arc;
    use core::sync::atomic::AtomicBool;
    let here = arch::cpu_index();
    let target = (0..MAX_CPUS)
        .find(|&cpu| cpu != here && smp::online_lapic_id(cpu).is_some())
        .ok_or("membarrier requires two CPUs")?;
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = stop.clone();
    let worker = sched::spawn_user_pinned_on(target, "mbar-target", space.clone(), move || {
        while !worker_stop.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
    })
    .map_err(|_| "spawn target")?;
    let result = (|| {
        let bit = 1u64 << target;
        for _ in 0..3 {
            if !sched::yield_until(|| space.active_mask() & bit != 0) {
                continue;
            }
            let switches = sched::switch_count(target);
            if space.active_mask() & bit == 0 {
                continue;
            }
            let before = MEMBARRIER_ACKS[target].load(Ordering::Acquire);
            let targets = call()?;
            let after = MEMBARRIER_ACKS[target].load(Ordering::Acquire);
            let active = space.active_mask();
            if switches == sched::switch_count(target) && active & bit != 0 {
                kassert!(targets & bit != 0);
                if after.wrapping_sub(before) >= 1 {
                    return Ok(());
                }
            }
        }
        Err("no stable remote target acknowledged in three tries")
    })();
    stop.store(true, Ordering::Release);
    worker.join();
    result
}

crate::ktest!(
    fn membarrier_targets_active_remote_cpu() {
        let space = alloc::sync::Arc::new(AddressSpace::new().map_err(|_| "new space")?);
        check_remote_ack(space.clone(), || Ok(barrier(&space)))
    }
);
