//! Networking and socket subsystem (M9; ARCHITECTURE sections 7, 8 and 10).
//!
//! `sock` owns the generic socket file object ([`sock::SockOps`], `sockfs` on
//! dev `0:8`, [`sock::InFlightFile`], [`sock::block_on`]) shared by every
//! socket family (C1 `AF_UNIX`, C3 UDP, C4 TCP, C6 ICMP).
//! `virtio_net` owns the NIC and ARP diagnostics; `stack` owns startup,
//! serialized stack access and the polling worker. `inet` owns identities,
//! readiness and common protocol dispatch. `tcp`, `udp` and `icmp` own
//! protocol state, constructors and the delegated SockOps implementations.

pub mod namespace;
pub mod sock;
pub mod unix;
pub mod unix_gc;

use alloc::boxed::Box;
use lumen_net::Budget;

/// One boot-sized budget for every socket family, independent of stack startup.
static SOCKET_BUDGET: crate::sync::SpinLock<Option<&'static Budget>> = crate::sync::SpinLock::new(None);

pub(super) fn socket_budget() -> Option<&'static Budget> {
    *SOCKET_BUDGET.lock()
}

/// Initialize the networking subsystem at boot, after `vfs::init` and
/// `linux::init`. Publish the shared budget before entropy-dependent startup.
pub fn init() {
    let budget = Box::leak(Box::new(Budget::for_usable_memory(crate::mm::frame::counts().owned * 4096)));
    assert!(SOCKET_BUDGET.lock().replace(budget).is_none(), "network initialized twice");
    stack::init();
}

pub mod virtio_net;

pub mod config;
pub mod inet;
pub mod stack;

pub mod icmp;
pub mod tcp;
pub mod udp;
