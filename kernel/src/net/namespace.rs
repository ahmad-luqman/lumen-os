//! Network namespace ownership, weak discovery, and sandbox peer authority.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use lumen_net::namespace::{NetPolicy, Protocol, is_loopback};
use lumen_net::{IpEndpoint, NetError};

use super::stack::NetStack;
use crate::sync::SpinLock;

static INITIAL: SpinLock<Option<Arc<NetNs>>> = SpinLock::new(None);
static NET_NAMESPACES: SpinLock<Vec<(u64, Weak<NetNs>)>> = SpinLock::new(Vec::new());
static NEXT: AtomicU64 = AtomicU64::new(1);

/// Processes, sockets and nsfs descriptors pin this namespace, as Linux v6.12
/// `include/net/net_namespace.h` get_net/put_net and `sock_net` require.
/// The initial namespace borrows the boot-published stack; private stacks
/// contain loopback only and are polled by the same worker.
pub struct NetNs {
    id: u64,
    stack: Option<NetStack>,
    uplink: SpinLock<Option<Arc<NetPolicy>>>,
    sandbox: u64,
    denied_at: AtomicU64,
    denied_count: AtomicU64,
}

impl NetNs {
    pub fn initial() -> Arc<Self> {
        if let Some(ns) = INITIAL.lock().as_ref() {
            return ns.clone();
        }
        let candidate = Arc::new(Self {
            id: 0,
            stack: None,
            uplink: SpinLock::new(None),
            sandbox: 0,
            denied_at: AtomicU64::new(0),
            denied_count: AtomicU64::new(0),
        });
        let result = INITIAL.lock().get_or_insert_with(|| candidate.clone()).clone();
        drop(candidate);
        result
    }

    /// Linux v6.12 `net/core/net_namespace.c:copy_net_ns`: a new namespace
    /// has separate ports and interfaces. Lumen starts its loopback up.
    pub fn new(sandbox: u64, policy: Option<Arc<NetPolicy>>) -> Result<Arc<Self>, NetError> {
        let budget = super::socket_budget().ok_or(NetError::NoBufs)?;
        let seed = crate::rng::u64().map_err(|_| NetError::NoBufs)?;
        let ns = Arc::new(Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            stack: Some(NetStack::new(budget, seed)?),
            uplink: SpinLock::new(policy),
            sandbox,
            denied_at: AtomicU64::new(0),
            denied_count: AtomicU64::new(0),
        });
        {
            let mut registry = NET_NAMESPACES.lock();
            registry.retain(|(_, ns)| ns.strong_count() != 0);
            registry.try_reserve(1).map_err(|_| NetError::NoMem)?;
            let index = registry.partition_point(|(id, _)| *id < ns.id);
            registry.insert(index, (ns.id, Arc::downgrade(&ns)));
        }
        super::stack::kick();
        Ok(ns)
    }

    pub fn id(&self) -> u64 {
        self.id
    }
    pub fn stack(&self) -> &NetStack {
        self.stack.as_ref().unwrap_or_else(|| NetStack::get())
    }
    pub fn policy(&self) -> Option<Arc<NetPolicy>> {
        self.uplink.lock().clone()
    }

    /// Only kernel grants may replace a policy, and existing authority is
    /// preserved. The retired Arc is dropped after releasing the leaf lock.
    #[allow(dead_code)] // C2's grant path.
    pub fn widen(&self, policy: Arc<NetPolicy>) -> Result<(), NetError> {
        let retired = {
            let mut old = self.uplink.lock();
            if old.as_ref().is_some_and(|before| !policy.is_superset_of(before)) {
                return Err(NetError::Acces);
            }
            old.replace(policy)
        };
        drop(retired);
        Ok(())
    }

    pub fn allows(&self, peer: IpEndpoint, proto: Protocol) -> bool {
        if self.id == 0 || is_loopback(peer.addr) {
            return true;
        }
        let Some(policy) = self.policy() else {
            return false;
        };
        let local = NetStack::get().with(|s| s.local(peer.addr));
        policy.allows(peer, proto, local)
    }

    pub fn check_peer(&self, peer: IpEndpoint, proto: Protocol) -> Result<(), u32> {
        if self.id == 0 || is_loopback(peer.addr) {
            return Ok(());
        }
        if self.policy().is_none() {
            return Err(crate::linux::errno::ENETUNREACH);
        }
        if self.allows(peer, proto) {
            return Ok(());
        }
        if self.sandbox == 0 {
            return Err(crate::linux::errno::EACCES);
        }
        let now = crate::time::now_ns().saturating_add(1);
        let last = self.denied_at.load(Ordering::Relaxed);
        if (last == 0 || now.saturating_sub(last) >= 1_000_000_000)
            && self.denied_at.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
        {
            let suppressed = self.denied_count.swap(0, Ordering::Relaxed);
            let pid = crate::linux::process::try_current_pid().unwrap_or(0);
            let comm = crate::sched::with_current(|t| t.name()).unwrap_or_else(|| "kernel".into());
            let protocol = if proto == Protocol::Tcp { "tcp" } else { "udp" };
            log::warn!(target: "sandbox", "sandbox {}: denied connect from pid {pid} ({comm}) to {}:{}/{protocol} (suppressed {suppressed})", self.sandbox, peer.addr, peer.port);
        } else {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
        }
        Err(crate::linux::errno::EACCES)
    }
}

pub fn current() -> Arc<NetNs> {
    crate::linux::process::try_current_thread().map_or_else(NetNs::initial, |t| t.process().net_namespace())
}

/// Upgrade one weak reference and release the registry before polling or
/// dropping it. No last NetNs Arc is ever dropped under the registry lock.
pub(super) fn next(after: u64) -> Option<Arc<NetNs>> {
    NET_NAMESPACES.lock().iter().filter(|(id, _)| *id > after).find_map(|(_, ns)| ns.upgrade())
}
