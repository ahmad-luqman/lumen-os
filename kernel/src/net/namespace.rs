//! Network namespace ownership, weak discovery, and sandbox peer authority.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use lumen_net::loopback;
use lumen_net::namespace::{NetPolicy, Protocol, StackChoice};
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
    warnings: lumen_proc::budget::RateLimit,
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
            warnings: lumen_proc::budget::RateLimit::new(),
        });
        let result = INITIAL.lock().get_or_insert_with(|| candidate.clone()).clone();
        drop(candidate);
        result
    }

    /// Linux v6.12 `net/core/net_namespace.c:copy_net_ns`: a new namespace
    /// has separate ports and interfaces. Lumen starts its loopback up.
    pub fn new(sandbox: u64, policy: Option<Arc<NetPolicy>>) -> Result<Arc<Self>, NetError> {
        let budget = super::socket_budget().ok_or(NetError::NoMem)?;
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let ns = Arc::new(Self {
            id,
            stack: Some(NetStack::new(budget, id).map_err(|_| NetError::NoMem)?),
            uplink: SpinLock::new(policy),
            sandbox,
            warnings: lumen_proc::budget::RateLimit::new(),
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

    pub fn is_initial(&self) -> bool {
        self.id == 0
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
    #[cfg_attr(not(feature = "ktest"), expect(dead_code, reason = "C2"))]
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

    pub fn allows(&self, peer: IpEndpoint, proto: Protocol, choice: Option<StackChoice>) -> bool {
        if self.is_initial() {
            return true;
        }
        if loopback(peer.addr) {
            return choice != Some(StackChoice::Uplink);
        }
        let Some(policy) = self.policy() else {
            return false;
        };
        let local = NetStack::get().with(|s| s.local(peer.addr));
        policy.allows(peer, proto, local)
    }

    pub fn check_peer(&self, peer: IpEndpoint, proto: Protocol) -> Result<(), u32> {
        if self.is_initial() || loopback(peer.addr) {
            return Ok(());
        }
        let Some(policy) = self.policy() else {
            return Err(crate::linux::errno::ENETUNREACH);
        };
        let local = NetStack::get().with(|s| s.local(peer.addr));
        if policy.allows(peer, proto, local) {
            return Ok(());
        }
        if self.sandbox != 0
            && let Some(suppressed) = self.warnings.admit(crate::time::now_ns())
        {
            let pid = crate::linux::process::try_current_pid().unwrap_or(0);
            let comm = crate::sched::with_current(|t| t.name()).unwrap_or_else(|| "kernel".into());
            let protocol = proto.as_str();
            // IpEndpoint's Display brackets IPv6, preserving an unambiguous port.
            log::warn!(target: "sandbox", "sandbox {}: denied connect from pid {pid} ({comm}) to {peer}/{protocol} (suppressed {suppressed})", self.sandbox);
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

crate::ktest!(
    fn network_namespace_widen_is_monotonic_and_boot_local_is_exact() {
        use crate::{kassert, kassert_eq};
        let initial: NetPolicy = "10.0.2.0/24:1-65535".parse().map_err(|_| "policy")?;
        let ns = NetNs::new(0, Some(Arc::new(initial.clone()))).map_err(|_| "namespace")?;
        let peer = IpEndpoint::new(lumen_net::IpAddress::v4(10, 0, 2, 15), 8080);
        kassert_eq!(ns.check_peer(peer, Protocol::Tcp), Err(crate::linux::errno::EACCES));
        kassert_eq!(ns.widen(Arc::new("10.0.2.15:8080".parse().unwrap())), Err(NetError::Acces));
        kassert_eq!(*ns.policy().ok_or("policy")?, initial);
        ns.widen(Arc::new("10.0.2.0/24:1-65535,10.0.2.15:8080".parse().unwrap())).map_err(|_| "widen")?;
        kassert_eq!(ns.check_peer(peer, Protocol::Tcp), Ok(()));
        kassert!(!ns.is_initial());
        Ok(())
    }
);

crate::ktest!(
    fn network_namespace_last_owner_and_exit_release_registry_entry() {
        use crate::{kassert, kassert_eq};
        let observed = Arc::new(crate::sync::SpinLock::new(None));
        let output = observed.clone();
        crate::linux::process::in_test_process(move |_| {
            use crate::net::sock::SockOps;
            let p = crate::linux::process::current_process();
            let ns = NetNs::new(0, None).map_err(|_| "namespace")?;
            let weak = Arc::downgrade(&ns);
            let id = ns.id();
            p.install_net_namespace(ns.clone());
            let socket = super::inet::InetSocket::new(lumen_sockabi::Family::Inet, super::inet::Proto::Udp)
                .map_err(|_| "socket")?;
            p.install_net_namespace(NetNs::initial());
            drop(ns);
            kassert!(weak.upgrade().is_some());
            socket.release();
            drop(socket);
            // Worker may hold a temporary polling Arc; wait for its release,
            // using the suite watchdog, not a timing assertion.
            while weak.strong_count() != 0 {
                crate::sched::yield_now();
            }
            kassert!(weak.upgrade().is_none());
            kassert!(next(id - 1).is_none_or(|next| next.id() != id));
            let exit_ns = NetNs::new(0, None).map_err(|_| "exit namespace")?;
            *output.lock() = Some((Arc::downgrade(&exit_ns), p.clone()));
            p.install_net_namespace(exit_ns);
            Ok(())
        })??;
        let (weak, zombie) = observed.lock().take().ok_or("observed")?;
        // Keep the Process Arc after exit/reap: release_resources, not its
        // final Drop, must release its namespace.
        while weak.strong_count() != 0 {
            crate::sched::yield_now();
        }
        kassert!(weak.upgrade().is_none());
        kassert_eq!(zombie.net_namespace().id(), NetNs::initial().id());
        Ok(())
    }
);
