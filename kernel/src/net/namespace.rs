//! Network namespace ownership, weak discovery, and sandbox peer authority.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use lumen_net::loopback;
use lumen_net::namespace::{NetPolicy, Protocol, StackChoice};
use lumen_net::{IpEndpoint, NetError};

use super::stack::NetStack;
use crate::sync::SpinLock;

static INITIAL: SpinLock<Option<Arc<NetNs>>> = SpinLock::new(None);
type Registry = Arc<[(u64, Weak<NetNs>)]>;
static NET_NAMESPACES: SpinLock<Option<Registry>> = SpinLock::new(None);

/// Processes, sockets and nsfs descriptors pin this namespace, as Linux v6.12
/// `include/net/net_namespace.h` get_net/put_net and `sock_net` require.
/// The initial namespace borrows the boot-published stack; private stacks
/// contain loopback only and are polled by the same worker.
pub struct NetNs {
    id: u64,
    stack: Option<NetStack>,
    uplink: SpinLock<Option<Arc<NetPolicy>>>,
    // Zero denotes a namespace without a sandbox diagnostic identity.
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
        INITIAL.lock().get_or_insert_with(|| candidate.clone()).clone()
    }

    /// Linux v6.12 `net/core/net_namespace.c:copy_net_ns`: a new namespace
    /// has separate ports and interfaces. Lumen starts its loopback up.
    pub fn new(sandbox: u64, policy: Option<Arc<NetPolicy>>) -> Result<Arc<Self>, NetError> {
        let budget = super::socket_budget().ok_or(NetError::NoMem)?;
        let id = lumen_vfs::procfs::allocate_ns_ino().map_err(|_| NetError::NoMem)?;
        let ns = Arc::new(Self {
            id,
            stack: Some(
                NetStack::new(budget, crate::rng::u64().map_or(id, |seed| seed ^ id)).map_err(|_| NetError::NoMem)?,
            ),
            uplink: SpinLock::new(policy),
            sandbox,
            warnings: lumen_proc::budget::RateLimit::new(),
        });
        // Like MNT_NAMESPACES, publish an immutable snapshot. Allocating the
        // replacement and destroying retired Weak allocations happen outside
        // the leaf lock, including when another creator wins the race.
        loop {
            let old = NET_NAMESPACES.lock().clone();
            let entries = old.as_deref().unwrap_or_default();
            let mut next = Vec::new();
            next.try_reserve(entries.len() + 1).map_err(|_| NetError::NoMem)?;
            next.extend(entries.iter().filter(|(_, ns)| ns.strong_count() != 0).cloned());
            let index = next.partition_point(|(id, _)| *id < ns.id);
            next.insert(index, (ns.id, Arc::downgrade(&ns)));
            let next = Arc::from(next);
            let retired = {
                let mut registry = NET_NAMESPACES.lock();
                let unchanged = match (&*registry, &old) {
                    (None, None) => true,
                    (Some(current), Some(old)) => Arc::ptr_eq(current, old),
                    _ => false,
                };
                if unchanged { Some(registry.replace(next)) } else { None }
            };
            if retired.is_some() {
                drop(retired);
                break;
            }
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

    /// Return the grant and address generation sampled together for a
    /// private uplink. A local route does not need a grant.
    pub fn check_peer(&self, peer: IpEndpoint, proto: Protocol) -> Result<Option<(u64, Arc<NetPolicy>)>, NetError> {
        if self.is_initial()
            || loopback(peer.addr)
            || lumen_net::canonical(peer.addr).is_unspecified()
            || peer.port == 0
        {
            return Ok(None);
        }
        let Some(policy) = self.policy() else {
            return Err(NetError::NetUnreach);
        };
        let (local, generation) = NetStack::get().with(|s| (s.local(peer.addr), s.address_generation()));
        if policy.allows(peer, proto, local) {
            return Ok(Some((generation, policy)));
        }
        if self.sandbox != 0
            && let Some(suppressed) = self.warnings.admit(crate::time::now_ns())
        {
            let pid = crate::linux::process::try_current_pid().unwrap_or(0);
            let comm = crate::sched::with_current(|t| t.name()).unwrap_or_else(|| "kernel".into());
            let protocol = proto.as_str();
            crate::audit::denied_connect(
                u32::try_from(self.sandbox).unwrap_or(u32::MAX),
                format_args!(
                    "sandbox {} pid {pid} ({comm}) peer {peer}/{protocol} suppressed {suppressed}",
                    self.sandbox
                ),
            );
            // IpEndpoint's Display brackets IPv6, preserving an unambiguous port.
            log::warn!(target: "sandbox", "sandbox {}: denied connect from pid {pid} ({comm}) to {peer}/{protocol} (suppressed {suppressed})", self.sandbox);
        }
        Err(NetError::Acces)
    }
}

pub fn current() -> Arc<NetNs> {
    crate::linux::process::try_current_thread().map_or_else(NetNs::initial, |t| t.process().net_namespace())
}

/// Upgrade one weak reference and release the registry before polling or
/// dropping it. No last NetNs Arc is ever dropped under the registry lock.
pub(super) fn next(after: u64) -> Option<Arc<NetNs>> {
    let snapshot = NET_NAMESPACES.lock().clone();
    snapshot.as_deref().unwrap_or_default().iter().filter(|(id, _)| *id > after).find_map(|(_, ns)| ns.upgrade())
}

crate::ktest!(
    fn network_namespace_widen_is_monotonic_and_boot_local_is_exact() {
        use crate::{kassert, kassert_eq};
        let initial: NetPolicy = "10.0.2.0/24:1-65535".parse().map_err(|_| "policy")?;
        let ns = NetNs::new(0, Some(Arc::new(initial.clone()))).map_err(|_| "namespace")?;
        let peer = IpEndpoint::new(lumen_net::IpAddress::v4(10, 0, 2, 15), 8080);
        kassert_eq!(ns.check_peer(peer, Protocol::Tcp), Err(NetError::Acces));
        kassert_eq!(ns.widen(Arc::new("10.0.2.15:8080".parse().unwrap())), Err(NetError::Acces));
        kassert_eq!(*ns.policy().ok_or("policy")?, initial);
        ns.widen(Arc::new("10.0.2.0/24:1-65535,10.0.2.15:8080".parse().unwrap())).map_err(|_| "widen")?;
        kassert_eq!(ns.check_peer(peer, Protocol::Tcp).unwrap().unwrap().1, ns.policy().unwrap());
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
            let snapshot = NET_NAMESPACES.lock().clone().ok_or("registry")?;
            kassert!(!snapshot.iter().any(|(entry, _)| *entry == id));
            kassert!(snapshot.iter().any(|(entry, _)| *entry == exit_ns.id()));
            drop(snapshot);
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
