//! Boot interface selection. All ownership changes linearize under NetStack::inner.
use super::*;
use crate::linux::errno;
use crate::vfs::{
    KernelPollHead,
    tun::{self, File},
};
use core::fmt;
use lumen_net::{
    ETH_FRAME_MAX, NetDevice, NetInfo, TxError,
    tun::{Counters, Mac, Tap},
};

#[expect(clippy::large_enum_variant, reason = "virtio storage moves into the reserved stack without allocating")]
pub(crate) enum EthDevice {
    Virtio(VirtioNet),
    Tap(TapDevice),
}
pub(crate) struct TapDevice {
    pub queues: Tap,
    mask_mac: bool,
    pub head: KernelPollHead,
}

/// Mask the TAP MAC when the attaching executable's basename is exactly `lkl-wifi`.
fn masks_mac(exe: Option<&[u8]>) -> bool {
    exe.is_some_and(|path| path.rsplit(|&b| b == b'/').next() == Some(b"lkl-wifi"))
}

impl TapDevice {
    fn reuse(&mut self, mac: Mac, exe: Option<&[u8]>, head: KernelPollHead) {
        self.queues.link(Some(mac));
        self.mask_mac = masks_mac(exe);
        self.head = head;
    }

    fn reported_mac(&self) -> ReportedMac {
        ReportedMac { bytes: self.queues.info().mac, masked: self.mask_mac }
    }
}

impl EthDevice {
    pub(crate) fn virtio(&mut self) -> Option<&mut VirtioNet> {
        if let Self::Virtio(dev) = self { Some(dev) } else { None }
    }
    pub(super) fn usable(&self) -> bool {
        match self {
            Self::Virtio(d) => d.usable(),
            Self::Tap(d) => d.queues.info().link_up,
        }
    }
    pub(super) fn tx_full(&self) -> bool {
        match self {
            Self::Virtio(d) => d.tx_full(),
            Self::Tap(d) => self.usable() && !d.queues.tx_ready(),
        }
    }
    pub(super) fn progress(&self) -> Option<(usize, u64)> {
        match self {
            Self::Virtio(_) => None,
            Self::Tap(d) => Some((d.queues.depths().0, d.queues.counters.tx)),
        }
    }
}
impl NetDevice for EthDevice {
    fn info(&self) -> NetInfo {
        match self {
            Self::Virtio(d) => d.info(),
            Self::Tap(d) => d.queues.info(),
        }
    }
    fn tx_ready(&self) -> bool {
        match self {
            Self::Virtio(d) => d.tx_ready(),
            Self::Tap(d) => d.queues.tx_ready(),
        }
    }
    fn receive(&mut self, out: &mut [u8; ETH_FRAME_MAX]) -> Option<usize> {
        match self {
            Self::Virtio(d) => d.receive(out),
            Self::Tap(d) => d.queues.receive(out),
        }
    }
    fn transmit<R>(&mut self, n: usize, f: impl FnOnce(&mut [u8]) -> R) -> Result<R, TxError> {
        match self {
            Self::Virtio(d) => d.transmit(n, f),
            Self::Tap(d) => d.queues.transmit(n, f),
        }
    }
    fn reclaim(&mut self) -> usize {
        match self {
            Self::Virtio(d) => d.reclaim(),
            Self::Tap(d) => d.queues.reclaim(),
        }
    }
    fn discard_tx(&mut self) {
        if let Self::Tap(d) = self {
            d.queues.flush_tx();
        }
    }
}
impl NetInner {
    fn restart(&mut self, seed: u64) {
        let (cfg, state) = match self.config {
            NetConfig::Off => unreachable!(),
            NetConfig::Dhcp => (EthConfig::Dhcp, EthState::dhcp()),
            NetConfig::Static(c) => (EthConfig::Static { addr: c.addr(), router: c.router() }, EthState::Static(c)),
        };
        self.stack.resume_eth(cfg, now(), seed).expect("fresh interface has route space");
        self.eth = state;
    }
    fn check_owner(&self, file: &File) -> Result<(), u32> {
        if self.tap_owner == Some(file.id)
            && !file.closed()
            && self.generation == file.generation.load(Ordering::Acquire)
        {
            Ok(())
        } else {
            Err(errno::EBADFD)
        }
    }
    pub(super) fn tap_wake(&self, before: Option<(usize, u64)>) -> Option<(KernelPollHead, bool, bool)> {
        let (rx, tx) = before?;
        let EthDevice::Tap(d) = self.stack.device()? else { return None };
        let read = d.queues.counters.tx != tx;
        let write = d.queues.depths().0 < rx;
        (read || write).then(|| (d.head.clone(), read, write))
    }
}
fn boot() -> Result<&'static NetStack, u32> {
    NetStack::try_get().ok_or(errno::ENETDOWN)
}

pub(crate) fn reserve(file: &File) -> Result<bool, u32> {
    let mut inner = boot()?.lock();
    if file.closed() {
        return Err(errno::EBADFD);
    }
    if inner.tap_owner == Some(file.id) {
        return Err(errno::EEXIST);
    }
    if inner.config == NetConfig::Off {
        return Err(errno::ENETDOWN);
    }
    if inner.pending.is_some()
        || inner.tap_owner.is_some()
        || matches!(inner.stack.device(), Some(EthDevice::Virtio(_)))
    {
        return Err(errno::EBUSY);
    }
    inner.pending = Some(file.id);
    Ok(!inner.stack.has_eth())
}
pub(crate) fn cancel(file: &File) {
    if let Some(net) = NetStack::try_get() {
        let mut inner = net.lock();
        if inner.pending == Some(file.id) {
            inner.pending = None;
        }
    }
}
pub(crate) fn commit(file: &File, new: Option<Tap>, mac: Mac, seed: u64) -> Result<(), u32> {
    // Snapshot the attaching executable before taking the stack lock.
    // The MAC survives last close, so its display policy lives on the device.
    let exe = crate::linux::process::current_process().exe_path();
    let net = boot()?;
    let state = {
        let mut inner = net.lock();
        if inner.pending != Some(file.id) || file.closed() {
            return Err(errno::EBADFD);
        }
        inner.pending = None;
        let config = inner.config;
        if let Some(queues) = new {
            let mask_mac = masks_mac(exe.as_deref());
            let device = EthDevice::Tap(TapDevice { queues, mask_mac, head: file.head.clone() });
            inner.eth = attach_eth_config(&mut inner.stack, device, config, now(), seed).map_err(|_| errno::ENOBUFS)?;
        } else {
            let Some(EthDevice::Tap(d)) = inner.stack.device_mut() else { return Err(errno::EBUSY) };
            d.reuse(mac, exe.as_deref(), file.head.clone());
            inner.restart(seed);
        }
        inner.generation += 1;
        inner.tap_owner = Some(file.id);
        file.generation.store(inner.generation, Ordering::Release);
        inner.eth
    };
    state.log_startup();
    file.head.notify(tun::WRITE);
    net.kick();
    Ok(())
}

pub(crate) fn queues<R>(file: &File, f: impl FnOnce(&mut Tap) -> R) -> Result<R, u32> {
    let mut inner = boot().map_err(|_| errno::EBADFD)?.lock();
    inner.check_owner(file)?;
    let Some(EthDevice::Tap(d)) = inner.stack.device_mut() else { return Err(errno::EBADFD) };
    Ok(f(&mut d.queues))
}

/// A dequeued frame belongs to the cumulative device counters even when
/// last close or reattach wins the race with copying its bytes to userspace.
pub(crate) fn read_fault() {
    let mut inner = NetStack::get().lock();
    let Some(EthDevice::Tap(d)) = inner.stack.device_mut() else { unreachable!() };
    d.queues.counters.tx_drops += 1;
}

pub(crate) fn link(file: &File, mac: Option<Mac>) -> Result<(), u32> {
    let net = boot()?;
    let seed = if mac.is_some() { crate::rng::u64().map_err(|_| errno::EAGAIN)? } else { 0 };
    let change = {
        let mut inner = net.lock();
        if mac.is_none() {
            if inner.pending == Some(file.id) {
                inner.pending = None;
            }
            if inner.tap_owner != Some(file.id) {
                return Ok(());
            }
            inner.tap_owner = None;
            inner.generation += 1;
        } else {
            inner.check_owner(file)?;
        }
        let Some(EthDevice::Tap(d)) = inner.stack.device_mut() else { return Err(errno::EBADFD) };
        if mac.map(Mac::bytes) == Some(d.queues.info().mac) {
            return Ok(());
        }
        d.queues.link(mac);
        inner.stack.pause_eth(now());
        let change = inner.eth.apply_lease(lumen_net::Lease::Deconfigured);
        inner.eth = EthState::NoDevice;
        if mac.is_some() {
            inner.restart(seed);
        }
        change
    };
    if let Some(change) = change {
        config::log_lease_change(change);
    }
    let mut ids = [None; BATCH];
    let mut batch = [const { None }; BATCH];
    for _ in 0..NET_ENTRIES.div_ceil(BATCH) {
        let more = NetStack::drain_batch(&mut net.lock(), &mut ids, &mut batch);
        NetStack::notify_batch(&mut batch);
        if !more {
            break;
        }
    }
    if mac.is_some() {
        file.head.notify(tun::WRITE);
    }
    net.kick();
    Ok(())
}

struct ReportedMac {
    bytes: [u8; 6],
    masked: bool,
}

impl fmt::Display for ReportedMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.bytes;
        if self.masked {
            write!(f, "{a:02x}:{b:02x}:{c:02x}:**:**:{g:02x}")
        } else {
            write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
        }
    }
}

pub(super) struct Snapshot {
    generation: u64,
    address_generation: u64,
    mac: Option<ReportedMac>,
    counts: Counters,
    depths: (usize, usize),
    pub(super) bad: u64,
    drops: u64,
    config: NetConfig,
    state: EthState,
}
impl Snapshot {
    pub(super) fn get(inner: &NetInner) -> Self {
        let stack = &inner.stack;
        let (mac, counts, depths) = match stack.device() {
            Some(EthDevice::Tap(d)) => (Some(d.reported_mac()), d.queues.counters, d.queues.depths()),
            _ => (None, Counters::default(), (0, 0)),
        };
        Self {
            generation: inner.generation,
            address_generation: stack.address_generation(),
            mac,
            counts,
            depths,
            bad: stack.bad_leases(),
            drops: stack.socket_drops(),
            config: inner.config,
            state: inner.eth,
        }
    }
}
impl fmt::Display for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let up = matches!(self.state, EthState::Static(_) | EthState::Dhcp { .. });
        let mode = match self.config {
            NetConfig::Off => "off",
            NetConfig::Dhcp => "dhcp",
            NetConfig::Static(_) => "static",
        };
        write!(
            f,
            "tap attached={} generation={} address_generation={} link={} mac=",
            u8::from(up),
            self.generation,
            self.address_generation,
            if up { "up" } else { "down" }
        )?;
        if let Some(mac) = &self.mac {
            write!(f, "{mac}")?;
        } else {
            write!(f, "none")?;
        }
        write!(f, " mode={mode} ")?;
        match self.state {
            EthState::Static(c) => write!(f, "address={c} lease=none server=none")?,
            EthState::Dhcp { lease: Some(l), .. } => write!(f, "address={l} lease=active server={}", l.server())?,
            _ => write!(f, "address=none router none dns none lease=none server=none")?,
        }
        let c = self.counts;
        write!(
            f,
            " rx={} tx={} rx_depth={} tx_depth={} rx_full={} tx_full={} rx_drops={} tx_drops={} bad_leases={} socket_drops={}",
            c.rx,
            c.tx,
            self.depths.0,
            self.depths.1,
            c.rx_full,
            c.tx_full,
            c.rx_drops,
            c.tx_drops,
            self.bad,
            self.drops
        )
    }
}
pub(crate) fn report(out: &mut impl fmt::Write) -> fmt::Result {
    if !crate::net::namespace::current().is_initial() {
        return Ok(());
    }
    if let Some(net) = NetStack::try_get() {
        let snapshot = {
            let inner = net.lock();
            (matches!(inner.stack.device(), Some(EthDevice::Virtio(_))), Snapshot::get(&inner))
        };
        match snapshot {
            (false, tap) => writeln!(out, "{tap}")?,
            (true, tap) => writeln!(out, "virtio-net bad_leases={}", tap.bad)?,
        }
    }
    Ok(())
}

crate::ktest!(
    fn tap_mask_follows_reattach() {
        use crate::kassert_eq;
        let mac = Mac::new([2, 10, 11, 12, 13, 14]).map_err(|_| "mac")?;
        let queues = Tap::new(mac).map_err(|_| "queues")?;
        let mut device = TapDevice { queues, mask_mac: false, head: KernelPollHead::new() };
        let masked = "02:0a:0b:**:**:0e";
        let full = "02:0a:0b:0c:0d:0e";
        for (exe, expected) in [
            (Some(b"/opt/lkl/lkl-wifi".as_slice()), masked),
            (Some(b"lkl-net".as_slice()), full),
            (Some(b"lkl-wifi".as_slice()), masked),
            (Some(b"xlkl-wifi".as_slice()), full),
            (Some(b"lkl-wifi".as_slice()), masked),
            (None, full),
        ] {
            device.queues.link(None);
            device.reuse(mac, exe, KernelPollHead::new());
            kassert_eq!(alloc::format!("{}", device.reported_mac()), expected);
            device.queues.link(None);
            kassert_eq!(alloc::format!("{}", device.reported_mac()), expected);
        }
        Ok(())
    }
);
