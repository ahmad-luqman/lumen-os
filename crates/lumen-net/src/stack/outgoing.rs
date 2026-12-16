//! Ethernet UDP queues. Retired transports can retain unread RX independently of TX.
use super::*;
use crate::memory::UDP_SLOTS;
use alloc::{collections::VecDeque, sync::Arc};
use namespace::{NetPolicy, Protocol};

struct Datagram {
    len: usize,
    source: IpEndpoint,
    peer: IpEndpoint,
    tos: u8,
    ttl: u8,
    broadcast: bool,
    generation: u64,
    policy: Option<Arc<NetPolicy>>,
}
type RxSlot = smoltcp::storage::PacketMetadata<(udp::UdpMetadata, Ipv4Address)>;
pub(super) type Incoming = smoltcp::storage::PacketBuffer<'static, (udp::UdpMetadata, Ipv4Address)>;
pub(crate) struct EthUdp {
    pub(super) incoming: Incoming,
    rx_slots: Vec<RxSlot>,
    // Loopback releases this reservation when it takes the ordinary smoltcp socket.
    _charge: Charge,
    bytes: VecDeque<u8>,
    pub(super) limit: usize,
    records: VecDeque<Datagram>,
    // Keep smoltcp's neighbor backoff in this transport's private staging slot.
    stage: SocketSet<'static>,
    handle: SocketHandle,
    retry: Option<Instant>,
}
impl EthUdp {
    fn cost(len: usize) -> usize {
        len.saturating_add(
            UDP_SLOTS * (size_of::<Datagram>() + size_of::<RxSlot>())
                + size_of::<Self>()
                + size_of::<SocketStorage>()
                + 2 * (ETH_FRAME_MAX + size_of::<udp::PacketMetadata>()),
        )
    }
    pub(crate) fn prepare(budget: &'static Budget, limit: usize) -> Result<Vec<Self>, NetError> {
        let charge = budget.try_charge(Self::cost(limit))?;
        let mut bytes = VecDeque::new();
        bytes.try_reserve_exact(limit).map_err(|_| NetError::NoMem)?;
        let mut records = VecDeque::new();
        records.try_reserve_exact(UDP_SLOTS).map_err(|_| NetError::NoMem)?;
        let mut stage = SocketSet::new(filled(1, || SocketStorage::EMPTY)?);
        let handle = stage.add(udp::Socket::new(
            udp::PacketBuffer::new(Vec::new(), Vec::new()),
            udp::PacketBuffer::new(filled(1, || udp::PacketMetadata::EMPTY)?, filled(ETH_FRAME_MAX, || 0)?),
        ));
        let mut queue = reserved(1)?;
        queue.push(Self {
            incoming: Incoming::new(Vec::new(), Vec::new()),
            rx_slots: filled(UDP_SLOTS, || smoltcp::storage::PacketMetadata::EMPTY)?,
            _charge: charge,
            bytes,
            limit,
            records,
            stage,
            handle,
            retry: None,
        });
        Ok(queue)
    }
    pub(super) fn install_rx(&mut self, payload: Vec<u8>) {
        self.incoming = Incoming::new(core::mem::take(&mut self.rx_slots), payload);
    }
    pub(super) fn fits(&self, len: usize) -> bool {
        self.records.len() < UDP_SLOTS && self.limit - self.bytes.len() >= len
    }
    pub(super) fn pending(&self) -> bool {
        !self.records.is_empty()
    }
    pub(super) fn discard(&mut self) -> u64 {
        let n = self.records.len();
        self.bytes.clear();
        self.records.clear();
        self.retry = None;
        n as u64
    }
    fn dispatch<D: NetDevice>(
        &mut self,
        iface: &mut Interface,
        dev: &mut Adapter<D>,
        generation: u64,
        gateway: bool,
        now: Instant,
    ) -> u64 {
        let mut drops = 0;
        while let Some(head) = self.records.front() {
            let denied = head.generation != generation
                && ((!head.broadcast && is_broadcast(iface, head.peer.addr))
                    || head
                        .policy
                        .as_ref()
                        .is_some_and(|p| !p.allows(head.peer, Protocol::Udp, iface.has_ip_addr(head.peer.addr))));
            let off_link = !gateway
                && head.peer.addr != IpAddress::Ipv4(Ipv4Address::BROADCAST)
                && !iface.ip_addrs().iter().any(|net| net.contains_addr(&head.peer.addr));
            if denied || off_link || !iface.has_ip_addr(head.source.addr) {
                drops += 1;
            } else {
                if !dev.tx_ready() {
                    break;
                }
                let socket = self.stage.get_mut::<udp::Socket>(self.handle);
                socket.bind(head.source).unwrap();
                socket.set_hop_limit(smoltcp_hop_limit(head.ttl));
                let mut meta = udp::UdpMetadata::from(head.peer);
                meta.local_address = Some(head.source.addr);
                meta.meta = crate::device::tos_meta(head.tos);
                let buf = socket.send(head.len, meta).unwrap();
                let (a, b) = self.bytes.as_slices();
                let split = a.len().min(head.len);
                buf[..split].copy_from_slice(&a[..split]);
                buf[split..].copy_from_slice(&b[..head.len - split]);
                iface.poll_egress(now, dev, &mut self.stage);
                let consumed = self.stage.get::<udp::Socket>(self.handle).can_send();
                self.retry = iface.poll_at(now, &self.stage);
                self.stage.get_mut::<udp::Socket>(self.handle).close();
                if !consumed {
                    break;
                }
            }
            self.retry = None;
            self.bytes.drain(..head.len);
            self.records.pop_front();
        }
        drops
    }
}

impl<D: NetDevice> Stack<D> {
    /// Queue under the same policy reference used for the generation check.
    pub fn send_authorized(
        &mut self,
        id: SockId,
        data: &[u8],
        to: Option<IpEndpoint>,
        preps: Preps<'_>,
        now: Instant,
        policy: Option<Arc<NetPolicy>>,
    ) -> Result<usize, NetError> {
        self.send_inner(id, data, to, preps, now, policy)
    }
    pub(super) fn enqueue(
        &mut self,
        id: SockId,
        data: &[u8],
        peer: IpEndpoint,
        policy: Option<Arc<NetPolicy>>,
    ) -> Result<(), NetError> {
        let addr = self.iface_addr(IfaceId::Eth0, false).ok_or(NetError::NetUnreach)?;
        let generation = self.address_generation;
        let e = self.entry_mut(id)?;
        let source = IpEndpoint::new(addr, e.bound.port_bound().unwrap().port);
        let q = &mut e.eth_udp[0];
        if data.len() > q.limit {
            return Err(NetError::MsgSize);
        }
        if !q.fits(data.len()) {
            return Err(NetError::WouldBlock);
        }
        q.bytes.extend(data.iter().copied());
        q.records.push_back(Datagram {
            len: data.len(),
            source,
            peer,
            tos: e.options.tos,
            ttl: e.options.ttl,
            broadcast: e.options.broadcast,
            generation,
            policy,
        });
        Ok(())
    }
    pub(super) fn dispatch_udp(&mut self, now: Instant) {
        let iface = &mut self.interfaces[1].as_mut().unwrap().iface;
        let dev = self.eth.as_mut().unwrap();
        for &idx in &self.live {
            let e = self.entries[idx].as_mut().unwrap();
            if let Some(q) = e.eth_udp.first_mut() {
                let before = q.records.len();
                self.socket_drops += q.dispatch(iface, dev, self.address_generation, self.gateway.is_some(), now);
                if before != q.records.len() && e.datagram_tx_iface(1) {
                    self.dirty[idx] = Some(e.id);
                }
            }
        }
        for r in &mut self.retired_udp {
            if let Some(q) = r.eth_udp.first_mut() {
                self.socket_drops += q.dispatch(iface, dev, self.address_generation, self.gateway.is_some(), now);
            }
        }
    }
    pub(super) fn udp_deadline(&self, now: Instant) -> Option<Instant> {
        self.live_entries()
            .flat_map(|e| &e.eth_udp)
            .chain(self.retired_udp.iter().flat_map(|e| &e.eth_udp))
            .filter(|q| q.pending())
            .map(|q| q.retry.unwrap_or(now))
            .min()
    }
    pub(super) fn discard_datagrams(&mut self) {
        for e in self.entries.iter_mut().flatten() {
            if let Some(q) = e.eth_udp.first_mut() {
                self.socket_drops += q.discard();
            }
        }
    }
    pub(super) fn repin_datagrams(&mut self, addr: IpAddress) {
        for &idx in &self.live {
            let e = self.entries[idx].as_mut().unwrap();
            if e.proto == Proto::Tcp || !e.bound.addr().is_some_and(|a| !loopback(a) && a != addr) {
                continue;
            }
            match &mut e.bound {
                LocalBind::AddrOnly(a) if e.uplink => a.addr = addr,
                LocalBind::Port { bound, addr_locked } if !*addr_locked || e.uplink => {
                    let new = Bound { addr: Some(addr), ..*bound };
                    if self.ports.repin(e.id, e.proto, new) {
                        *bound = new;
                    }
                }
                _ => {}
            }
        }
    }
}
