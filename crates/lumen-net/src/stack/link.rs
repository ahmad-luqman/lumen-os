//! Ethernet lifecycle and the DHCP ingress/egress barrier.
use super::*;
use smoltcp::wire::{DhcpPacket, DhcpRepr, Ipv4Packet, UdpPacket};

fn validated_duration(packet: DhcpPacket<&[u8]>, frame: &[u8]) -> Option<Duration> {
    let ip = Ipv4Packet::new_checked(frame.get(14..)?).ok()?;
    let len = UdpPacket::new_checked(ip.payload()).ok()?.payload().len();
    let ack = DhcpPacket::new_checked(packet.into_inner().get(..len)?).ok()?;
    // parse_ack filters non-unicast DNS addresses and DhcpRepr caps
    // the list. Validate all of option 6 on the bounded wire packet first.
    for option in ack.options().filter(|o| o.kind == 6) {
        let (addresses, tail) = option.data.as_chunks::<4>();
        if !tail.is_empty() || addresses.iter().any(|a| !lease::is_usable_dns(Ipv4Address::from(*a))) {
            return None;
        }
    }
    let repr = DhcpRepr::parse(&ack).ok()?;
    Some(Duration::from_secs(repr.lease_duration.unwrap_or(120) as u64))
}

pub(super) fn validate_config(config: EthConfig) -> Result<(), NetError> {
    if let EthConfig::Static { addr, router } = config
        && !lease::valid_route(addr, router)
    {
        return Err(NetError::Inval);
    }
    Ok(())
}

impl<D: NetDevice> Stack<D> {
    pub fn address_generation(&self) -> u64 {
        self.address_generation
    }
    pub fn bad_leases(&self) -> u64 {
        self.bad_leases
    }
    pub fn lease_expiry(&self) -> Option<Instant> {
        self.expiry
    }
    pub fn socket_drops(&self) -> u64 {
        self.socket_drops
    }

    fn changed_address(&mut self) {
        self.address_generation = self.address_generation.wrapping_add(1);
        for &idx in &self.live {
            let e = self.entries[idx].as_ref().unwrap();
            if e.handles[1].is_some() || e.iface == Some(IfaceId::Eth0) {
                self.dirty[idx] = Some(e.id);
            }
        }
    }

    /// Suspend the device without invalidating bindings or established connections.
    /// Before attachment or while already suspended this is a no-op.
    pub fn pause_eth(&mut self, now: Instant) {
        if self.eth.is_none() || self.paused {
            return;
        }
        self.now = now;
        self.paused = true;
        self.reap_deferred = false;
        self.expiry = None;
        self.clear_candidate();
        self.gateway = None;
        self.next_poll[1] = None;
        self.reset_dhcp();
        if let Some(adapter) = self.eth.as_mut() {
            adapter.refresh();
        }
        if let Some(s) = self.interfaces[1].as_mut() {
            s.iface.routes_mut().remove_default_ipv4_route();
            s.iface.update_ip_addrs(|a| a.clear());
        }
        for pos in (0..self.live.len()).rev() {
            let e = self.entries[self.live[pos]].as_ref().unwrap();
            if matches!(e.role, Role::Pool(_))
                && e.handles[1].is_some()
                && self.tcp_ref(e.id).is_ok_and(|s| s.state() == tcp::State::SynReceived)
            {
                self.remove(e.id, false, now);
            }
        }
        self.changed_address();
        self.update_shortfalls();
        self.refresh_deadlines(now, None);
    }

    /// Recreate interface-local state (including neighbors and RNG), preserving the socket set.
    pub fn resume_eth(&mut self, config: EthConfig, now: Instant, seed: u64) -> Result<(), NetError> {
        validate_config(config)?;
        if !self.paused || matches!(config, EthConfig::Dhcp) != self.dhcp.is_some() {
            return Err(NetError::Inval);
        }
        let adapter = self.eth.as_mut().ok_or(NetError::NetUnreach)?;
        adapter.refresh();
        let mut cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress(adapter.info().mac)));
        cfg.random_seed = seed;
        self.interfaces[1].as_mut().unwrap().iface = Interface::new(cfg, adapter, now);
        self.now = now;
        self.paused = false;
        self.needs_poll = true;
        match config {
            EthConfig::Static { addr, router } => self.configure_eth(Some(addr), router),
            EthConfig::Dhcp => {
                self.isolate(true);
                self.reset_dhcp();
                self.eth.as_mut().unwrap().restarting_dhcp = true;
                Ok(())
            }
        }
    }

    // The single reservation remains charged while its handle moves between sets.
    fn isolate(&mut self, only: bool) {
        if only == self.dhcp_only {
            return;
        }
        let Some(h) = self.dhcp else { return };
        let ordinary = &mut self.interfaces[1].as_mut().unwrap().sockets;
        self.dhcp =
            Some(if only { self.discovery.add(ordinary.remove(h)) } else { ordinary.add(self.discovery.remove(h)) });
        self.dhcp_only = only;
    }
    fn client(&mut self) -> Option<&mut dhcpv4::Socket<'static>> {
        let h = self.dhcp?;
        let set = if self.dhcp_only { &mut self.discovery } else { &mut self.interfaces[1].as_mut()?.sockets };
        Some(set.get_mut(h))
    }
    fn reset_dhcp(&mut self) {
        if let Some(client) = self.client() {
            client.reset();
            let _ = client.poll();
        }
    }
    fn clear_candidate(&mut self) {
        self.pending_lease = None;
        self.pending_expiry = None;
        self.dhcp_retry_at = None;
    }

    /// Apply a route and address atomically. Prefix changes preserve TCP tuples.
    pub fn configure_eth(&mut self, addr: Option<Ipv4Cidr>, router: Option<Ipv4Address>) -> Result<(), NetError> {
        if self.paused || !addr.map_or(router.is_none(), |a| lease::valid_route(a, router)) {
            return Err(NetError::Inval);
        }
        let s = self.interfaces[1].as_mut().ok_or(NetError::NetUnreach)?;
        let changed = s.iface.ip_addrs().first().copied() != addr.map(IpCidr::Ipv4);
        if let Some(router) = router {
            let mut result = Ok(());
            s.iface.routes_mut().update(|routes| {
                let route = smoltcp::iface::Route::new_ipv4_gateway(router);
                if let Some(existing) = routes.iter_mut().find(|r| r.is_ipv4_gateway()) {
                    *existing = route;
                } else if routes.push(route).is_err() {
                    result = Err(NetError::NoBufs);
                }
            });
            result?;
        } else {
            s.iface.routes_mut().remove_default_ipv4_route();
        }
        let old = self.previous_cidr.map(|c| c.address());
        let new = addr.map(|c| c.address());
        if changed && old.is_some() && old != new {
            s.iface.update_ip_addrs(|a| a.clear());
            self.eth.as_mut().unwrap().device.discard_tx();
            self.discard_datagrams();
            self.discard_icmp();
            self.retain_rx(1, false);
        }
        self.interfaces[1].as_mut().unwrap().iface.update_ip_addrs(|a| {
            a.clear();
            if let Some(addr) = addr {
                a.push(IpCidr::Ipv4(addr)).unwrap();
            }
        });
        if changed {
            self.changed_address();
            self.previous_cidr = addr;
            if let Some(ip) = new {
                self.repin_datagrams(ip.into());
            }
        }
        if addr.is_some() {
            self.eth.as_mut().unwrap().restarting_dhcp = false;
            self.isolate(false);
        }
        self.gateway = router;
        self.needs_poll = true;
        if addr.is_none() {
            self.expiry = None;
        }
        Ok(())
    }

    // Expiry can also occur on a configured interface. Use an addressless
    // context so counting expired requests never affects its neighbor cache.
    pub(super) fn expire_icmp(&mut self, handle: SocketHandle) {
        let state = self.interfaces[1].as_mut().unwrap();
        let dev = self.eth.as_mut().unwrap();
        let cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress(dev.info().mac)));
        let mut iface = Interface::new(cfg, dev, self.now);
        let h = self.empty.add(state.sockets.remove(handle));
        self.socket_drops += drain_icmp(&mut iface, dev, &mut self.empty, h, self.now);
        self.empty.remove(h);
        state.count -= 1;
    }

    // smoltcp 0.14 ICMP dispatch dequeues one request without emitting it
    // when there is no IPv4 source. Isolate each socket to clear neighbor
    // backoff and preserve its RX queue. Ethernet carries only IPv4.
    fn discard_icmp(&mut self) {
        let state = self.interfaces[1].as_mut().unwrap();
        debug_assert!(state.iface.ip_addrs().is_empty());
        let mut drain = |handle: &mut SocketHandle| {
            if state.sockets.get::<icmp::Socket>(*handle).send_queue() == 0 {
                return;
            }
            let h = self.empty.add(state.sockets.remove(*handle));
            self.socket_drops += drain_icmp(&mut state.iface, self.eth.as_mut().unwrap(), &mut self.empty, h, self.now);
            *handle = state.sockets.add(self.empty.remove(h));
        };
        for e in self.entries.iter_mut().flatten() {
            if matches!(e.proto, Proto::IcmpEcho { .. })
                && let Some(h) = &mut e.handles[1]
            {
                drain(h);
            }
        }
        for r in &mut self.retired_icmp {
            if r.iface == 1 {
                drain(&mut r.handle);
            }
        }
    }

    // Poll after each frame. The packet buffer ceases to describe this ACK
    // as soon as another DHCP datagram is delivered.
    fn poll_dhcp(&mut self, now: Instant, len: usize, round: &mut Round) -> bool {
        let Some(h) = self.dhcp else { return true };
        let set = if self.dhcp_only { &mut self.discovery } else { &mut self.interfaces[1].as_mut().unwrap().sockets };
        let client = set.get_mut::<dhcpv4::Socket>(h);
        let cap = client.max_lease_duration();
        match client.poll() {
            Some(dhcpv4::Event::Configured(c)) => {
                let lease = Lease::Configured {
                    addr: c.address,
                    router: c.router,
                    server: c.server.address,
                    dns: core::array::from_fn(|i| c.dns_servers.get(i).copied()),
                };
                let mut ttl =
                    c.packet.and_then(|p| validated_duration(p, &self.frame[..len])).unwrap_or(Duration::ZERO);
                if let Some(cap) = cap {
                    ttl = ttl.min(cap);
                }
                if !lease::valid(lease) || ttl == Duration::ZERO {
                    self.bad_leases += 1;
                    self.clear_candidate();
                    self.reset_dhcp();
                    round.more = true;
                    return false;
                }
                self.pending_expiry = Some(now + ttl);
                self.pending_lease = Some(lease);
                self.dhcp_retry_at = None;
            }
            Some(dhcpv4::Event::Deconfigured) => {
                self.clear_candidate();
                if self.expiry.is_some() || !self.dhcp_only {
                    self.configure_eth(None, None).unwrap();
                    self.isolate(true);
                    round.lease = Some(Ok(Lease::Deconfigured));
                }
            }
            None => {}
        }
        if self.pending_expiry.is_some_and(|t| now >= t) {
            self.clear_candidate();
            self.reset_dhcp();
        }
        if self.expiry.is_some_and(|t| now >= t) {
            self.configure_eth(None, None).unwrap();
            self.isolate(true);
            if self.pending_lease.is_none() {
                self.reset_dhcp();
            }
            round.lease = Some(Ok(Lease::Deconfigured));
        }
        if let Some(event @ Lease::Configured { addr, router, .. }) = self.pending_lease
            && self.dhcp_retry_at.is_none_or(|t| t <= now)
        {
            match self.configure_eth(Some(addr), router) {
                Ok(()) => {
                    self.expiry = self.pending_expiry;
                    self.clear_candidate();
                    round.lease = Some(Ok(event));
                }
                Err(err) => {
                    self.dhcp_retry_at = Some(now + Duration::from_secs(1));
                    if round.lease.is_none() {
                        round.lease = Some(Err(err));
                    }
                }
            }
        }
        true
    }

    // Expired datagrams must not leave on the first poll after a pause.
    // Aborted TCP sockets still need the egress pass to send their RST.
    fn expire_eth_datagrams(&mut self, now: Instant) {
        for pos in (0..self.retired_icmp.len()).rev() {
            let o = &self.retired_icmp[pos];
            if o.iface == 1 && now >= o.deadline {
                let o = self.retired_icmp.swap_remove(pos);
                self.expire_icmp(o.handle);
            }
        }
        for pos in (0..self.retired_udp.len()).rev() {
            let o = &self.retired_udp[pos];
            if o.iface == 1 && matches!(o.socket, RetiredUdpSocket::Polling { deadline, .. } if now >= deadline) {
                self.detach_or_drop_polling_udp(pos);
            }
        }
    }

    pub(super) fn poll_ethernet(&mut self, now: Instant, round: &mut Round) {
        let Some(state) = self.interfaces[1].as_mut() else { return };
        let reap_deferred = core::mem::take(&mut self.reap_deferred);
        state.iface.poll_maintenance(now);
        if self.paused {
            self.reap_orphans(1, now);
            return;
        }
        self.expire_eth_datagrams(now);
        // reset() retains smoltcp's transaction ID until DISCOVER dispatch.
        // Never pass queued replies to that client, even on a seed collision.
        if self.eth.as_ref().unwrap().restarting_dhcp {
            // One immediate retry for a repeated seed. Further collisions
            // yield to the worker to keep the poll round bounded.
            for _ in 0..2 {
                let dev = self.eth.as_mut().unwrap();
                if !dev.tx_ready() {
                    break;
                }
                dev.poll_client_set(now, &mut self.interfaces[1].as_mut().unwrap().iface, &mut self.discovery);
                if !dev.restarting_dhcp {
                    break;
                }
                self.reset_dhcp();
            }
            if self.eth.as_ref().unwrap().restarting_dhcp {
                self.reap_orphans(1, now);
                return;
            }
        }
        let mut allow = self.poll_dhcp(now, 0, round);
        for n in 0..RX_BUDGET {
            if !allow {
                break;
            }
            let Some(len) = receive_frame(self.eth.as_mut().unwrap(), &mut self.frame, now) else { break };
            round.more |= n + 1 == RX_BUDGET;
            if self.dhcp_only {
                let mut device = OneFrame { device: self.eth.as_mut().unwrap(), frame: Some(&self.frame[..len]) };
                self.interfaces[1].as_mut().unwrap().iface.poll_ingress_single(now, &mut device, &mut self.discovery);
            } else {
                self.ingress_frame(1, len, now);
            }
            allow = self.poll_dhcp(now, len, round);
        }
        if !self.dhcp_only {
            if allow {
                self.poll_iface_egress(1, now);
            } else if reap_deferred {
                self.reap_orphans(1, now);
            } else {
                // Give expired TCP sockets one more round to send their RST.
                // Repeated rejected renewals must not stall cleanup indefinitely.
                self.reap_deferred = true;
            }
        } else {
            if allow {
                self.eth.as_mut().unwrap().poll_client_set(
                    now,
                    &mut self.interfaces[1].as_mut().unwrap().iface,
                    &mut self.discovery,
                );
            }
            self.reap_orphans(1, now);
        }
    }
}

// smoltcp 0.14 socket/icmp.rs dispatches at most one request per
// poll, consuming it without a TX token when there is no IPv4 source.
fn drain_icmp<D: NetDevice>(
    iface: &mut Interface,
    dev: &mut Adapter<D>,
    set: &mut SocketSet<'_>,
    h: SocketHandle,
    now: Instant,
) -> u64 {
    debug_assert!(iface.ip_addrs().is_empty());
    let mut count = 0;
    while set.get::<icmp::Socket>(h).send_queue() != 0 {
        iface.poll_egress(now, dev, set);
        count += 1;
    }
    count
}
