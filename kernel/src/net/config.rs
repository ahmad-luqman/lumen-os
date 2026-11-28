//! Network address configuration (`lumen.net=`, DHCPv4 lease state and logging;
//! M9 B4, #475; ARCHITECTURE section 7).
//!
//! `lumen.net=` on the kernel command line selects `eth0`'s configuration:
//! - `off`: leave `eth0` unattached and down while `lo` stays up;
//! - `dhcp`: acquire an IPv4 lease via smoltcp's DHCPv4 client (default when a
//!   virtio-net device is present);
//! - `<addr>/<prefix>[,gw=<addr>][,dns=<addr>]`: configure a static IPv4
//!   address and optional default router; `dns=` is recorded and reported for
//!   diagnostics only (musl's resolver reads `/etc/resolv.conf` from the root
//!   image).
//!
//! Invalid `lumen.net=` values are rejected with a warning and fall back to
//! `dhcp`, matching other kernel command-line keys. All lease state transitions
//! are fixed-size and allocation-free so `NetStack::inner` can apply them
//! without allocating or logging under its lock.

use core::fmt;

use lumen_net::{IpCidr, Ipv4Address, Ipv4Cidr, Lease, NetError};

/// Kernel command-line key controlling `eth0` address configuration.
pub const CMDLINE_KEY: &str = "lumen.net";

/// Parsed `lumen.net=` policy for `eth0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetConfig {
    /// Leave `eth0` unattached and down (`lo` stays up).
    Off,
    /// Acquire IPv4 address and optional default route via DHCPv4, recording
    /// any advertised DNS servers for reporting.
    Dhcp,
    /// Apply a validated static IPv4 address and optional gateway, recording
    /// any informational `dns=` address.
    Static(StaticConfig),
}

/// Validated static IPv4 configuration parsed from
/// `lumen.net=<addr>/<prefix>[,gw=...][,dns=...]`.
///
/// Constructible only through [`parse_value`], which guarantees a usable host
/// address, valid `1..=32` prefix length, on-link non-self gateway (if any),
/// and usable DNS address (if any).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticConfig {
    addr: Ipv4Cidr,
    router: Option<Ipv4Address>,
    dns: Option<Ipv4Address>,
}

impl StaticConfig {
    /// Static IPv4 address and prefix length applied to `eth0`.
    pub const fn addr(&self) -> Ipv4Cidr {
        self.addr
    }

    /// Optional on-link default IPv4 gateway installed in `eth0`'s route table.
    pub const fn router(&self) -> Option<Ipv4Address> {
        self.router
    }

    /// Optional informational DNS server address from `dns=` (not written to
    /// `/etc/resolv.conf`).
    pub const fn dns(&self) -> Option<Ipv4Address> {
        self.dns
    }
}

impl fmt::Display for StaticConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} router {} dns {}", self.addr, OptAddr(self.router), OptAddr(self.dns))
    }
}

/// Up to three DNS server addresses stored contiguously (no gaps).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsServers {
    addrs: [Ipv4Address; 3],
    len: u8,
}

impl DnsServers {
    /// Packs `lumen_net::Lease`'s optional DNS slots into a contiguous list.
    fn from_options(raw: [Option<Ipv4Address>; 3]) -> Self {
        let mut addrs = [Ipv4Address::UNSPECIFIED; 3];
        let mut len = 0usize;
        for addr in raw.into_iter().flatten() {
            addrs[len] = addr;
            len += 1;
        }
        Self { addrs, len: len as u8 }
    }

    /// Recorded DNS server addresses in server-supplied order.
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))]
    pub fn as_slice(&self) -> &[Ipv4Address] {
        &self.addrs[..self.len as usize]
    }
}

impl fmt::Display for DnsServers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.len == 0 {
            return f.write_str("none");
        }
        for (i, addr) in self.addrs[..self.len as usize].iter().enumerate() {
            if i != 0 {
                f.write_str(",")?;
            }
            write!(f, "{addr}")?;
        }
        Ok(())
    }
}

/// Active DHCPv4 lease applied to `eth0`.
///
/// Constructible only when `EthState::apply_lease` accepts a successfully
/// applied `lumen_net::Lease::Configured` event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhcpLease {
    addr: Ipv4Cidr,
    router: Option<Ipv4Address>,
    dns: DnsServers,
    server: Ipv4Address,
}

impl DhcpLease {
    /// Leased IPv4 address and prefix length.
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))]
    pub const fn addr(&self) -> Ipv4Cidr {
        self.addr
    }

    /// Default gateway supplied by the DHCP server, if any.
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))]
    pub const fn router(&self) -> Option<Ipv4Address> {
        self.router
    }

    /// Recorded DNS servers supplied by the DHCP server (informational; musl
    /// reads `/etc/resolv.conf`).
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))]
    pub fn dns(&self) -> &[Ipv4Address] {
        self.dns.as_slice()
    }

    /// Address of the DHCP server that granted the lease.
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))]
    pub const fn server(&self) -> Ipv4Address {
        self.server
    }
}

impl fmt::Display for DhcpLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} router {} dns {}", self.addr, OptAddr(self.router), self.dns)
    }
}

/// Current `eth0` configuration mode and lease metadata, held inside
/// `NetStack::inner` without heap allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EthState {
    /// No virtio-net device was attached to the stack (none probed, or the
    /// device was unavailable at startup).
    NoDevice,
    /// `eth0` was explicitly disabled by `lumen.net=off` and takes no device.
    Off,
    /// `eth0` is running DHCPv4; holds the currently active lease, if any, and
    /// whether a configuration-failure warning has already been logged for the
    /// current failure episode.
    Dhcp {
        lease: Option<DhcpLease>,
        /// Suppresses duplicate DHCP configuration-failure warnings until a lease applies.
        config_warned: bool,
    },
    /// `eth0` was configured statically from `lumen.net=`.
    Static(StaticConfig),
}

/// Meaningful DHCPv4 state transition to log outside `NetStack::inner`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseChange {
    /// A new or changed lease was applied to `eth0`.
    Configured(DhcpLease),
    /// A previously active lease was lost and cleared from `eth0`.
    Deconfigured,
}

impl fmt::Display for LeaseChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configured(lease) => write!(f, "eth0 dhcp {lease}"),
            Self::Deconfigured => f.write_str("eth0 dhcp deconfigured"),
        }
    }
}

/// Why a `lumen.net=` value was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    Empty,
    InvalidAddress,
    MissingPrefix,
    InvalidPrefix,
    UnusableHostAddress,
    NetworkAddress,
    BroadcastAddress,
    UnusableGatewayAddress,
    GatewayEqualsHost,
    GatewayOffLink,
    UnusableDnsAddress,
    EmptyOption,
    UnknownOption,
    DuplicateGateway,
    DuplicateDns,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Empty => "empty value",
            Self::InvalidAddress => "invalid IPv4 address",
            Self::MissingPrefix => "missing /prefix (expected off, dhcp, or <addr>/<prefix>[,gw=<addr>][,dns=<addr>])",
            Self::InvalidPrefix => "prefix length must be 1..=32",
            Self::UnusableHostAddress => "host address cannot be 0.0.0.0, loopback, multicast or 255.255.255.255",
            Self::NetworkAddress => "host address cannot be the subnet network address",
            Self::BroadcastAddress => "host address cannot be the subnet broadcast address",
            Self::UnusableGatewayAddress => {
                "gateway address cannot be 0.0.0.0, loopback, multicast, 255.255.255.255, or subnet network/broadcast"
            }
            Self::GatewayEqualsHost => "gateway address cannot equal host address",
            Self::GatewayOffLink => "gateway address is not in the configured subnet",
            Self::UnusableDnsAddress => "DNS address cannot be 0.0.0.0, multicast or 255.255.255.255",
            Self::EmptyOption => "empty comma-separated option",
            Self::UnknownOption => "unknown option (expected gw=<addr> or dns=<addr>)",
            Self::DuplicateGateway => "duplicate gw= option",
            Self::DuplicateDns => "duplicate dns= option",
        };
        f.write_str(msg)
    }
}

/// Parses a single `lumen.net=` value (`off`, `dhcp`, or
/// `<addr>/<prefix>[,gw=<addr>][,dns=<addr>]`).
pub fn parse_value(value: &str) -> Result<NetConfig, ConfigError> {
    match value {
        "" => return Err(ConfigError::Empty),
        "off" => return Ok(NetConfig::Off),
        "dhcp" => return Ok(NetConfig::Dhcp),
        _ => {}
    }

    let mut parts = value.split(',');
    let first = parts.next().ok_or(ConfigError::Empty)?;
    let addr = parse_cidr(first)?;
    let mut router = None;
    let mut dns = None;

    for part in parts {
        if part.is_empty() {
            return Err(ConfigError::EmptyOption);
        }
        let Some((key, val)) = part.split_once('=') else {
            return Err(ConfigError::UnknownOption);
        };
        match key {
            "gw" => {
                if router.is_some() {
                    return Err(ConfigError::DuplicateGateway);
                }
                let gw = parse_ipv4(val)?;
                validate_gateway(addr, gw)?;
                router = Some(gw);
            }
            "dns" => {
                if dns.is_some() {
                    return Err(ConfigError::DuplicateDns);
                }
                let server = parse_ipv4(val)?;
                if !is_usable_dns(server) {
                    return Err(ConfigError::UnusableDnsAddress);
                }
                dns = Some(server);
            }
            _ => return Err(ConfigError::UnknownOption),
        }
    }

    Ok(NetConfig::Static(StaticConfig { addr, router, dns }))
}

fn parse_cmdline_raw(line: &str) -> Result<(NetConfig, bool), (&str, ConfigError)> {
    match crate::cmdline::value_in(line, CMDLINE_KEY) {
        None => Ok((NetConfig::Dhcp, false)),
        Some(raw) => parse_value(raw).map(|cfg| (cfg, true)).map_err(|err| (raw, err)),
    }
}

/// Parses `lumen.net=` from an arbitrary kernel command line. Absent key
/// defaults to [`NetConfig::Dhcp`].
#[cfg(feature = "ktest")]
pub fn parse_cmdline(line: &str) -> Result<NetConfig, ConfigError> {
    parse_cmdline_raw(line).map(|(cfg, _)| cfg).map_err(|(_, err)| err)
}

/// Reads `lumen.net=` from the booted kernel command line once, returning the
/// policy and whether `lumen.net=` was explicitly specified and accepted.
/// Invalid values log one warning and fall back to [`NetConfig::Dhcp`] (not
/// marked explicit).
pub fn from_cmdline() -> (NetConfig, bool) {
    match parse_cmdline_raw(crate::cmdline::get()) {
        Ok(parsed) => parsed,
        Err((raw, err)) => {
            log::warn!(target: "net", "{CMDLINE_KEY}={raw}: {err}, ignored; using dhcp");
            (NetConfig::Dhcp, false)
        }
    }
}

fn parse_ipv4(s: &str) -> Result<Ipv4Address, ConfigError> {
    s.parse::<Ipv4Address>().map_err(|_| ConfigError::InvalidAddress)
}

fn parse_prefix(s: &str) -> Result<u8, ConfigError> {
    // Reject empty, leading `+`, or leading zeros like `08` or `024`.
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return Err(ConfigError::InvalidPrefix);
    }
    let prefix = s.parse::<u8>().map_err(|_| ConfigError::InvalidPrefix)?;
    if !(1..=32).contains(&prefix) {
        return Err(ConfigError::InvalidPrefix);
    }
    Ok(prefix)
}

fn parse_cidr(s: &str) -> Result<Ipv4Cidr, ConfigError> {
    let Some((addr_str, prefix_str)) = s.split_once('/') else {
        return Err(ConfigError::MissingPrefix);
    };
    let addr = parse_ipv4(addr_str)?;
    let prefix = parse_prefix(prefix_str)?;
    if !is_usable_unicast(addr) {
        return Err(ConfigError::UnusableHostAddress);
    }
    let cidr = Ipv4Cidr::new(addr, prefix);
    // RFC 3021 permits both endpoints of a /31 point-to-point link and /32 host
    // addresses; for all wider subnets, reject the network and broadcast addresses.
    if prefix < 31 {
        if addr == cidr.network().address() {
            return Err(ConfigError::NetworkAddress);
        }
        if cidr.broadcast() == Some(addr) {
            return Err(ConfigError::BroadcastAddress);
        }
    }
    Ok(cidr)
}

fn validate_gateway(subnet: Ipv4Cidr, gw: Ipv4Address) -> Result<(), ConfigError> {
    if !is_usable_unicast(gw) {
        return Err(ConfigError::UnusableGatewayAddress);
    }
    if gw == subnet.address() {
        return Err(ConfigError::GatewayEqualsHost);
    }
    if !subnet.contains_addr(&gw) {
        return Err(ConfigError::GatewayOffLink);
    }
    if subnet.prefix_len() < 31 && (gw == subnet.network().address() || subnet.broadcast() == Some(gw)) {
        return Err(ConfigError::UnusableGatewayAddress);
    }
    Ok(())
}

fn is_usable_unicast(addr: Ipv4Address) -> bool {
    !(addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() || addr.is_broadcast())
}

fn is_usable_dns(addr: Ipv4Address) -> bool {
    !(addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast())
}

impl EthState {
    /// Initial state for an attached DHCPv4 interface before any lease arrives.
    pub const fn dhcp() -> Self {
        Self::Dhcp { lease: None, config_warned: false }
    }

    /// Applies a `lumen_net::Lease` event returned by `Stack::poll_round`.
    ///
    /// Returns `Some(LeaseChange)` only when the effective lease state actually
    /// changes. In particular, smoltcp's initial `Deconfigured` event before
    /// any lease has been obtained is ignored, and an unchanged renewal does
    /// not emit a duplicate log line.
    pub fn apply_lease(&mut self, event: Lease) -> Option<LeaseChange> {
        let Self::Dhcp { lease: current, config_warned } = self else {
            return None;
        };
        *config_warned = false;
        match event {
            Lease::Configured { addr, router, dns, server } => {
                let next = DhcpLease { addr, router, dns: DnsServers::from_options(dns), server };
                if *current == Some(next) {
                    None
                } else {
                    *current = Some(next);
                    Some(LeaseChange::Configured(next))
                }
            }
            Lease::Deconfigured => {
                if current.take().is_some() {
                    Some(LeaseChange::Deconfigured)
                } else {
                    None
                }
            }
        }
    }

    /// Records a failed DHCP `configure_eth` attempt, returning `true` once per
    /// failure episode (reset once any lease applies).
    pub fn note_dhcp_config_error(&mut self) -> bool {
        if let Self::Dhcp { config_warned, .. } = self
            && !*config_warned
        {
            *config_warned = true;
            return true;
        }
        false
    }

    /// Formats the `net: eth0 ...` diagnostic line using the addresses and
    /// default IPv4 gateway actually installed in `Stack`, alongside the
    /// configured mode and lease metadata.
    pub fn format_status(
        &self,
        addrs: [Option<IpCidr>; 2],
        router: Option<Ipv4Address>,
        out: &mut impl fmt::Write,
    ) -> fmt::Result {
        match *self {
            Self::NoDevice => writeln!(out, "net: eth0 down (no device)"),
            Self::Off => writeln!(out, "net: eth0 down (off)"),
            Self::Dhcp { lease: None, .. } if addrs.iter().all(Option::is_none) && router.is_none() => {
                writeln!(out, "net: eth0 dhcp unconfigured")
            }
            Self::Dhcp { lease: None, .. } => {
                writeln!(out, "net: eth0 dhcp {} router {}", AddrList(addrs), OptAddr(router))
            }
            Self::Dhcp { lease: Some(lease), .. } => writeln!(
                out,
                "net: eth0 dhcp {} router {} dns {} server {}",
                AddrList(addrs),
                OptAddr(router),
                lease.dns,
                lease.server,
            ),
            Self::Static(cfg) => writeln!(
                out,
                "net: eth0 static {} router {} dns {}",
                AddrList(addrs),
                OptAddr(router),
                OptAddr(cfg.dns()),
            ),
        }
    }

    /// Logs initial non-DHCP `eth0` configuration after startup. Must be called
    /// without holding `NetStack::inner`.
    pub fn log_startup(&self) {
        match *self {
            Self::Off => log::info!(target: "net", "eth0 off"),
            Self::Static(cfg) => log::info!(target: "net", "eth0 static {cfg}"),
            Self::NoDevice | Self::Dhcp { .. } => {}
        }
    }
}

/// Logs once when an explicit `lumen.net=` configuration could not be applied
/// because no virtio-net device is present. Must be called outside
/// `NetStack::inner`.
pub fn log_no_device(cfg: NetConfig, explicit: bool) {
    match cfg {
        NetConfig::Static(static_cfg) => {
            log::warn!(target: "net", "eth0 static {static_cfg}: no virtio-net device, ignored");
        }
        NetConfig::Dhcp if explicit => {
            log::info!(target: "net", "eth0 dhcp: no virtio-net device, ignored");
        }
        NetConfig::Off | NetConfig::Dhcp => {}
    }
}

/// Logs a DHCPv4 lease change at `INFO` under target `"net"`. Must be called
/// outside `NetStack::inner`.
pub fn log_lease_change(change: LeaseChange) {
    log::info!(target: "net", "{change}");
}

/// Logs a DHCPv4 `configure_eth` failure once per failure episode at `WARN`
/// under target `"net"`. Must be called outside `NetStack::inner`.
pub fn log_dhcp_config_error(error: NetError) {
    log::warn!(target: "net", "eth0 dhcp: applying the lease failed ({error}); retrying every 1s");
}

struct OptAddr(Option<Ipv4Address>);
impl fmt::Display for OptAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(addr) => write!(f, "{addr}"),
            None => f.write_str("none"),
        }
    }
}

struct AddrList([Option<IpCidr>; 2]);
impl fmt::Display for AddrList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut wrote = false;
        for addr in self.0.into_iter().flatten() {
            if wrote {
                f.write_str(" ")?;
            }
            write!(f, "{addr}")?;
            wrote = true;
        }
        if !wrote {
            f.write_str("unconfigured")?;
        }
        Ok(())
    }
}

crate::ktest!(
    fn net_cmdline_parses_off_dhcp_and_static() {
        use crate::kassert_eq;

        // Absent key defaults to DHCP.
        kassert_eq!(parse_cmdline(""), Ok(NetConfig::Dhcp));
        kassert_eq!(parse_cmdline("lumen.qemu_exit lumen.log=debug"), Ok(NetConfig::Dhcp));

        // Explicit modes.
        kassert_eq!(parse_cmdline("lumen.net=off"), Ok(NetConfig::Off));
        kassert_eq!(parse_cmdline("lumen.qemu_exit lumen.net=dhcp lumen.log=info"), Ok(NetConfig::Dhcp));

        // Static forms: bare CIDR, gw only, dns only, both orders, /1, /31, /32, loopback DNS.
        kassert_eq!(
            parse_cmdline("lumen.net=10.0.2.20/24"),
            Ok(NetConfig::Static(StaticConfig {
                addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 20), 24),
                router: None,
                dns: None,
            }))
        );
        kassert_eq!(
            parse_cmdline("lumen.net=10.0.2.20/24,gw=10.0.2.2"),
            Ok(NetConfig::Static(StaticConfig {
                addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 20), 24),
                router: Some(Ipv4Address::new(10, 0, 2, 2)),
                dns: None,
            }))
        );
        kassert_eq!(
            parse_cmdline("lumen.net=10.0.2.20/24,dns=127.0.0.1"),
            Ok(NetConfig::Static(StaticConfig {
                addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 20), 24),
                router: None,
                dns: Some(Ipv4Address::new(127, 0, 0, 1)),
            }))
        );
        kassert_eq!(
            parse_cmdline("lumen.net=10.0.2.20/24,gw=10.0.2.2,dns=10.0.2.3"),
            Ok(NetConfig::Static(StaticConfig {
                addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 20), 24),
                router: Some(Ipv4Address::new(10, 0, 2, 2)),
                dns: Some(Ipv4Address::new(10, 0, 2, 3)),
            }))
        );
        kassert_eq!(
            parse_cmdline("lumen.net=192.168.1.5/24,dns=1.1.1.1,gw=192.168.1.1"),
            Ok(NetConfig::Static(StaticConfig {
                addr: Ipv4Cidr::new(Ipv4Address::new(192, 168, 1, 5), 24),
                router: Some(Ipv4Address::new(192, 168, 1, 1)),
                dns: Some(Ipv4Address::new(1, 1, 1, 1)),
            }))
        );
        // RFC 3021 /31 point-to-point endpoints and bare /32 host addresses are valid.
        kassert_eq!(
            parse_cmdline("lumen.net=10.0.2.0/31,gw=10.0.2.1"),
            Ok(NetConfig::Static(StaticConfig {
                addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 0), 31),
                router: Some(Ipv4Address::new(10, 0, 2, 1)),
                dns: None,
            }))
        );
        kassert_eq!(
            parse_cmdline("lumen.net=10.0.2.1/31"),
            Ok(NetConfig::Static(StaticConfig {
                addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 1), 31),
                router: None,
                dns: None,
            }))
        );
        kassert_eq!(
            parse_cmdline("lumen.net=192.168.1.5/32,dns=1.1.1.1"),
            Ok(NetConfig::Static(StaticConfig {
                addr: Ipv4Cidr::new(Ipv4Address::new(192, 168, 1, 5), 32),
                router: None,
                dns: Some(Ipv4Address::new(1, 1, 1, 1)),
            }))
        );
        kassert_eq!(
            parse_cmdline("lumen.net=10.0.0.1/1"),
            Ok(NetConfig::Static(StaticConfig {
                addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 1), 1),
                router: None,
                dns: None,
            }))
        );

        // Errors: empty, unknown words, malformed CIDRs, bad prefixes.
        kassert_eq!(parse_cmdline("lumen.net="), Err(ConfigError::Empty));
        kassert_eq!(parse_cmdline("lumen.net=auto"), Err(ConfigError::MissingPrefix));
        kassert_eq!(parse_cmdline("lumen.net=DHCP"), Err(ConfigError::MissingPrefix));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20"), Err(ConfigError::MissingPrefix));
        kassert_eq!(parse_cmdline("lumen.net=off,gw=10.0.2.2"), Err(ConfigError::MissingPrefix));
        kassert_eq!(parse_cmdline("lumen.net=dhcp,gw=10.0.2.2"), Err(ConfigError::MissingPrefix));

        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/0"), Err(ConfigError::InvalidPrefix));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/33"), Err(ConfigError::InvalidPrefix));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/"), Err(ConfigError::InvalidPrefix));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/+24"), Err(ConfigError::InvalidPrefix));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/024"), Err(ConfigError::InvalidPrefix));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24/8"), Err(ConfigError::InvalidPrefix));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/abc"), Err(ConfigError::InvalidPrefix));

        kassert_eq!(parse_cmdline("lumen.net=999.0.2.20/24"), Err(ConfigError::InvalidAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2/24"), Err(ConfigError::InvalidAddress));
        kassert_eq!(parse_cmdline("lumen.net=010.0.2.20/24"), Err(ConfigError::InvalidAddress));
        kassert_eq!(parse_cmdline("lumen.net=::1/128"), Err(ConfigError::InvalidAddress));

        // Unusable host addresses, plus subnet network/broadcast for prefix < 31.
        kassert_eq!(parse_cmdline("lumen.net=0.0.0.0/24"), Err(ConfigError::UnusableHostAddress));
        kassert_eq!(parse_cmdline("lumen.net=127.0.0.1/8"), Err(ConfigError::UnusableHostAddress));
        kassert_eq!(parse_cmdline("lumen.net=224.0.0.1/24"), Err(ConfigError::UnusableHostAddress));
        kassert_eq!(parse_cmdline("lumen.net=255.255.255.255/32"), Err(ConfigError::UnusableHostAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.0/24"), Err(ConfigError::NetworkAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.255/24"), Err(ConfigError::BroadcastAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.0/30"), Err(ConfigError::NetworkAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.3/30"), Err(ConfigError::BroadcastAddress));

        // Unusable, self, off-link, and subnet network/broadcast gateways.
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,gw=0.0.0.0"), Err(ConfigError::UnusableGatewayAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,gw=127.0.0.1"), Err(ConfigError::UnusableGatewayAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,gw=224.0.0.1"), Err(ConfigError::UnusableGatewayAddress));
        kassert_eq!(
            parse_cmdline("lumen.net=10.0.2.20/24,gw=255.255.255.255"),
            Err(ConfigError::UnusableGatewayAddress)
        );
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,gw=10.0.2.0"), Err(ConfigError::UnusableGatewayAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,gw=10.0.2.255"), Err(ConfigError::UnusableGatewayAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,gw=10.0.2.20"), Err(ConfigError::GatewayEqualsHost));
        kassert_eq!(parse_cmdline("lumen.net=192.168.1.5/32,gw=192.168.1.5"), Err(ConfigError::GatewayEqualsHost));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,gw=10.0.3.1"), Err(ConfigError::GatewayOffLink));
        kassert_eq!(
            parse_cmdline("lumen.net=192.168.1.5/32,dns=1.1.1.1,gw=192.168.1.1"),
            Err(ConfigError::GatewayOffLink)
        );
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,gw=bad"), Err(ConfigError::InvalidAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,gw="), Err(ConfigError::InvalidAddress));

        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,dns=0.0.0.0"), Err(ConfigError::UnusableDnsAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,dns=224.0.0.1"), Err(ConfigError::UnusableDnsAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,dns=255.255.255.255"), Err(ConfigError::UnusableDnsAddress));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,dns=bad"), Err(ConfigError::InvalidAddress));

        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,"), Err(ConfigError::EmptyOption));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,,gw=10.0.2.2"), Err(ConfigError::EmptyOption));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,gw"), Err(ConfigError::UnknownOption));
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,mtu=1500"), Err(ConfigError::UnknownOption));
        kassert_eq!(
            parse_cmdline("lumen.net=10.0.2.20/24,gw=10.0.2.2,gw=10.0.2.3"),
            Err(ConfigError::DuplicateGateway)
        );
        kassert_eq!(parse_cmdline("lumen.net=10.0.2.20/24,dns=10.0.2.3,dns=1.1.1.1"), Err(ConfigError::DuplicateDns));
        Ok(())
    }
);

crate::ktest!(
    fn lease_transitions_track_and_clear_configuration() {
        use crate::kassert_eq;
        use alloc::format;
        use alloc::string::String;

        let mut state = EthState::dhcp();
        // Initial Deconfigured from a fresh smoltcp dhcpv4 socket is not a change.
        kassert_eq!(state.apply_lease(Lease::Deconfigured), None);
        // Configure-failure warnings fire once per episode and reset when a lease applies.
        kassert_eq!(state.note_dhcp_config_error(), true);
        kassert_eq!(state.note_dhcp_config_error(), false);

        let lease_cidr = Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 15), 24);
        let gw = Ipv4Address::new(10, 0, 2, 2);
        let dns1 = Ipv4Address::new(10, 0, 2, 3);
        let slirp = Lease::Configured { addr: lease_cidr, router: Some(gw), dns: [Some(dns1), None, None], server: gw };
        let change = state.apply_lease(slirp).ok_or("expected initial lease change")?;
        match change {
            LeaseChange::Configured(lease) => {
                kassert_eq!(lease.addr(), lease_cidr);
                kassert_eq!(lease.router(), Some(gw));
                kassert_eq!(lease.dns(), &[dns1]);
                kassert_eq!(lease.server(), gw);
            }
            LeaseChange::Deconfigured => return Err("unexpected deconfigured"),
        }
        kassert_eq!(format!("{change}"), "eth0 dhcp 10.0.2.15/24 router 10.0.2.2 dns 10.0.2.3");

        // format_status reflects the stack's applied address and gateway, not only EthState.
        let mut status = String::new();
        state.format_status([Some(IpCidr::Ipv4(lease_cidr)), None], Some(gw), &mut status).map_err(|_| "format")?;
        kassert_eq!(status, "net: eth0 dhcp 10.0.2.15/24 router 10.0.2.2 dns 10.0.2.3 server 10.0.2.2\n");

        status.clear();
        state.format_status([None, None], None, &mut status).map_err(|_| "format")?;
        kassert_eq!(status, "net: eth0 dhcp unconfigured router none dns 10.0.2.3 server 10.0.2.2\n");

        // Identical renewal produces no duplicate change.
        kassert_eq!(state.apply_lease(slirp), None);

        // Updated lease with two DNS servers (including a gap in the input array) and no router.
        let updated = Lease::Configured {
            addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 16), 24),
            router: None,
            dns: [Some(dns1), None, Some(Ipv4Address::new(1, 1, 1, 1))],
            server: gw,
        };
        let change = state.apply_lease(updated).ok_or("expected updated lease change")?;
        kassert_eq!(format!("{change}"), "eth0 dhcp 10.0.2.16/24 router none dns 10.0.2.3,1.1.1.1");

        // Lost lease clears stored configuration and logs deconfigured once.
        kassert_eq!(state.apply_lease(Lease::Deconfigured), Some(LeaseChange::Deconfigured));
        kassert_eq!(state, EthState::dhcp());
        kassert_eq!(state.apply_lease(Lease::Deconfigured), None);
        kassert_eq!(state.note_dhcp_config_error(), true);
        kassert_eq!(state.note_dhcp_config_error(), false);
        kassert_eq!(format!("{}", LeaseChange::Deconfigured), "eth0 dhcp deconfigured");

        status.clear();
        state.format_status([None, None], None, &mut status).map_err(|_| "format")?;
        kassert_eq!(status, "net: eth0 dhcp unconfigured\n");

        // Static and off states format from applied stack state and ignore lease events.
        let NetConfig::Static(static_cfg) =
            parse_cmdline("lumen.net=10.0.2.20/24,gw=10.0.2.2").map_err(|_| "parse static")?
        else {
            return Err("expected static");
        };
        let mut static_state = EthState::Static(static_cfg);
        kassert_eq!(static_state.apply_lease(slirp), None);
        status.clear();
        static_state
            .format_status([Some(IpCidr::Ipv4(static_cfg.addr())), None], static_cfg.router(), &mut status)
            .map_err(|_| "format")?;
        kassert_eq!(status, "net: eth0 static 10.0.2.20/24 router 10.0.2.2 dns none\n");

        status.clear();
        EthState::Off.format_status([None, None], None, &mut status).map_err(|_| "format")?;
        kassert_eq!(status, "net: eth0 down (off)\n");

        status.clear();
        EthState::NoDevice.format_status([None, None], None, &mut status).map_err(|_| "format")?;
        kassert_eq!(status, "net: eth0 down (no device)\n");
        Ok(())
    }
);
