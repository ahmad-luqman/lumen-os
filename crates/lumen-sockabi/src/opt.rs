//! Socket option value decoding (`setsockopt`) and reply formatting (`getsockopt`).
//!
//! Follows Linux v6.12:
//! - `net/core/sock.c` (`sk_setsockopt`, `sk_getsockopt`, `sock_set_timeout`,
//!   `sock_get_timeout`):
//!   - `optlen < 4` returns `EINVAL` before get-only or unknown options return
//!     `ENOPROTOOPT`, except for string options (`SO_BINDTODEVICE`,
//!     `TCP_CONGESTION`, `TCP_ULP`, `TCP_FASTOPEN_KEY`), which return
//!     `ENOPROTOOPT` at any length.
//!   - Get-only options (`SO_TYPE`, `SO_ERROR`, `SO_PEERCRED`, `SO_SNDLOWAT`,
//!     `SO_ACCEPTCONN`, `SO_PROTOCOL`, `SO_DOMAIN`) return `ENOPROTOOPT` from
//!     [`decode_opt`].
//!   - `sock_set_timeout`: `tv_usec` outside `0..1_000_000` is `EDOM`;
//!     `tv_sec < 0` is a 0 timeout ([`Timeout::Immediate`], causing blocking
//!     calls to return `EAGAIN` at once); `{0, 0}` and `tv_sec >= MAX_TIMEOUT_SECS`
//!     are [`Timeout::Infinite`]. Microseconds round up (`DIV_ROUND_UP`) when
//!     converting to timer ticks or back to `Timeval`.
//!   - `sock_get_timeout`: both [`Timeout::Infinite`] and [`Timeout::Immediate`]
//!     encode back as `{0, 0}`.
//! - `net/ipv4/tcp.c` (`do_tcp_setsockopt`, `do_tcp_getsockopt`):
//!   - `optlen < 4` returns `EINVAL` on set before unknown options return
//!     `ENOPROTOOPT` (string options skipped as above).
//!   - In Linux v6.12, `do_tcp_getsockopt` rejects negative `optlen` with
//!     `EINVAL` before `min_t`, so [`check_optlen`] applies to `SOL_SOCKET`,
//!     `IPPROTO_IP`, and `IPPROTO_TCP`.
//! - `net/ipv4/ip_sockglue.c` (`do_ip_setsockopt`, `do_ip_getsockopt`):
//!   - `IP_TOS`, `IP_TTL`, and `IP_RECVERR` ([`OptKind::IntOrByte`]) accept
//!     `optlen` 1..3 as an unsigned byte and `>= 4` as a little-endian `i32` on
//!     set; `optlen == 0` decodes as `0` for `IP_TOS`/`IP_RECVERR` and returns
//!     `EINVAL` for `IP_TTL` (`if (optlen < 1)`).
//!   - On get, [`write_opt`] (when given [`OptVal::IntOrByte`]) and
//!     [`write_opt_for`] write 1 byte (`written_len = 1`) when `0 < optlen < 4`
//!     and `0 <= val <= 255`.
//! - **Caller duties:** the socket type decides which level handler runs before
//!   decoding here (for example, `IPPROTO_TCP` on a UDP socket is `ENOPROTOOPT`,
//!   any non-`SOL_SOCKET` level on an `AF_UNIX` socket is `EOPNOTSUPP`, and
//!   `SOL_UDP` options apply their own length check).

use core::time::Duration;

use crate::Errno;
use crate::abi::{
    ICMP6_FILTER_LEN, ICMPV6_FILTER, IP_RECVERR, IP_TOS, IP_TTL, IPPROTO_ICMPV6, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP,
    IPV6_CHECKSUM, IPV6_RECVERR, IPV6_RECVHOPLIMIT, IPV6_UNICAST_HOPS, IPV6_V6ONLY, LINGER_LEN, SO_ACCEPTCONN,
    SO_BINDTODEVICE, SO_BROADCAST, SO_DEBUG, SO_DOMAIN, SO_DONTROUTE, SO_ERROR, SO_KEEPALIVE, SO_LINGER, SO_NO_CHECK,
    SO_OOBINLINE, SO_PASSCRED, SO_PEERCRED, SO_PROTOCOL, SO_RCVBUF, SO_RCVBUFFORCE, SO_RCVLOWAT, SO_RCVTIMEO_NEW,
    SO_RCVTIMEO_OLD, SO_REUSEADDR, SO_REUSEPORT, SO_SNDBUF, SO_SNDBUFFORCE, SO_SNDLOWAT, SO_SNDTIMEO_NEW,
    SO_SNDTIMEO_OLD, SO_TYPE, SOL_RAW, SOL_SOCKET, TCP_CONGESTION, TCP_CORK, TCP_FASTOPEN_KEY, TCP_KEEPCNT,
    TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_LINGER2, TCP_MAXSEG, TCP_NODELAY, TCP_QUICKACK, TCP_ULP, TCP_USER_TIMEOUT,
    TCP_WINDOW_CLAMP, TIMEVAL_LEN, UCRED_LEN,
};
use crate::cmsg::Ucred;

const fn max_usize(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

/// Largest encoded option value produced by [`write_opt`].
pub const MAX_OPT_LEN: usize = max_usize(
    max_usize(OptKind::Int.size(), OptKind::IntOrByte.size()),
    max_usize(
        max_usize(OptKind::Linger.size(), OptKind::Timeval.size()),
        max_usize(OptKind::Ucred.size(), OptKind::Icmp6Filter.size()),
    ),
);

const _: () = {
    assert!(MAX_OPT_LEN >= OptKind::Int.size());
    assert!(MAX_OPT_LEN >= OptKind::IntOrByte.size());
    assert!(MAX_OPT_LEN >= OptKind::Linger.size());
    assert!(MAX_OPT_LEN >= OptKind::Timeval.size());
    assert!(MAX_OPT_LEN >= OptKind::Ucred.size());
    assert!(MAX_OPT_LEN >= OptKind::Icmp6Filter.size());
};

/// Microseconds per second for `Timeval` validation (`USEC_PER_SEC`).
const USEC_PER_SEC: i64 = 1_000_000;

/// Tick frequency (Hz) assumed for [`MAX_TIMEOUT_SECS`], matching Lumen's 1 ms
/// scheduler tick (`HZ = 1000`).
pub const TIMEOUT_HZ: i64 = 1_000;

/// Microseconds per scheduler tick, derived from [`TIMEOUT_HZ`].
const TICK_USECS: u64 = (USEC_PER_SEC as u64) / (TIMEOUT_HZ as u64);

/// Nanoseconds per scheduler tick, derived from [`TIMEOUT_HZ`].
const TICK_NANOS: u64 = TICK_USECS * 1_000;

const _: () = {
    assert!(TIMEOUT_HZ > 0);
    assert!((USEC_PER_SEC as u64).is_multiple_of(TIMEOUT_HZ as u64));
};

/// Upper bound on finite `tv_sec` (`i64::MAX / TIMEOUT_HZ - 1`, matching Linux
/// `net/core/sock.c` `sock_set_timeout`'s `MAX_SCHEDULE_TIMEOUT / HZ - 1` at
/// `HZ = 1000`).
///
/// Any `tv_sec >= MAX_TIMEOUT_SECS` saturates to [`Timeout::Infinite`] so
/// callers converting `Duration` to ticks at [`TIMEOUT_HZ`] (rounding
/// microseconds up with `DIV_ROUND_UP`) cannot overflow `i64`. Callers using a
/// higher `HZ` must cap further before multiplying.
pub const MAX_TIMEOUT_SECS: i64 = i64::MAX / TIMEOUT_HZ - 1;

/// `SO_LINGER` value (`struct linger`, 8 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Linger {
    pub onoff: i32,
    pub linger: i32,
}

impl Linger {
    /// Decode an 8-byte little-endian `struct linger`.
    pub const fn from_bytes(bytes: &[u8; LINGER_LEN]) -> Self {
        Self {
            onoff: i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            linger: i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }

    /// Encode into an 8-byte little-endian `struct linger`.
    pub fn to_bytes(&self) -> [u8; LINGER_LEN] {
        let mut out = [0u8; LINGER_LEN];
        out[0..4].copy_from_slice(&self.onoff.to_le_bytes());
        out[4..8].copy_from_slice(&self.linger.to_le_bytes());
        out
    }
}

/// Stored `SO_LINGER` state (`SOCK_LINGER` flag and `sk_lingertime` seconds,
/// Linux v6.12 `net/core/sock.c` `sk_setsockopt`/`sk_getsockopt`).
///
/// Setting `onoff == 0` clears only the enabled flag and preserves previously
/// stored seconds (`(1, 5)` followed by `(0, 9)` reads back `(0, 5)`). A
/// negative `l_linger` when enabled clamps to `i32::MAX` seconds (graceful
/// close; deviation from Linux's HZ-dependent `sk_lingertime / HZ` signed
/// `int` truncation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LingerState {
    on: bool,
    secs: i32,
}

impl LingerState {
    /// Update state from a decoded wire [`Linger`].
    pub const fn apply(&mut self, wire: Linger) {
        if wire.onoff == 0 {
            self.on = false;
        } else {
            self.on = true;
            self.secs = if wire.linger < 0 { i32::MAX } else { wire.linger };
        }
    }

    /// Format stored state back to wire [`Linger`] for `getsockopt`.
    pub const fn to_linger(self) -> Linger {
        Linger { onoff: self.on as i32, linger: self.secs }
    }

    /// Active linger duration in seconds when enabled, or `None` when disabled.
    pub const fn active_secs(self) -> Option<u64> {
        if self.on { Some(self.secs as u64) } else { None }
    }

    /// Active linger duration in seconds for a decoded wire [`Linger`] without
    /// mutating stored state (useful before committing transport-layer updates).
    pub const fn active_secs_for(wire: Linger) -> Option<u64> {
        if wire.onoff == 0 { None } else { Some(if wire.linger < 0 { i32::MAX as u64 } else { wire.linger as u64 }) }
    }
}

/// Normalize a `SO_RCVLOWAT` integer per Linux v6.12 `net/core/sock.c`
/// (`sk_setsockopt`): negative clamps to `i32::MAX`, `0` becomes `1`.
pub const fn normalize_rcvlowat(value: i32) -> i32 {
    if value < 0 {
        i32::MAX
    } else if value == 0 {
        1
    } else {
        value
    }
}

/// Normalize a TCP `SO_RCVLOWAT` integer per Linux v6.12 `net/core/sock.c`
/// (`sk_setsockopt`) and `net/ipv4/tcp.c` (`tcp_set_rcvlowat`): applies
/// [`normalize_rcvlowat`], caps at `rcvbuf_or_rmem_max >> 1`, and clamps
/// `<= 0` to `1`.
pub const fn normalize_tcp_rcvlowat(value: i32, rcvbuf_or_rmem_max: i32) -> i32 {
    let v = normalize_rcvlowat(value);
    let cap = rcvbuf_or_rmem_max >> 1;
    let capped = if v > cap { cap } else { v };
    if capped <= 0 { 1 } else { capped }
}

/// Default `TCP_LINGER2` / `tcp_fin_timeout` in seconds (`TCP_FIN_TIMEOUT / HZ`,
/// Linux v6.12 `include/net/tcp.h`).
pub const TCP_FIN_TIMEOUT_DEFAULT: i32 = 60;

/// Maximum `TCP_LINGER2` in seconds (`TCP_FIN_TIMEOUT_MAX / HZ`, Linux v6.12
/// `include/net/tcp.h`).
pub const TCP_FIN_TIMEOUT_MAX: i32 = 120;

/// Minimum non-zero `TCP_WINDOW_CLAMP` in bytes (`SOCK_MIN_RCVBUF / 2 = 2304 / 2`,
/// Linux v6.12 `include/net/sock.h`: `SOCK_MIN_RCVBUF = TCP_SKB_MIN_TRUESIZE = 2304`).
pub const TCP_WINDOW_CLAMP_MIN: u32 = 1152;

/// Normalize a `TCP_LINGER2` integer per Linux v6.12 `net/ipv4/tcp.c`
/// (`do_tcp_setsockopt`): `< 0` stores `-1`, `0` resets to the default
/// (`TCP_FIN_TIMEOUT_DEFAULT`), and values above `TCP_FIN_TIMEOUT_MAX` clamp
/// to `TCP_FIN_TIMEOUT_MAX`.
pub const fn normalize_tcp_linger2(value: i32) -> i32 {
    if value < 0 {
        -1
    } else if value > TCP_FIN_TIMEOUT_MAX {
        TCP_FIN_TIMEOUT_MAX
    } else {
        value
    }
}

/// Format stored `TCP_LINGER2` seconds per Linux v6.12 `net/ipv4/tcp.c`
/// (`do_tcp_getsockopt`): `0` reports `TCP_FIN_TIMEOUT_DEFAULT` (60 s),
/// other normalized values (`-1` or positive) report as-is.
pub const fn report_tcp_linger2(stored: i32) -> i32 {
    if stored == 0 { TCP_FIN_TIMEOUT_DEFAULT } else { stored }
}

/// Validate and normalize a `TCP_WINDOW_CLAMP` integer per Linux v6.12
/// `net/ipv4/tcp.c` (`tcp_set_window_clamp`): `0` is allowed only when
/// `sk_state == TCP_CLOSE` (otherwise `EINVAL`); non-zero values are
/// interpreted as `u32` and clamped up to [`TCP_WINDOW_CLAMP_MIN`].
/// Linux compares `val < SOCK_MIN_RCVBUF / 2` against a `size_t`, so a
/// negative value is never raised to the minimum: it is stored as `u32`
/// (`u32::MAX` for -1). `SOCK_MIN_RCVBUF = TCP_SKB_MIN_TRUESIZE = 2304`
/// is defined in `include/net/sock.h`.
pub const fn normalize_tcp_window_clamp(value: i32, is_closed: bool) -> Result<u32, Errno> {
    let raw = value as u32;
    if raw == 0 {
        if is_closed { Ok(0) } else { Err(Errno::EINVAL) }
    } else if raw < TCP_WINDOW_CLAMP_MIN {
        Ok(TCP_WINDOW_CLAMP_MIN)
    } else {
        Ok(raw)
    }
}

/// Stored echoed-only `SOL_SOCKET` options shared by inet and `AF_UNIX`
/// sockets (`SO_DEBUG`, `SO_DONTROUTE`, `SO_OOBINLINE`, `SO_NO_CHECK`,
/// `SO_RCVLOWAT`; `SO_SNDLOWAT` is get-only and always reads `1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EchoedSockOpts {
    debug: bool,
    dont_route: bool,
    oob_inline: bool,
    no_check: bool,
    rcvlowat: i32,
}

impl Default for EchoedSockOpts {
    fn default() -> Self {
        Self { debug: false, dont_route: false, oob_inline: false, no_check: false, rcvlowat: 1 }
    }
}

impl EchoedSockOpts {
    pub const fn debug(&self) -> bool {
        self.debug
    }

    pub const fn dont_route(&self) -> bool {
        self.dont_route
    }

    pub const fn oob_inline(&self) -> bool {
        self.oob_inline
    }

    pub const fn no_check(&self) -> bool {
        self.no_check
    }

    pub const fn rcvlowat(&self) -> i32 {
        self.rcvlowat
    }

    /// Apply one of `SO_DEBUG`, `SO_DONTROUTE`, `SO_OOBINLINE`, `SO_NO_CHECK`,
    /// or `SO_RCVLOWAT`; returns `None` for any other option.
    ///
    /// Pass `rcvlowat_cap_base = Some(sk_rcvbuf_or_rmem_max)` on TCP sockets so
    /// `SO_RCVLOWAT` applies `tcp_set_rcvlowat`'s `>> 1` cap and can never
    /// bypass it, or `None` on non-TCP sockets (UDP, ICMP, `AF_UNIX`).
    /// After a forced `SO_RCVBUFFORCE` set, `sk_rcvbuf >> 1` can exceed the
    /// real per-socket buffer allocation.
    pub fn set(&mut self, opt: SockOpt, val: &OptVal, rcvlowat_cap_base: Option<i32>) -> Option<Result<(), Errno>> {
        let int = || val.as_int().ok_or(Errno::EINVAL);
        match opt {
            SockOpt::Debug => Some(int().map(|v| self.debug = v != 0)),
            SockOpt::DontRoute => Some(int().map(|v| self.dont_route = v != 0)),
            SockOpt::OobInline => Some(int().map(|v| self.oob_inline = v != 0)),
            SockOpt::NoCheck => Some(int().map(|v| self.no_check = v != 0)),
            SockOpt::RcvLowat => Some(int().map(|v| {
                self.rcvlowat = match rcvlowat_cap_base {
                    Some(base) => normalize_tcp_rcvlowat(v, base),
                    None => normalize_rcvlowat(v),
                };
            })),
            _ => None,
        }
    }

    /// Read one of `SO_DEBUG`, `SO_DONTROUTE`, `SO_OOBINLINE`, `SO_NO_CHECK`,
    /// `SO_RCVLOWAT`, or `SO_SNDLOWAT` (`1`); returns `None` for any other option.
    pub const fn get(&self, opt: SockOpt) -> Option<OptVal> {
        Some(match opt {
            SockOpt::Debug => OptVal::Int(self.debug as i32),
            SockOpt::DontRoute => OptVal::Int(self.dont_route as i32),
            SockOpt::OobInline => OptVal::Int(self.oob_inline as i32),
            SockOpt::NoCheck => OptVal::Int(self.no_check as i32),
            SockOpt::RcvLowat => OptVal::Int(self.rcvlowat),
            SockOpt::SndLowat => OptVal::Int(1),
            _ => return None,
        })
    }
}

/// Positive finite timeout duration guaranteed to be a nonzero whole multiple
/// of one scheduler tick (`1 / TIMEOUT_HZ`, 1 ms).
///
/// The inner `Duration` is private so unquantized durations cannot be
/// constructed into [`Timeout::Duration`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuantizedDuration(Duration);

impl QuantizedDuration {
    /// Quantize a positive duration up to whole ticks derived from
    /// [`TIMEOUT_HZ`] (`DIV_ROUND_UP`); returns `None` if `d` is zero.
    pub const fn from_duration_ceil(d: Duration) -> Option<Self> {
        if d.is_zero() {
            return None;
        }
        let ticks = (d.subsec_nanos() as u64).div_ceil(TICK_NANOS);
        let (secs, sub_ns) = if ticks >= TIMEOUT_HZ as u64 {
            (d.as_secs().saturating_add(1), 0)
        } else {
            (d.as_secs(), (ticks * TICK_NANOS) as u32)
        };
        Some(Self(Duration::new(secs, sub_ns)))
    }

    /// Underlying quantized `Duration`.
    pub const fn as_duration(self) -> Duration {
        self.0
    }

    /// Total duration in nanoseconds (always a positive multiple of one tick).
    pub const fn as_nanos(self) -> u128 {
        self.0.as_nanos()
    }
}

/// Socket timeout semantics decoded from a [`Timeval`]
/// (`net/core/sock.c` `sock_set_timeout` / `sock_get_timeout`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timeout {
    /// `{ tv_sec: 0, tv_usec: 0 }` or `tv_sec >= MAX_TIMEOUT_SECS`: infinite
    /// timeout (`MAX_SCHEDULE_TIMEOUT`).
    Infinite,
    /// `tv_sec < 0` (with valid `tv_usec`): zero timeout (`*timeo_p = 0`;
    /// blocking operations return `EAGAIN` immediately).
    Immediate,
    /// Positive finite timeout duration (`0 < tv_sec < MAX_TIMEOUT_SECS` or
    /// `tv_sec == 0 && tv_usec > 0`), guaranteed quantized to whole ticks
    /// derived from [`TIMEOUT_HZ`].
    Duration(QuantizedDuration),
}

impl Timeout {
    /// Construct a quantized positive finite timeout (`Duration::ZERO` yields
    /// [`Self::Infinite`]).
    pub const fn from_duration(d: Duration) -> Self {
        match QuantizedDuration::from_duration_ceil(d) {
            Some(q) => Self::Duration(q),
            None => Self::Infinite,
        }
    }

    /// Encode back to a `struct timeval` for `getsockopt` (`net/core/sock.c`
    /// `sock_get_timeout`).
    ///
    /// Both [`Self::Infinite`] and [`Self::Immediate`] produce `{0, 0}`.
    /// [`Self::Duration`] is already quantized to whole ticks (whole
    /// microseconds).
    pub const fn to_timeval(self) -> Timeval {
        match self {
            Self::Infinite | Self::Immediate => Timeval { tv_sec: 0, tv_usec: 0 },
            Self::Duration(q) => {
                let d = q.as_duration();
                let secs = d.as_secs();
                let tv_sec = if secs > i64::MAX as u64 { i64::MAX } else { secs as i64 };
                Timeval { tv_sec, tv_usec: d.subsec_micros() as i64 }
            }
        }
    }
}

/// `SO_RCVTIMEO` / `SO_SNDTIMEO` value (`struct timeval`, 16 bytes on x86-64).
///
/// On x86-64, `SO_RCVTIMEO_OLD`/`SO_RCVTIMEO_NEW` and
/// `SO_SNDTIMEO_OLD`/`SO_SNDTIMEO_NEW` share this identical 16-byte layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

impl Timeval {
    /// Decode a 16-byte little-endian `struct timeval` without range checks.
    pub const fn from_bytes(bytes: &[u8; TIMEVAL_LEN]) -> Self {
        Self {
            tv_sec: i64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            tv_usec: i64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
            ]),
        }
    }

    /// Encode into a 16-byte little-endian `struct timeval`.
    pub fn to_bytes(&self) -> [u8; TIMEVAL_LEN] {
        let mut out = [0u8; TIMEVAL_LEN];
        out[0..8].copy_from_slice(&self.tv_sec.to_le_bytes());
        out[8..16].copy_from_slice(&self.tv_usec.to_le_bytes());
        out
    }

    /// Interpret this `timeval` per Linux v6.12 `net/core/sock.c`
    /// (`sock_set_timeout`):
    ///
    /// - `tv_usec < 0 || tv_usec >= 1_000_000` -> `Err(Errno::EDOM)`;
    /// - `tv_sec < 0` -> `Ok(Timeout::Immediate)` (timeout 0, `EAGAIN` at once);
    /// - `(tv_sec == 0 && tv_usec == 0) || tv_sec >= MAX_TIMEOUT_SECS` ->
    ///   `Ok(Timeout::Infinite)`;
    /// - otherwise -> `Ok(Timeout::Duration(..))` quantized up to whole ticks
    ///   derived from [`TIMEOUT_HZ`] (`DIV_ROUND_UP(tv_usec, USEC_PER_SEC / HZ)`),
    ///   so `{0, 1}` stores 1 ms and reads back `{0, 1000}` via `to_timeval`.
    pub fn to_timeout(self) -> Result<Timeout, Errno> {
        if self.tv_usec < 0 || self.tv_usec >= USEC_PER_SEC {
            return Err(Errno::EDOM);
        }
        if self.tv_sec < 0 {
            Ok(Timeout::Immediate)
        } else if (self.tv_sec == 0 && self.tv_usec == 0) || self.tv_sec >= MAX_TIMEOUT_SECS {
            Ok(Timeout::Infinite)
        } else {
            let rounded_usec = (self.tv_usec as u64).div_ceil(TICK_USECS) * TICK_USECS;
            let (secs, usec) = if rounded_usec >= USEC_PER_SEC as u64 {
                ((self.tv_sec as u64) + 1, 0)
            } else {
                (self.tv_sec as u64, rounded_usec as u32)
            };
            Ok(Timeout::Duration(QuantizedDuration(Duration::new(secs, usec * 1_000))))
        }
    }
}

/// Validated `ICMPV6_FILTER` prefix update, constructed only by
/// [`OptVal::decode`].
///
/// The private `len` invariant guarantees `0..=ICMP6_FILTER_LEN`, so applying
/// this update never panics or overwrites past the 256-bit filter mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icmp6FilterUpdate {
    bytes: [u8; ICMP6_FILTER_LEN],
    len: usize,
}

impl Icmp6FilterUpdate {
    fn from_slice(src: &[u8]) -> Self {
        let len = src.len().min(ICMP6_FILTER_LEN);
        let mut bytes = [0u8; ICMP6_FILTER_LEN];
        bytes[..len].copy_from_slice(&src[..len]);
        Self { bytes, len }
    }

    /// Leading prefix bytes (`0..=ICMP6_FILTER_LEN`) supplied to `setsockopt`.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Number of supplied prefix bytes (`0..=ICMP6_FILTER_LEN`).
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether zero bytes were supplied (leaves an existing filter unchanged).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Overwrite the leading `self.len()` bytes of `filter` in place.
    pub fn apply_to(&self, filter: &mut [u8; ICMP6_FILTER_LEN]) {
        filter[..self.len].copy_from_slice(&self.bytes[..self.len]);
    }
}

/// Wire value shape expected by a socket option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OptKind {
    /// 4-byte little-endian `i32` (`optlen < 4` -> `EINVAL`).
    Int,
    /// `IPPROTO_IP` int-or-byte option (`do_ip_setsockopt`/`do_ip_getsockopt`):
    /// `optlen >= 4` is an `i32`, `1..=3` is an unsigned byte, `0` is `0`
    /// (`IP_TTL` additionally rejects `optlen == 0` with `EINVAL` in [`decode_opt`]).
    IntOrByte,
    Linger,
    Timeval,
    Ucred,
    /// Up to `ICMP6_FILTER_LEN` (32) bytes; a short set replaces only the supplied prefix.
    Icmp6Filter,
}

impl OptKind {
    /// Canonical full output byte length.
    pub const fn size(self) -> usize {
        match self {
            Self::Int | Self::IntOrByte => 4,
            Self::Linger => LINGER_LEN,
            Self::Timeval => TIMEVAL_LEN,
            Self::Ucred => UCRED_LEN,
            Self::Icmp6Filter => ICMP6_FILTER_LEN,
        }
    }
}

/// Decoded socket option value shared by `setsockopt` and `getsockopt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptVal {
    /// Set and get: 32-bit signed integer (`SOL_SOCKET`, `IPPROTO_TCP`, `IPPROTO_IPV6`, `SOL_RAW`).
    Int(i32),
    /// Set and get: `IPPROTO_IP` int-or-byte value, retaining the 1-byte
    /// `do_ip_getsockopt` rule when passed to [`write_opt`].
    IntOrByte(i32),
    /// Set and get: `SO_LINGER` (`struct linger`).
    Linger(Linger),
    /// Set and get: `SO_RCVTIMEO` / `SO_SNDTIMEO` (`struct timeval` decoded as [`Timeout`]).
    Timeout(Timeout),
    /// Get only (and decoded wire value): `SO_PEERCRED` (`struct ucred`).
    Ucred(Ucred),
    /// Set only: `setsockopt(IPPROTO_ICMPV6, ICMPV6_FILTER)` prefix update.
    Icmp6FilterUpdate(Icmp6FilterUpdate),
    /// Get only: full 32-byte `getsockopt(IPPROTO_ICMPV6, ICMPV6_FILTER)` mask.
    Icmp6Filter([u8; ICMP6_FILTER_LEN]),
}

impl OptVal {
    /// Decode a 32-bit signed integer option (`optlen < 4` -> `EINVAL`).
    ///
    /// Matches Linux `net/core/sock.c` `sk_setsockopt` and `net/ipv4/tcp.c`
    /// `do_tcp_setsockopt`: trailing bytes beyond 4 are accepted and ignored.
    pub fn int(bytes: &[u8]) -> Result<i32, Errno> {
        let &arr = bytes.first_chunk::<4>().ok_or(Errno::EINVAL)?;
        Ok(i32::from_le_bytes(arr))
    }

    /// Decode an `IPPROTO_IP` int-or-byte option (`net/ipv4/ip_sockglue.c`
    /// `do_ip_setsockopt`): `>= 4` bytes as little-endian `i32`, `1..=3` bytes
    /// as an unsigned byte (`bytes[0] as i32`), and `0` bytes as `0`.
    pub fn int_or_byte(bytes: &[u8]) -> i32 {
        if let Some(&arr) = bytes.first_chunk::<4>() {
            i32::from_le_bytes(arr)
        } else if let Some(&b) = bytes.first() {
            i32::from(b)
        } else {
            0
        }
    }

    /// Decode a `struct linger` option (`optlen < 8` -> `EINVAL`).
    pub fn linger(bytes: &[u8]) -> Result<Linger, Errno> {
        let arr = bytes.first_chunk::<LINGER_LEN>().ok_or(Errno::EINVAL)?;
        Ok(Linger::from_bytes(arr))
    }

    /// Decode and validate a raw `struct timeval` option (`net/core/sock.c`
    /// `sock_set_timeout`): `optlen < 16` -> `EINVAL`, `tv_usec` outside
    /// `0..1_000_000` -> `EDOM`.
    pub fn timeval(bytes: &[u8]) -> Result<Timeval, Errno> {
        let arr = bytes.first_chunk::<TIMEVAL_LEN>().ok_or(Errno::EINVAL)?;
        let tv = Timeval::from_bytes(arr);
        tv.to_timeout()?;
        Ok(tv)
    }

    /// Decode and interpret a `struct timeval` option into [`Timeout`].
    pub fn timeout(bytes: &[u8]) -> Result<Timeout, Errno> {
        let arr = bytes.first_chunk::<TIMEVAL_LEN>().ok_or(Errno::EINVAL)?;
        Timeval::from_bytes(arr).to_timeout()
    }

    /// Decode a `struct ucred` option (`optlen < 12` -> `EINVAL`).
    pub fn ucred(bytes: &[u8]) -> Result<Ucred, Errno> {
        let arr = bytes.first_chunk::<UCRED_LEN>().ok_or(Errno::EINVAL)?;
        Ok(Ucred::from_bytes(arr))
    }

    /// Decode a value of `kind` from `bytes`.
    pub fn decode(kind: OptKind, bytes: &[u8]) -> Result<Self, Errno> {
        match kind {
            OptKind::Int => Self::int(bytes).map(Self::Int),
            OptKind::IntOrByte => Ok(Self::IntOrByte(Self::int_or_byte(bytes))),
            OptKind::Linger => Self::linger(bytes).map(Self::Linger),
            OptKind::Timeval => Self::timeout(bytes).map(Self::Timeout),
            OptKind::Ucred => Self::ucred(bytes).map(Self::Ucred),
            OptKind::Icmp6Filter => Ok(Self::Icmp6FilterUpdate(Icmp6FilterUpdate::from_slice(bytes))),
        }
    }

    /// Wire shape of this value.
    pub const fn kind(&self) -> OptKind {
        match self {
            Self::Int(_) => OptKind::Int,
            Self::IntOrByte(_) => OptKind::IntOrByte,
            Self::Linger(_) => OptKind::Linger,
            Self::Timeout(_) => OptKind::Timeval,
            Self::Ucred(_) => OptKind::Ucred,
            Self::Icmp6FilterUpdate(_) | Self::Icmp6Filter(_) => OptKind::Icmp6Filter,
        }
    }

    /// Extract an integer option value (`OptVal::Int` or `OptVal::IntOrByte`).
    pub const fn as_int(&self) -> Option<i32> {
        match *self {
            Self::Int(v) | Self::IntOrByte(v) => Some(v),
            _ => None,
        }
    }

    /// Canonical wire byte length of this option value.
    pub const fn size(&self) -> usize {
        self.kind().size()
    }
}

/// Validate a user `socklen_t` (`i32`) passed to `getsockopt` (`< 0` -> `EINVAL`).
///
/// Applies across `SOL_SOCKET` (`net/core/sock.c` `sk_getsockopt`),
/// `IPPROTO_IP` (`net/ipv4/ip_sockglue.c` `do_ip_getsockopt`), and
/// `IPPROTO_TCP` (Linux v6.12 `net/ipv4/tcp.c` `do_tcp_getsockopt` checks
/// `len < 0` before `min_t`).
pub const fn check_optlen(optlen: i32) -> Result<usize, Errno> {
    if optlen < 0 { Err(Errno::EINVAL) } else { Ok(optlen as usize) }
}

/// Format a `getsockopt` option value truncated to `min(optlen, value.size())`,
/// applying the 1-byte `do_ip_getsockopt` rule whenever `value` is
/// [`OptVal::IntOrByte`] (`0 < optlen < 4` and `0 <= val <= 255` writes 1 byte
/// and returns `written_len = 1`).
///
/// Unused tail bytes beyond `written_len` are zeroed.
pub fn write_opt(value: OptVal, optlen: usize) -> ([u8; MAX_OPT_LEN], usize) {
    if let OptVal::IntOrByte(v) = value
        && (1..4).contains(&optlen)
        && (0..=255).contains(&v)
    {
        let mut out = [0u8; MAX_OPT_LEN];
        out[0] = v as u8;
        return (out, 1);
    }
    let mut full = [0u8; MAX_OPT_LEN];
    let size = value.size();
    match value {
        OptVal::Int(v) | OptVal::IntOrByte(v) => full[0..4].copy_from_slice(&v.to_le_bytes()),
        OptVal::Linger(v) => full[0..LINGER_LEN].copy_from_slice(&v.to_bytes()),
        OptVal::Timeout(v) => full[0..TIMEVAL_LEN].copy_from_slice(&v.to_timeval().to_bytes()),
        OptVal::Ucred(v) => full[0..UCRED_LEN].copy_from_slice(&v.to_bytes()),
        OptVal::Icmp6Filter(bytes) => full[..ICMP6_FILTER_LEN].copy_from_slice(&bytes),
        OptVal::Icmp6FilterUpdate(update) => full[..update.len()].copy_from_slice(update.as_slice()),
    }
    let written = optlen.min(size);
    full[written..].fill(0);
    (full, written)
}

/// Format a `getsockopt` reply for `opt`, ensuring `IPPROTO_IP`
/// [`OptKind::IntOrByte`] options always apply the 1-byte `do_ip_getsockopt`
/// rule even if the caller passed [`OptVal::Int`].
pub fn write_opt_for(opt: SockOpt, value: OptVal, optlen: usize) -> ([u8; MAX_OPT_LEN], usize) {
    let value = match (opt.kind(), value) {
        (OptKind::IntOrByte, OptVal::Int(v)) => OptVal::IntOrByte(v),
        _ => value,
    };
    write_opt(value, optlen)
}

/// Known socket option identifiers across `SOL_SOCKET`, `IPPROTO_TCP`,
/// `IPPROTO_IP`, and `IPPROTO_IPV6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SockOpt {
    // SOL_SOCKET
    Debug,
    ReuseAddr,
    Type,
    Error,
    DontRoute,
    Broadcast,
    SndBuf,
    RcvBuf,
    KeepAlive,
    OobInline,
    NoCheck,
    Linger,
    ReusePort,
    PassCred,
    PeerCred,
    RcvLowat,
    SndLowat,
    RcvTimeo,
    SndTimeo,
    AcceptConn,
    SndBufForce,
    RcvBufForce,
    Protocol,
    Domain,
    // IPPROTO_TCP
    TcpNoDelay,
    TcpMaxSeg,
    TcpCork,
    TcpKeepIdle,
    TcpKeepIntvl,
    TcpKeepCnt,
    TcpLinger2,
    TcpWindowClamp,
    TcpQuickAck,
    TcpUserTimeout,
    // IPPROTO_IP
    IpTos,
    IpTtl,
    IpRecvErr,
    // IPPROTO_IPV6 / IPPROTO_ICMPV6 / SOL_RAW
    Ipv6UnicastHops,
    Ipv6RecvErr,
    Ipv6V6Only,
    Icmp6Filter,
    Ipv6Checksum,
    Ipv6RecvHopLimit,
    RawChecksum,
}

impl SockOpt {
    /// Identify a `(level, optname)` pair, returning `ENOPROTOOPT` if unknown.
    ///
    /// Both `SO_RCVTIMEO_OLD` (20) and `SO_RCVTIMEO_NEW` (66) map to
    /// [`SockOpt::RcvTimeo`], and both `SO_SNDTIMEO_OLD` (21) and
    /// `SO_SNDTIMEO_NEW` (67) map to [`SockOpt::SndTimeo`].
    pub const fn from_raw(level: i32, optname: i32) -> Result<Self, Errno> {
        match (level, optname) {
            (SOL_SOCKET, SO_DEBUG) => Ok(Self::Debug),
            (SOL_SOCKET, SO_REUSEADDR) => Ok(Self::ReuseAddr),
            (SOL_SOCKET, SO_TYPE) => Ok(Self::Type),
            (SOL_SOCKET, SO_ERROR) => Ok(Self::Error),
            (SOL_SOCKET, SO_DONTROUTE) => Ok(Self::DontRoute),
            (SOL_SOCKET, SO_BROADCAST) => Ok(Self::Broadcast),
            (SOL_SOCKET, SO_SNDBUF) => Ok(Self::SndBuf),
            (SOL_SOCKET, SO_RCVBUF) => Ok(Self::RcvBuf),
            (SOL_SOCKET, SO_KEEPALIVE) => Ok(Self::KeepAlive),
            (SOL_SOCKET, SO_OOBINLINE) => Ok(Self::OobInline),
            (SOL_SOCKET, SO_NO_CHECK) => Ok(Self::NoCheck),
            (SOL_SOCKET, SO_LINGER) => Ok(Self::Linger),
            (SOL_SOCKET, SO_REUSEPORT) => Ok(Self::ReusePort),
            (SOL_SOCKET, SO_PASSCRED) => Ok(Self::PassCred),
            (SOL_SOCKET, SO_PEERCRED) => Ok(Self::PeerCred),
            (SOL_SOCKET, SO_RCVLOWAT) => Ok(Self::RcvLowat),
            (SOL_SOCKET, SO_SNDLOWAT) => Ok(Self::SndLowat),
            (SOL_SOCKET, SO_RCVTIMEO_OLD | SO_RCVTIMEO_NEW) => Ok(Self::RcvTimeo),
            (SOL_SOCKET, SO_SNDTIMEO_OLD | SO_SNDTIMEO_NEW) => Ok(Self::SndTimeo),
            (SOL_SOCKET, SO_ACCEPTCONN) => Ok(Self::AcceptConn),
            (SOL_SOCKET, SO_SNDBUFFORCE) => Ok(Self::SndBufForce),
            (SOL_SOCKET, SO_RCVBUFFORCE) => Ok(Self::RcvBufForce),
            (SOL_SOCKET, SO_PROTOCOL) => Ok(Self::Protocol),
            (SOL_SOCKET, SO_DOMAIN) => Ok(Self::Domain),

            (IPPROTO_TCP, TCP_NODELAY) => Ok(Self::TcpNoDelay),
            (IPPROTO_TCP, TCP_MAXSEG) => Ok(Self::TcpMaxSeg),
            (IPPROTO_TCP, TCP_CORK) => Ok(Self::TcpCork),
            (IPPROTO_TCP, TCP_KEEPIDLE) => Ok(Self::TcpKeepIdle),
            (IPPROTO_TCP, TCP_KEEPINTVL) => Ok(Self::TcpKeepIntvl),
            (IPPROTO_TCP, TCP_KEEPCNT) => Ok(Self::TcpKeepCnt),
            (IPPROTO_TCP, TCP_LINGER2) => Ok(Self::TcpLinger2),
            (IPPROTO_TCP, TCP_WINDOW_CLAMP) => Ok(Self::TcpWindowClamp),
            (IPPROTO_TCP, TCP_QUICKACK) => Ok(Self::TcpQuickAck),
            (IPPROTO_TCP, TCP_USER_TIMEOUT) => Ok(Self::TcpUserTimeout),

            (IPPROTO_IP, IP_TOS) => Ok(Self::IpTos),
            (IPPROTO_IP, IP_TTL) => Ok(Self::IpTtl),
            (IPPROTO_IP, IP_RECVERR) => Ok(Self::IpRecvErr),

            (IPPROTO_IPV6, IPV6_UNICAST_HOPS) => Ok(Self::Ipv6UnicastHops),
            (IPPROTO_IPV6, IPV6_RECVERR) => Ok(Self::Ipv6RecvErr),
            (IPPROTO_IPV6, IPV6_V6ONLY) => Ok(Self::Ipv6V6Only),

            // Linux v6.12 net/ipv6/raw.c:944-981 (ICMPV6_FILTER), 1005-1015
            // (setsockopt IPV6_CHECKSUM: SOL_RAW only; IPPROTO_IPV6 returns
            // -EINVAL), and 1073-1082 (getsockopt IPV6_CHECKSUM at both
            // levels). IPV6_HOPLIMIT (52) is a cmsg type only, not a sockopt.
            (IPPROTO_ICMPV6, ICMPV6_FILTER) => Ok(Self::Icmp6Filter),
            (IPPROTO_IPV6, IPV6_CHECKSUM) => Ok(Self::Ipv6Checksum),
            (SOL_RAW, IPV6_CHECKSUM) => Ok(Self::RawChecksum),
            (IPPROTO_IPV6, IPV6_RECVHOPLIMIT) => Ok(Self::Ipv6RecvHopLimit),
            _ => Err(Errno::ENOPROTOOPT),
        }
    }

    /// Whether this option may be set with `setsockopt(2)`.
    ///
    /// Returns `false` for Linux's get-only `SOL_SOCKET` options
    /// (`SO_TYPE`, `SO_ERROR`, `SO_PEERCRED`, `SO_SNDLOWAT`, `SO_ACCEPTCONN`,
    /// `SO_PROTOCOL`, `SO_DOMAIN`; `net/core/sock.c` `sk_setsockopt`).
    pub const fn settable(self) -> bool {
        !matches!(
            self,
            Self::Type
                | Self::Error
                | Self::PeerCred
                | Self::SndLowat
                | Self::AcceptConn
                | Self::Protocol
                | Self::Domain
        )
    }

    /// The wire value shape expected by this option.
    pub const fn kind(self) -> OptKind {
        match self {
            Self::IpTos | Self::IpTtl | Self::IpRecvErr => OptKind::IntOrByte,
            Self::Linger => OptKind::Linger,
            Self::RcvTimeo | Self::SndTimeo => OptKind::Timeval,
            Self::PeerCred => OptKind::Ucred,
            Self::Icmp6Filter => OptKind::Icmp6Filter,
            _ => OptKind::Int,
        }
    }
}

const fn is_string_opt(level: i32, optname: i32) -> bool {
    matches!(
        (level, optname),
        (SOL_SOCKET, SO_BINDTODEVICE) | (IPPROTO_TCP, TCP_CONGESTION | TCP_ULP | TCP_FASTOPEN_KEY)
    )
}

/// Identify `(level, optname)` and decode its `setsockopt` wire value.
///
/// Mirrors Linux v6.12 `net/core/sock.c` `sk_setsockopt`, `net/ipv4/tcp.c`
/// `do_tcp_setsockopt`, and `net/ipv4/ip_sockglue.c` `do_ip_setsockopt`:
/// - String options (`SO_BINDTODEVICE`, `TCP_CONGESTION`, `TCP_ULP`,
///   `TCP_FASTOPEN_KEY`) skip `optlen < 4` and return `ENOPROTOOPT` at any length.
/// - On `SOL_SOCKET` and `IPPROTO_TCP`, `optlen < 4` returns `EINVAL` before
///   get-only (`!opt.settable()`) or unknown options return `ENOPROTOOPT`.
/// - `IP_TTL` rejects `optlen == 0` with `EINVAL` (`if (optlen < 1)`), while
///   `IP_TOS` and `IP_RECVERR` decode `optlen == 0` as `0`.
pub fn decode_opt(level: i32, optname: i32, bytes: &[u8]) -> Result<(SockOpt, OptVal), Errno> {
    if is_string_opt(level, optname) {
        return Err(Errno::ENOPROTOOPT);
    }
    match SockOpt::from_raw(level, optname) {
        Ok(opt) if opt.settable() => {
            if opt == SockOpt::IpTtl && bytes.is_empty() {
                return Err(Errno::EINVAL);
            }
            Ok((opt, OptVal::decode(opt.kind(), bytes)?))
        }
        _ => {
            if matches!(level, SOL_SOCKET | IPPROTO_TCP) && bytes.len() < 4 {
                Err(Errno::EINVAL)
            } else {
                Err(Errno::ENOPROTOOPT)
            }
        }
    }
}

#[cfg(test)]
mod icmp_tests {
    use super::*;

    #[test]
    fn icmpv6_option_numbers_and_integer_lengths() {
        use linux_raw_sys::net::IPV6_HOPLIMIT;
        assert_ne!(
            SockOpt::from_raw(IPPROTO_IPV6, IPV6_CHECKSUM).unwrap(),
            SockOpt::from_raw(SOL_RAW, IPV6_CHECKSUM).unwrap(),
        );
        for (level, name, opt) in [
            (IPPROTO_IPV6, IPV6_CHECKSUM, SockOpt::Ipv6Checksum),
            (SOL_RAW, IPV6_CHECKSUM, SockOpt::RawChecksum),
            (IPPROTO_IPV6, IPV6_RECVHOPLIMIT, SockOpt::Ipv6RecvHopLimit),
        ] {
            for len in 0..4 {
                assert_eq!(decode_opt(level, name, &[0; 4][..len]), Err(Errno::EINVAL));
            }
            assert_eq!(decode_opt(level, name, &[(-1i32).to_le_bytes(), [9; 4]].concat()), Ok((opt, OptVal::Int(-1))));
            let (out, len) = write_opt_for(opt, OptVal::Int(0x12345678), 2);
            assert_eq!(len, 2);
            assert_eq!(&out[..2], &[0x78, 0x56]);
            assert!(out[2..].iter().all(|b| *b == 0));
        }
        // IPV6_HOPLIMIT (52) is a cmsg type only, not a socket option.
        assert_eq!(SockOpt::from_raw(IPPROTO_IPV6, IPV6_HOPLIMIT as i32), Err(Errno::ENOPROTOOPT));
        assert_eq!(decode_opt(IPPROTO_IPV6, IPV6_HOPLIMIT as i32, &37i32.to_le_bytes()), Err(Errno::ENOPROTOOPT));
        assert_eq!(SockOpt::from_raw(IPPROTO_ICMPV6, ICMPV6_FILTER), Ok(SockOpt::Icmp6Filter));
        assert_eq!(SockOpt::from_raw(IPPROTO_ICMPV6, IPV6_CHECKSUM), Err(Errno::ENOPROTOOPT));
    }

    #[test]
    fn icmpv6_filter_preserves_prefix_length_and_all_256_bits() {
        // Linux v6.12 net/ipv6/raw.c:944-981 copies min(optlen, 32),
        // including zero and partial updates; getters truncate to optlen.
        let bytes: [u8; 40] = core::array::from_fn(|i| i as u8 + 1);
        for len in 0..=40 {
            let (opt, value) = decode_opt(IPPROTO_ICMPV6, ICMPV6_FILTER, &bytes[..len]).unwrap();
            let OptVal::Icmp6FilterUpdate(update) = value else { panic!("filter update shape") };
            assert_eq!(update.len(), len.min(ICMP6_FILTER_LEN));
            assert_eq!(update.is_empty(), len == 0);
            assert_eq!(update.as_slice(), &bytes[..len.min(ICMP6_FILTER_LEN)]);
            let mut stored = [0xee; ICMP6_FILTER_LEN];
            update.apply_to(&mut stored);
            assert_eq!(&stored[..update.len()], &bytes[..update.len()]);
            assert!(stored[update.len()..].iter().all(|b| *b == 0xee));
            assert_eq!(opt.kind().size(), ICMP6_FILTER_LEN);
            let (out, written) =
                write_opt_for(opt, OptVal::Icmp6Filter(bytes[..ICMP6_FILTER_LEN].try_into().unwrap()), len);
            assert_eq!(written, len.min(ICMP6_FILTER_LEN));
            assert_eq!(&out[..written], &bytes[..written]);
            assert!(out[written..].iter().all(|b| *b == 0));
        }
    }
}
