//! Linux x86-64 TAP subset. Directions are relative to the network stack.
use crate::{ETH_FRAME_MAX, NetDevice, NetError, NetInfo, TxError, memory::filled};
use alloc::vec::Vec;

pub const TUNSETIFF: u32 = 0x400454ca;
pub const TUNSETOFFLOAD: u32 = 0x400454d0;
pub const TUNGETIFF: u32 = 0x800454d2;
pub const SIOCGIFHWADDR: u32 = 0x8927;
pub const SIOCSIFHWADDR: u32 = 0x8924;
pub const FLAGS: u16 = 0x1002;
pub const SLOTS: usize = 16;
pub const IOVEC_SIZE: usize = size_of::<[u64; 2]>();
pub const MAX_WRITE: usize = 65536;

pub fn valid_request(req: &[u8; 40]) -> bool {
    (req[0] == 0 || req.starts_with(b"eth0\0")) && req[16..18] == FLAGS.to_le_bytes()
}
pub fn ifreq(mac: Option<[u8; 6]>) -> [u8; 40] {
    let mut req = [0; 40];
    req[..4].copy_from_slice(b"eth0");
    if let Some(mac) = mac {
        req[16] = 1;
        req[18..24].copy_from_slice(&mac);
    } else {
        req[16..18].copy_from_slice(&FLAGS.to_le_bytes());
    }
    req
}
/// A nonzero, unicast Ethernet address suitable for a TAP interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mac([u8; 6]);

impl Mac {
    pub fn new(bytes: [u8; 6]) -> Result<Self, NetError> {
        if bytes[0] & 1 != 0 || bytes == [0; 6] {
            return Err(NetError::AddrNotAvail);
        }
        Ok(Self(bytes))
    }
    pub fn bytes(self) -> [u8; 6] {
        self.0
    }
}
pub fn hardware_address(req: &[u8; 40]) -> Result<Mac, NetError> {
    if req[16..18] != [1, 0] {
        return Err(NetError::Inval);
    }
    Mac::new(req[18..24].try_into().unwrap())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Write {
    Empty,
    Frame,
    Discard,
}
pub fn classify(len: usize) -> Result<Write, NetError> {
    match len {
        0 => Ok(Write::Empty),
        1..=13 => Err(NetError::Inval),
        14..=ETH_FRAME_MAX => Ok(Write::Frame),
        _ if len <= MAX_WRITE => Ok(Write::Discard),
        _ => Err(NetError::Inval),
    }
}

/// The iovec array is a private copy. Skip empty spans, including null ones.
pub fn spans(bytes: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    bytes
        .as_chunks::<IOVEC_SIZE>()
        .0
        .iter()
        .map(|pair| {
            (
                u64::from_le_bytes(pair[..8].try_into().unwrap()) as usize,
                u64::from_le_bytes(pair[8..].try_into().unwrap()) as usize,
            )
        })
        .filter(|&(_, len)| len != 0)
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    pub rx: u64,
    pub tx: u64,
    pub rx_drops: u64,
    pub tx_drops: u64,
    pub rx_full: u64,
    pub tx_full: u64,
}
struct Fifo {
    slots: Vec<[u8; ETH_FRAME_MAX]>,
    lengths: [usize; SLOTS],
    head: usize,
    len: usize,
}
impl Fifo {
    fn new() -> Result<Self, NetError> {
        Ok(Self { slots: filled(SLOTS, || [0; ETH_FRAME_MAX])?, lengths: [0; SLOTS], head: 0, len: 0 })
    }
    fn push<R>(&mut self, n: usize, f: impl FnOnce(&mut [u8]) -> R) -> R {
        let i = (self.head + self.len) % SLOTS;
        let result = f(&mut self.slots[i][..n]);
        self.lengths[i] = n;
        self.len += 1;
        result
    }
    fn pop(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.len == 0 || out.is_empty() {
            return None;
        }
        let n = self.lengths[self.head].min(out.len());
        out[..n].copy_from_slice(&self.slots[self.head][..n]);
        self.head = (self.head + 1) % SLOTS;
        self.len -= 1;
        Some(n)
    }
    fn flush(&mut self) -> u64 {
        core::mem::take(&mut self.len) as u64
    }
}

pub struct Tap {
    rx: Fifo,
    tx: Fifo,
    info: NetInfo,
    pub counters: Counters,
}
impl Tap {
    pub fn new(mac: Mac) -> Result<Self, NetError> {
        Ok(Self {
            rx: Fifo::new()?,
            tx: Fifo::new()?,
            info: NetInfo { mac: mac.bytes(), mtu: 1500, link_up: true },
            counters: Counters::default(),
        })
    }
    pub fn link(&mut self, mac: Option<Mac>) {
        self.counters.rx_drops += self.rx.flush();
        self.flush_tx();
        self.info.link_up = mac.is_some();
        if let Some(mac) = mac {
            self.info.mac = mac.bytes();
        }
    }
    pub fn flush_tx(&mut self) {
        self.counters.tx_drops += self.tx.flush();
    }
    pub fn depths(&self) -> (usize, usize) {
        (self.rx.len, self.tx.len)
    }
    pub fn read(&mut self, out: &mut [u8]) -> Option<usize> {
        self.tx.pop(out)
    }
    pub fn inject(&mut self, frame: &[u8]) -> Result<(), NetError> {
        if !self.info.link_up {
            return Err(NetError::NetUnreach);
        }
        match classify(frame.len())? {
            Write::Empty => return Ok(()),
            Write::Discard => {
                self.counters.rx_drops += 1;
                return Ok(());
            }
            Write::Frame => {}
        }
        if self.rx.len == SLOTS {
            self.counters.rx_full += 1;
            return Err(NetError::WouldBlock);
        }
        self.rx.push(frame.len(), |buf| buf.copy_from_slice(frame));
        self.counters.rx += 1;
        Ok(())
    }
}
impl NetDevice for Tap {
    fn info(&self) -> NetInfo {
        self.info
    }
    fn tx_ready(&self) -> bool {
        self.info.link_up && self.tx.len < SLOTS
    }
    fn receive(&mut self, out: &mut [u8; ETH_FRAME_MAX]) -> Option<usize> {
        self.rx.pop(out)
    }
    fn reclaim(&mut self) -> usize {
        0
    }
    fn transmit<R>(&mut self, n: usize, f: impl FnOnce(&mut [u8]) -> R) -> Result<R, TxError> {
        if !self.info.link_up || n > ETH_FRAME_MAX {
            return Err(TxError::DeviceFailed);
        }
        if !self.tx_ready() {
            self.counters.tx_full += 1;
            return Err(TxError::Full);
        }
        self.counters.tx += 1;
        Ok(self.tx.push(n, f))
    }
    fn discard_tx(&mut self) {
        self.flush_tx();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tun_ioctl_numbers_and_ifreq() {
        assert_eq!(
            [TUNSETIFF, TUNSETOFFLOAD, TUNGETIFF, SIOCGIFHWADDR, SIOCSIFHWADDR],
            [0x400454ca, 0x400454d0, 0x800454d2, 0x8927, 0x8924]
        );
        let mut req = ifreq(None);
        assert_eq!(&req[..5], b"eth0\0");
        assert_eq!(req[16..18], [2, 16]);
        assert!(valid_request(&req));
        req[3] = b'1';
        assert!(!valid_request(&req));
        req[0] = 0;
        assert!(valid_request(&req));
        for flags in [1u16, 2, 0x1001, 0x5002, 0x1102] {
            req[16..18].copy_from_slice(&flags.to_le_bytes());
            assert!(!valid_request(&req));
        }
        assert_eq!(hardware_address(&req), Err(NetError::Inval));
        for mac in [[0; 6], [1; 6]] {
            assert_eq!(Mac::new(mac), Err(NetError::AddrNotAvail));
            assert_eq!(hardware_address(&ifreq(Some(mac))), Err(NetError::AddrNotAvail));
        }
        assert_eq!(hardware_address(&ifreq(Some([2; 6]))), Ok(Mac([2; 6])));
    }
    #[test]
    fn tun_one_frame_per_call() {
        let mut t = Tap::new(Mac::new([2; 6]).unwrap()).unwrap();
        let mut frame = [0; ETH_FRAME_MAX];
        let vector = [0u64, 6, 6, 0, 6, 8].map(u64::to_le_bytes);
        for (start, len) in spans(vector.as_flattened()) {
            frame[start..start + len].fill(len as u8);
        }
        assert_eq!(t.inject(&frame[..13]), Err(NetError::Inval));
        t.inject(&frame[..14]).unwrap();
        let mut out = [0; ETH_FRAME_MAX];
        assert_eq!(t.receive(&mut out), Some(14));
        assert_eq!(out, frame);
        t.inject(&frame).unwrap();
        t.inject(&[0; 1515]).unwrap();
        assert_eq!(t.receive(&mut out), Some(1514));
        assert_eq!(t.receive(&mut out), None);
        assert_eq!(t.counters.rx_drops, 1);
        t.transmit(1514, |b| b.copy_from_slice(&frame)).unwrap();
        t.transmit(14, |b| b.fill(5)).unwrap();
        assert_eq!(t.read(&mut out[..7]), Some(7));
        assert_eq!(out[..7], frame[..7]);
        assert_eq!(t.read(&mut out), Some(14));
        assert_eq!(out[..14], [5; 14]);
    }
    #[test]
    fn tun_ring_wrap_full_and_flush() {
        let mut t = Tap::new(Mac::new([2; 6]).unwrap()).unwrap();
        let mut out = [0; ETH_FRAME_MAX];
        for i in 0..40u8 {
            t.inject(&[i; 14]).unwrap();
            t.transmit(14, |b| b.fill(i)).unwrap();
            if (15..39).contains(&i) {
                assert!(!t.tx_ready());
                assert_eq!(t.inject(&[1; 14]), Err(NetError::WouldBlock));
                assert_eq!(t.transmit(14, |_| ()), Err(TxError::Full));
                assert_eq!(t.read(&mut out), Some(14));
                assert_eq!(out[..14], [i - 15; 14]);
                assert_eq!(t.receive(&mut out), Some(14));
                assert_eq!(out[..14], [i - 15; 14]);
            }
        }
        t.link(None);
        assert!(!t.tx_ready());
        assert_eq!(t.depths(), (0, 0));
        assert_eq!(t.counters, Counters { rx: 40, tx: 40, rx_full: 24, tx_full: 24, rx_drops: 16, tx_drops: 16 });
    }
}
