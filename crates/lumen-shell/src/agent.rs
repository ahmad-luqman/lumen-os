//! Bounded C2 control protocol and peer-confirmed authority, without kernel I/O.
use alloc::{format, string::String, vec::Vec};
use core::fmt;

pub const LINE_LIMIT: usize = 4096;
pub const STEP_LIMIT: usize = 60;

/// A new session reserves room for 60 snapshots and one spare layer.
pub const fn can_start(layer_count: usize) -> bool {
    layer_count <= 3
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub address: [u8; 4],
    pub port: u16,
}
impl Peer {
    /// Accept only one canonical dotted IPv4 address and one nonzero TCP port.
    pub fn parse(text: &str) -> Option<Self> {
        let (ip, port) = text.split_once(':')?;
        fn decimal<T: core::str::FromStr>(s: &str) -> Option<T> {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
                return None;
            }
            s.parse().ok()
        }
        let mut parts = ip.split('.');
        let mut address = [0; 4];
        for octet in &mut address {
            *octet = decimal(parts.next()?)?;
        }
        let port = decimal(port)?;
        if parts.next().is_some() || port == 0 {
            return None;
        }
        Some(Self { address, port })
    }
}
impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.address;
        write!(f, "{a}.{b}.{c}.{d}:{}", self.port)
    }
}

pub fn prompt(agent: u32, request: u32, peer: Peer) -> String {
    format!(
        "agent {agent} asks to connect to {peer} (request {agent}.{request}). Answer: agent allow {agent}.{request} {peer} | agent deny {agent}.{request}"
    )
}
pub fn valid_tool(name: &str) -> bool {
    (1..=32).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Step { tool: String, hash: String },
    Grant(Peer),
    Done(String),
}

/// Decode one complete NDJSON line, rejecting duplicate/unknown fields and
/// non-string values. The limit includes the terminating newline.
pub fn parse(line: &[u8]) -> Option<Request> {
    if line.len() > LINE_LIMIT || line.last() != Some(&b'\n') {
        return None;
    }
    let mut json = Json(line);
    json.token(b'{')?;
    let mut fields = Vec::new();
    loop {
        let key = json.string()?;
        json.token(b':')?;
        let value = json.string()?;
        if fields.iter().any(|(k, _)| k == &key) {
            return None;
        }
        fields.push((key, value));
        if fields.len() > 3 {
            return None;
        }
        json.space();
        if json.0.first() == Some(&b'}') {
            json.0 = &json.0[1..];
            break;
        }
        json.token(b',')?;
    }
    json.space();
    if !json.0.is_empty() {
        return None;
    }
    let get = |key: &str| fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
    match get("op")? {
        "step" if fields.len() == 3 => {
            let tool = get("tool")?;
            let hash = get("input_sha256")?;
            if !valid_tool(tool) || hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            Some(Request::Step { tool: tool.into(), hash: hash.into() })
        }
        "grant" if fields.len() == 3 && get("kind")? == "net" => Some(Request::Grant(Peer::parse(get("peer")?)?)),
        "done" if fields.len() == 2 && get("summary")?.len() <= 256 => Some(Request::Done(get("summary")?.into())),
        _ => None,
    }
}
struct Json<'a>(&'a [u8]);
impl Json<'_> {
    fn space(&mut self) {
        while self.0.first().is_some_and(|b| matches!(b, b' ' | b'\n' | b'\r' | b'\t')) {
            self.0 = &self.0[1..];
        }
    }
    fn token(&mut self, byte: u8) -> Option<()> {
        self.space();
        if self.0.first() != Some(&byte) {
            return None;
        }
        self.0 = &self.0[1..];
        Some(())
    }
    fn hex(&mut self) -> Option<u16> {
        let digits = core::str::from_utf8(self.0.get(..4)?).ok()?;
        let value = u16::from_str_radix(digits, 16).ok()?;
        self.0 = &self.0[4..];
        Some(value)
    }
    fn string(&mut self) -> Option<String> {
        self.token(b'"')?;
        let mut out = Vec::new();
        loop {
            let (&b, rest) = self.0.split_first()?;
            self.0 = rest;
            match b {
                b'"' => return String::from_utf8(out).ok(),
                0..=31 => return None,
                b'\\' => {
                    let (&escape, rest) = self.0.split_first()?;
                    self.0 = rest;
                    match escape {
                        b'"' | b'\\' | b'/' => out.push(escape),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let first = self.hex()?;
                            let code = if (0xd800..=0xdbff).contains(&first) {
                                if !self.0.starts_with(b"\\u") {
                                    return None;
                                }
                                self.0 = &self.0[2..];
                                let second = self.hex()?;
                                if !(0xdc00..=0xdfff).contains(&second) {
                                    return None;
                                }
                                0x10000 + ((u32::from(first) - 0xd800) << 10) + u32::from(second) - 0xdc00
                            } else {
                                u32::from(first)
                            };
                            let ch = char::from_u32(code)?;
                            out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                        }
                        _ => return None,
                    }
                }
                _ => out.push(b),
            }
        }
    }
}

/// Each successful step records a snapshot only after both durable operations.
#[derive(Default)]
pub struct Steps {
    snapshots: Vec<u32>,
    failed: bool,
}
impl Steps {
    pub fn next(&self) -> Option<usize> {
        (!self.failed && self.snapshots.len() < STEP_LIMIT).then_some(self.snapshots.len() + 1)
    }
    pub fn snapshot(&self, step: usize) -> Option<u32> {
        self.snapshots.get(step.checked_sub(1)?).copied()
    }
    pub fn count(&self) -> usize {
        self.snapshots.len()
    }
    pub fn fail(&mut self) {
        self.failed = true;
    }
    pub fn step<E>(
        &mut self,
        snap: impl FnOnce(usize) -> Result<u32, E>,
        audit: impl FnOnce(usize, u32) -> Result<(), E>,
    ) -> Result<u32, Option<E>> {
        let k = self.next().ok_or(None)?;
        let result = snap(k).and_then(|id| audit(k, id).map(|()| id));
        match result {
            Ok(id) => {
                self.snapshots.push(id);
                Ok(id)
            }
            Err(error) => {
                self.fail();
                Err(Some(error))
            }
        }
    }
}

/// Escape every non-ASCII-printable byte, including terminal controls and
/// Unicode direction controls, so agent output cannot forge console input.
pub fn escaped(bytes: &[u8]) -> String {
    use core::fmt::Write;
    let mut out = String::new();
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) && b != b'\\' {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn agent_protocol_framing_and_limit() {
        let good = b"{\"op\":\"grant\",\"kind\":\"net\",\"peer\":\"10.0.2.100:80\"}\n";
        assert!(matches!(parse(good), Some(Request::Grant(_))));
        let mut exact = alloc::vec![b' '; LINE_LIMIT - good.len()];
        exact.extend_from_slice(good);
        assert!(parse(&exact).is_some());
        exact.insert(0, b' ');
        assert!(parse(&exact).is_none());
        for bad in [
            b"{\"op\":\"done\",\"summary\":\"x\"}".as_slice(),
            b"{\"op\":\"done\",\"op\":\"done\",\"summary\":\"x\"}\n",
            b"{\"op\":\"done\",\"summary\":3}\n",
            b"{\"op\":\"done\",\"summary\":\"x\"}\n{}\n",
        ] {
            assert!(parse(bad).is_none());
        }
        assert_eq!(parse(b"{\"op\":\"done\",\"summary\":\"a\\uD83D\\uDE00\"}\n"), Some(Request::Done("a😀".into())));
    }
    #[test]
    fn agent_peer_tool_and_prompt_are_exact() {
        let peer = Peer::parse("10.0.2.100:80").unwrap();
        for bad in [
            "10.0.2.100:0",
            "10.0.2.100/32:80",
            "10.0.2.100:80-90",
            "10.0.2.100:80/udp",
            "010.0.2.100:80",
            "localhost:80",
            "256.1.1.1:80",
            "1.2.3:80",
            "1.2.3.4:+80",
        ] {
            assert!(Peer::parse(bad).is_none(), "{bad}");
        }
        assert_ne!(Some(peer), Peer::parse("10.0.2.100:81"));
        assert_eq!(
            prompt(7, 2, peer),
            "agent 7 asks to connect to 10.0.2.100:80 (request 7.2). Answer: agent allow 7.2 10.0.2.100:80 | agent deny 7.2"
        );
        for bad in ["", "Run", "run1", "run\n", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] {
            assert!(!valid_tool(bad));
        }
        assert!(valid_tool("read_file"));
        assert_eq!(escaped(b"a\x1b[2J\r\0\\"), "a\\x1b[2J\\x0d\\x00\\x5c");
    }
    #[test]
    fn agent_steps_snapshot_then_audit_and_fail_closed() {
        use core::cell::Cell;
        let order = Cell::new(0);
        let mut steps = Steps::default();
        assert_eq!(
            steps.step(
                |k| {
                    assert_eq!(k, 1);
                    order.set(1);
                    Ok::<_, ()>(42)
                },
                |k, id| {
                    assert_eq!((k, id, order.get()), (1, 42, 1));
                    order.set(2);
                    Ok(())
                }
            ),
            Ok(42)
        );
        assert_eq!(order.get(), 2);
        assert_eq!(steps.snapshot(1), Some(42));
        assert_eq!(steps.step(|_| Err("snap"), |_, _| panic!("audit after refused snap")), Err(Some("snap")));
        assert_eq!(steps.next(), None);
        let mut steps = Steps::default();
        assert_eq!(steps.step(|_| Ok(9), |_, _| Err("audit")), Err(Some("audit")));
        assert_eq!(steps.snapshot(1), None);
        assert_eq!(steps.next(), None);
    }
    #[test]
    fn agent_sixty_steps_and_no_more() {
        assert!(can_start(0));
        assert!(can_start(3));
        assert!(!can_start(4));
        assert!(!can_start(64));
        assert!(!can_start(usize::MAX));
        let mut steps = Steps::default();
        for k in 1..=60 {
            assert_eq!(steps.step(|_| Ok::<_, ()>(k), |_, _| Ok(())), Ok(k));
        }
        assert_eq!(steps.count(), 60);
        assert_eq!(steps.step::<()>(|_| panic!("61st snapshot"), |_, _| panic!("61st audit")), Err(None));
    }
}
