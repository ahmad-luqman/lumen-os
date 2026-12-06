//! Bounded C2 control protocol and peer-confirmed authority, without kernel I/O.
use alloc::{format, string::String, vec::Vec};
use core::fmt;

pub const LINE_LIMIT: usize = 4096;
pub const STEP_LIMIT: usize = 60;

/// A new session reserves room for 60 snapshots and one spare layer.
pub const fn can_start(layer_count: usize, max_layers: usize) -> bool {
    max_layers.saturating_sub(layer_count) > STEP_LIMIT
}

/// Parse an exact unsigned decimal integer (no sign, whitespace, or leading zeros).
pub fn decimal<T: core::str::FromStr>(s: &str) -> Option<T> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub address: [u8; 4],
    pub port: u16,
}
impl Peer {
    /// Accept only one canonical routable dotted IPv4 address and one nonzero TCP port.
    /// Unspecified, broadcast, multicast and loopback addresses are refused.
    pub fn parse(text: &str) -> Option<Self> {
        let (ip, port) = text.split_once(':')?;
        let mut parts = ip.split('.');
        let mut address = [0; 4];
        for octet in &mut address {
            *octet = decimal(parts.next()?)?;
        }
        let port = decimal(port)?;
        let v4 = core::net::Ipv4Addr::from(address);
        if parts.next().is_some()
            || port == 0
            || v4.is_unspecified()
            || v4.is_broadcast()
            || v4.is_multicast()
            || v4.is_loopback()
        {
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

/// Validate `/etc/lumen-agent.env` bytes into literal `NAME=value` entries.
pub fn parse_env(bytes: &[u8]) -> Result<Vec<&str>, &'static str> {
    if bytes.len() > LINE_LIMIT {
        return Err("agent environment exceeds 4 KiB");
    }
    let text = core::str::from_utf8(bytes).map_err(|_| "agent environment is not UTF-8")?;
    let mut entries = Vec::new();
    let mut seen_key = false;
    let mut seen_model = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (name, value) = line.split_once('=').ok_or("expected NAME=value in agent environment")?;
        if value.is_empty() || value.bytes().any(|b| b.is_ascii_control()) {
            return Err("invalid agent environment entry");
        }
        match name {
            "ANTHROPIC_API_KEY" => {
                if core::mem::replace(&mut seen_key, true) {
                    return Err("duplicate API key");
                }
            }
            "ANTHROPIC_MODEL" => {
                if core::mem::replace(&mut seen_model, true) {
                    return Err("duplicate model");
                }
            }
            _ => return Err("invalid agent environment entry"),
        }
        entries.push(line);
    }
    if !seen_key {
        return Err("ANTHROPIC_API_KEY missing from /etc/lumen-agent.env");
    }
    Ok(entries)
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
            if !valid_tool(tool) || hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return None;
            }
            Some(Request::Step { tool: tool.into(), hash: hash.into() })
        }
        "grant" if fields.len() == 3 && get("kind")? == "net" => Some(Request::Grant(Peer::parse(get("peer")?)?)),
        "done" if fields.len() == 2 => {
            let summary = get("summary")?;
            (summary.len() <= 256).then(|| Request::Done(summary.into()))
        }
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
        let bytes = self.0.get(..4)?;
        if !bytes.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let digits = core::str::from_utf8(bytes).ok()?;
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
    pub fn begin(&self) -> Option<usize> {
        (!self.failed && self.snapshots.len() < STEP_LIMIT).then_some(self.snapshots.len() + 1)
    }
    pub fn commit(&mut self, id: u32) {
        self.snapshots.push(id);
    }
    pub fn fail(&mut self) {
        self.failed = true;
    }
    pub fn snapshot(&self, step: usize) -> Option<u32> {
        self.snapshots.get(step.checked_sub(1)?).copied()
    }
    pub fn count(&self) -> usize {
        self.snapshots.len()
    }
}

/// Resolve `agent undo [K|all]` arguments against committed steps into `(K, snapshot_id)`.
pub fn select_undo<S: AsRef<str>>(args: &[S], steps: &Steps) -> Result<(usize, u32), &'static str> {
    let k = match args {
        [] => steps.count(),
        [x] if x.as_ref() == "all" => 1,
        [x] => decimal(x.as_ref()).ok_or("expected step K or all")?,
        _ => return Err("expected undo [K|all]"),
    };
    let id = steps.snapshot(k).ok_or("no such step")?;
    Ok((k, id))
}

pub const OUTPUT_LINE_LIMIT: usize = 512;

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

/// Split raw agent stdout/stderr bytes into prefixed, escaped console lines
/// bounded to `OUTPUT_LINE_LIMIT` raw bytes per line.
pub struct OutputLines {
    agent: u32,
    line: Vec<u8>,
}
impl OutputLines {
    pub fn new(agent: u32) -> Self {
        Self { agent, line: Vec::new() }
    }
    pub fn push(&mut self, bytes: &[u8], mut emit: impl FnMut(String)) {
        for &byte in bytes {
            if byte == b'\n' || self.line.len() == OUTPUT_LINE_LIMIT {
                emit(self.format_line());
                self.line.clear();
            }
            if byte != b'\n' {
                self.line.push(byte);
            }
        }
    }
    pub fn finish(&mut self, mut emit: impl FnMut(String)) {
        if !self.line.is_empty() {
            emit(self.format_line());
            self.line.clear();
        }
    }
    fn format_line(&self) -> String {
        format!("[agent {}] {}", self.agent, escaped(&self.line))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const HEX64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn agent_protocol_framing_and_limit() {
        let good = b"{\"op\":\"grant\",\"kind\":\"net\",\"peer\":\"10.0.2.100:80\"}\n";
        assert!(matches!(parse(good), Some(Request::Grant(_))));
        let step_ok = format!("{{\"op\":\"step\",\"tool\":\"write_file\",\"input_sha256\":\"{HEX64}\"}}\n");
        assert_eq!(parse(step_ok.as_bytes()), Some(Request::Step { tool: "write_file".into(), hash: HEX64.into() }));
        let mut exact = alloc::vec![b' '; LINE_LIMIT - good.len()];
        exact.extend_from_slice(good);
        assert!(parse(&exact).is_some());
        exact.insert(0, b' ');
        assert!(parse(&exact).is_none());
        let summary_256 = format!("{{\"op\":\"done\",\"summary\":\"{}\"}}\n", "a".repeat(256));
        assert!(matches!(parse(summary_256.as_bytes()), Some(Request::Done(s)) if s.len() == 256));
        let summary_257 = format!("{{\"op\":\"done\",\"summary\":\"{}\"}}\n", "a".repeat(257));
        let bad_tool_upper = format!("{{\"op\":\"step\",\"tool\":\"Run\",\"input_sha256\":\"{HEX64}\"}}\n");
        let bad_tool_long =
            format!("{{\"op\":\"step\",\"tool\":\"{}\",\"input_sha256\":\"{HEX64}\"}}\n", "a".repeat(33));
        let bad_hash_short = format!("{{\"op\":\"step\",\"tool\":\"run\",\"input_sha256\":\"{}\"}}\n", &HEX64[..63]);
        let bad_hash_nonhex = format!("{{\"op\":\"step\",\"tool\":\"run\",\"input_sha256\":\"g{}\"}}\n", &HEX64[1..]);
        let bad_hash_upper = format!("{{\"op\":\"step\",\"tool\":\"run\",\"input_sha256\":\"A{}\"}}\n", &HEX64[1..]);
        for bad in [
            b"{\"op\":\"done\",\"summary\":\"x\"}".as_slice(),
            b"{\"op\":\"done\",\"op\":\"done\",\"summary\":\"x\"}\n",
            b"{\"op\":\"done\",\"summary\":3}\n",
            b"{\"op\":\"done\",\"summary\":\"x\"}\n{}\n",
            b"{\"op\":\"done\",\"summary\":\"x\",\"extra\":\"y\"}\n",
            b"{\"op\":\"grant\",\"kind\":\"fs\",\"peer\":\"10.0.2.100:80\"}\n",
            b"{\"op\":\"done\",\"summary\":\"a\x01b\"}\n",
            b"{\"op\":\"done\",\"summary\":\"\xff\"}\n",
            b"{\"op\":\"done\",\"summary\":\"\\uD800\"}\n",
            b"{\"op\":\"done\",\"summary\":\"\\uD800A\"}\n",
            b"{\"op\":\"done\",\"summary\":\"\\uD800DC00\"}\n",
            b"{\"op\":\"done\",\"summary\":\"\\uD800\\u0041\"}\n",
            b"{\"op\":\"done\",\"summary\":\"\\uD800\\uE000\"}\n",
            b"{\"op\":\"done\",\"summary\":\"\\u+041\"}\n",
            summary_257.as_bytes(),
            bad_tool_upper.as_bytes(),
            bad_tool_long.as_bytes(),
            bad_hash_short.as_bytes(),
            bad_hash_nonhex.as_bytes(),
            bad_hash_upper.as_bytes(),
        ] {
            assert!(parse(bad).is_none(), "expected None for {:?}", core::str::from_utf8(bad));
        }
        assert_eq!(parse(b"{\"op\":\"done\",\"summary\":\"a\\uD83D\\uDE00\"}\n"), Some(Request::Done("a😀".into())));
        assert_eq!(
            parse(b"{\"op\":\"done\",\"summary\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"}\n"),
            Some(Request::Done("\"\\/\x08\x0c\n\r\t".into()))
        );
    }

    #[test]
    fn agent_peer_tool_and_prompt_are_exact() {
        let peer = Peer::parse("10.0.2.100:80").unwrap();
        assert_eq!(decimal::<u32>("0"), Some(0));
        assert_eq!(decimal::<u32>("42"), Some(42));
        for bad in ["", "+1", "-1", "00", "01", "007", "1a"] {
            assert_eq!(decimal::<u32>(bad), None, "{bad}");
        }
        for bad in [
            "10.0.2.100:0",
            "10.0.2.100/32:80",
            "10.0.2.100:80-90",
            "10.0.2.100:80/udp",
            "010.0.2.100:80",
            "localhost:80",
            "256.1.1.1:80",
            "1.2.3:80",
            "1.2.3.4.5:80",
            "1.2.3.4:+80",
            "0.0.0.0:80",
            "255.255.255.255:80",
            "224.0.0.1:80",
            "239.255.255.255:80",
            "127.0.0.1:80",
            "127.255.255.254:80",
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
        assert_eq!(escaped(b"a\x1b[2J\r\0\\\x7f\x9b\xe2\x80\xae"), "a\\x1b[2J\\x0d\\x00\\x5c\\x7f\\x9b\\xe2\\x80\\xae");
    }

    #[test]
    fn agent_output_lines_escapes_splits_at_512_and_flushes_tail() {
        let mut lines = OutputLines::new(3);
        let mut out = Vec::new();
        lines.push(b"a\x1b[2J\n", |s| out.push(s));
        let long = alloc::vec![b'x'; 600];
        lines.push(&long, |s| out.push(s));
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], "[agent 3] a\\x1b[2J");
        assert_eq!(out[1], format!("[agent 3] {}", "x".repeat(512)));
        lines.push(b"\x9b\xe2\x80\xae", |s| out.push(s));
        lines.finish(|s| out.push(s));
        assert_eq!(out.len(), 3);
        assert_eq!(out[2], format!("[agent 3] {}\\x9b\\xe2\\x80\\xae", "x".repeat(88)));
        // Empty finish emits nothing.
        lines.finish(|s| out.push(s));
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn agent_env_parser_validates_allowlist_duplicates_and_bounds() {
        let ok = b"   \t \n  # indented comment\n# comment\n\nANTHROPIC_API_KEY=sk-test\nANTHROPIC_MODEL=mock\n";
        assert_eq!(parse_env(ok), Ok(alloc::vec!["ANTHROPIC_API_KEY=sk-test", "ANTHROPIC_MODEL=mock"]));
        let key_only = b"ANTHROPIC_API_KEY=k\n";
        assert_eq!(parse_env(key_only), Ok(alloc::vec!["ANTHROPIC_API_KEY=k"]));
        let mut exact = alloc::vec![b'#'; LINE_LIMIT - key_only.len() - 1];
        exact.push(b'\n');
        exact.extend_from_slice(key_only);
        assert_eq!(exact.len(), LINE_LIMIT);
        assert!(parse_env(&exact).is_ok());
        exact.insert(0, b'#');
        assert_eq!(parse_env(&exact), Err("agent environment exceeds 4 KiB"));
        for bad in [
            b"".as_slice(),
            b"ANTHROPIC_MODEL=mock\n",
            b"ANTHROPIC_API_KEY=k\nNODE_OPTIONS=--inspect\n",
            b"ANTHROPIC_API_KEY=a\nANTHROPIC_API_KEY=b\n",
            b"ANTHROPIC_API_KEY=a\nANTHROPIC_MODEL=m1\nANTHROPIC_MODEL=m2\n",
            b"ANTHROPIC_API_KEY=\n",
            b"ANTHROPIC_API_KEY=a\nANTHROPIC_MODEL=\n",
            b"ANTHROPIC_API_KEY=a\0b\n",
            b"ANTHROPIC_API_KEY=k\r",
            b"ANTHROPIC_API_KEY=k\x1b\n",
            b"ANTHROPIC_API_KEY=k\x7f\n",
            b"ANTHROPIC_API_KEY=a\nANTHROPIC_MODEL=m\0n\n",
            b"ANTHROPIC_API_KEY\n",
            b"ANTHROPIC_API_KEY=\xff\n",
        ] {
            assert!(parse_env(bad).is_err(), "expected Err for {bad:?}");
        }
    }

    #[test]
    fn agent_steps_begin_commit_fail_and_undo_selection() {
        let mut steps = Steps::default();
        assert_eq!(select_undo::<&str>(&[], &steps), Err("no such step"));
        assert_eq!(select_undo(&["all"], &steps), Err("no such step"));
        // begin does not push or advance until commit.
        assert_eq!(steps.begin(), Some(1));
        assert_eq!(steps.count(), 0);
        assert_eq!(steps.snapshot(1), None);
        assert_eq!(steps.begin(), Some(1));
        steps.commit(10);
        steps.commit(20);
        steps.commit(30);
        assert_eq!(steps.count(), 3);
        assert_eq!(steps.begin(), Some(4));
        assert_eq!(select_undo::<&str>(&[], &steps), Ok((3, 30)));
        assert_eq!(select_undo(&["all"], &steps), Ok((1, 10)));
        assert_eq!(select_undo(&["1"], &steps), Ok((1, 10)));
        assert_eq!(select_undo(&["2"], &steps), Ok((2, 20)));
        assert_eq!(select_undo(&["3"], &steps), Ok((3, 30)));
        assert_eq!(select_undo(&["0"], &steps), Err("no such step"));
        assert_eq!(select_undo(&["4"], &steps), Err("no such step"));
        assert_eq!(select_undo(&["02"], &steps), Err("expected step K or all"));
        assert_eq!(select_undo(&["1", "2"], &steps), Err("expected undo [K|all]"));
        // fail latches permanently while keeping committed snapshots visible for undo.
        steps.fail();
        assert_eq!(steps.begin(), None);
        assert_eq!(steps.snapshot(2), Some(20));
        assert_eq!(select_undo::<&str>(&[], &steps), Ok((3, 30)));
    }

    #[test]
    fn agent_sixty_steps_and_no_more() {
        assert!(can_start(0, 64));
        assert!(can_start(3, 64));
        assert!(!can_start(4, 64));
        assert!(!can_start(64, 64));
        assert!(!can_start(usize::MAX, 64));
        assert!(can_start(0, 61));
        assert!(!can_start(0, 60));
        let mut steps = Steps::default();
        for k in 1..=60 {
            assert_eq!(steps.begin(), Some(k));
            steps.commit(k as u32);
        }
        assert_eq!(steps.count(), 60);
        assert_eq!(steps.snapshot(60), Some(60));
        assert_eq!(steps.snapshot(61), None);
        assert_eq!(steps.begin(), None);
    }
}
