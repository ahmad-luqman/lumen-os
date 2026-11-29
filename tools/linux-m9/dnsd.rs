//! `dnsd`: loopback UDP DNS responder (A and AAAA for one name given on the
//! command line; `tests/scenarios/test_net.py`, ARCHITECTURE sections 7 and 15).
//!
//! Modeled on `tools/census/local_server.py`'s `dns_reply`: binds `127.0.0.1:53`,
//! prints `ready 127.0.0.1:53`, answers `IN A` and (when given) `IN AAAA` for
//! `<name>` (case-insensitive, echoing the original question bytes and `RD`
//! flag, ignoring EDNS0 additional records), returns NOERROR NODATA for other
//! types/classes on `<name>`, returns NXDOMAIN for every other name, and drops
//! truncated or compressed queries.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[macro_use]
mod common;

use common::*;
use core::ffi::c_int;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

const USAGE: &str = "usage: dnsd <name> <ipv4> [ipv6]";
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;
const DNS_TTL: u32 = 60;

struct ReplyMeta {
    len: usize,
    status: &'static str,
    qtype: u16,
    qname: [u8; 255],
    qname_len: usize,
}

#[unsafe(no_mangle)]
pub extern "C" fn main(argc: c_int, argv: *const *const u8) -> c_int {
    // SAFETY: musl supplies argc readable pointers to NUL-terminated arguments.
    let (args, n) = unsafe { common::args(argc, argv) };
    if n != 3 && n != 4 {
        say!("{USAGE}");
        return common::USAGE_EXIT;
    }
    let Some(name) = parse_name(args[1]) else {
        say!("dnsd: invalid name");
        return common::USAGE_EXIT;
    };
    let Some(ipv4) = core::str::from_utf8(args[2]).ok().and_then(|s| Ipv4Addr::from_str(s).ok()) else {
        say!("dnsd: invalid ipv4");
        return common::USAGE_EXIT;
    };
    let ipv6 = if n == 4 {
        match core::str::from_utf8(args[3]).ok().and_then(|s| Ipv6Addr::from_str(s).ok()) {
            Some(addr) => Some(addr),
            None => {
                say!("dnsd: invalid ipv6");
                return common::USAGE_EXIT;
            }
        }
    } else {
        None
    };

    let Ok(sock) = Socket::open(AF_INET, SOCK_DGRAM, IPPROTO_UDP) else {
        say!("dnsd: socket failed");
        return 1;
    };
    let reuse = sock.set_opt_raw(SOL_SOCKET, SO_REUSEADDR, &1i32.to_le_bytes());
    if reuse != 0 {
        say!("dnsd: SO_REUSEADDR failed ({reuse})");
    }
    let (bind_addr, bind_len) = loopback(false, 53);
    if sock.bind_raw(&bind_addr[..bind_len]).is_err() {
        say!("dnsd: bind 127.0.0.1:53 failed");
        return 1;
    }
    say!("ready 127.0.0.1:53");

    let mut query = [0u8; 1500];
    let mut reply = [0u8; 1500];
    loop {
        let mut peer = [0u8; 28];
        let (ret, msg_flags, peer_len) = sock.recvmsg_addr(&mut query, 0, &mut peer);
        if ret == EINTR {
            continue;
        }
        if ret < 0 {
            say!("dnsd: recvmsg failed ({ret})");
            return 1;
        }
        if (msg_flags & MSG_TRUNC as u32) != 0 {
            say!("dnsd: dropped truncated query");
            continue;
        }
        let meta = match build_reply(&query[..ret as usize], name, ipv4, ipv6, &mut reply) {
            Ok(meta) => meta,
            Err(reason) => {
                say!("dnsd: dropped malformed query ({reason})");
                continue;
            }
        };
        let addr_len = (peer_len as usize).min(peer.len());
        if addr_len > 0 {
            let sent = sock.sendto(&reply[..meta.len], 0, Some(&peer[..addr_len]));
            if sent < 0 {
                say!("dnsd: sendto failed ({sent})");
            } else {
                let qname = core::str::from_utf8(&meta.qname[..meta.qname_len]).unwrap_or("?");
                say!("dnsd: reply {} {} qtype={}", meta.status, qname, meta.qtype);
            }
        } else {
            say!("dnsd: dropped reply (missing peer address)");
        }
    }
}

/// Validate a DNS name argument (optional single trailing dot stripped).
fn parse_name(raw: &[u8]) -> Option<&[u8]> {
    let trimmed = raw.strip_suffix(b".").unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    for label in trimmed.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
    }
    Some(trimmed)
}

/// Build an RFC 1035 DNS reply in `out`, returning reply metadata or an error
/// reason for malformed, response (QR=1), or compressed queries.
fn build_reply(
    query: &[u8],
    target_name: &[u8],
    ipv4: Ipv4Addr,
    ipv6: Option<Ipv6Addr>,
    out: &mut [u8],
) -> Result<ReplyMeta, &'static str> {
    if query.len() < 12 {
        return Err("short header");
    }
    let txid = u16::from_be_bytes([query[0], query[1]]);
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if (flags & 0x8000) != 0 {
        return Err("QR=1");
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount < 1 {
        return Err("qdcount=0");
    }

    let mut off = 12usize;
    let mut expected = target_name.split(|&b| b == b'.');
    let mut name_matches = true;
    let mut terminated = false;
    let mut qname = [0u8; 255];
    let mut qname_len = 0usize;
    while off < query.len() {
        let len = query[off] as usize;
        off += 1;
        if len == 0 {
            terminated = true;
            break;
        }
        if (len & 0xC0) != 0 {
            return Err("compressed label");
        }
        if off + len > query.len() {
            return Err("truncated label");
        }
        let label = &query[off..off + len];
        off += len;
        if qname_len > 0 && qname_len < qname.len() {
            qname[qname_len] = b'.';
            qname_len += 1;
        }
        for &b in label {
            if qname_len < qname.len() {
                qname[qname_len] = if b.is_ascii_graphic() { b } else { b'?' };
                qname_len += 1;
            }
        }
        match expected.next() {
            Some(want) if label.eq_ignore_ascii_case(want) => {}
            _ => name_matches = false,
        }
    }
    if !terminated || off + 4 > query.len() {
        return Err("truncated question");
    }
    if expected.next().is_some() {
        name_matches = false;
    }

    let qtype = u16::from_be_bytes([query[off], query[off + 1]]);
    let qclass = u16::from_be_bytes([query[off + 2], query[off + 3]]);
    let question = &query[12..off + 4];

    let rd = flags & 0x0100;
    let base_flags = 0x8480 | rd; // QR=1, AA=1, RA=1, preserve RD
    let (status, rcode, ancount, rr_type, rdata_len): (&'static str, u16, u16, u16, usize) = if !name_matches {
        ("NXDOMAIN", 3, 0, 0, 0)
    } else if qclass == DNS_CLASS_IN && qtype == DNS_TYPE_A {
        ("NOERROR", 0, 1, DNS_TYPE_A, 4)
    } else if qclass == DNS_CLASS_IN && qtype == DNS_TYPE_AAAA && ipv6.is_some() {
        ("NOERROR", 0, 1, DNS_TYPE_AAAA, 16)
    } else {
        ("NODATA", 0, 0, 0, 0)
    };

    let answer_len = if ancount == 1 { 12 + rdata_len } else { 0 };
    let total = 12 + question.len() + answer_len;
    if total > out.len() {
        return Err("reply overflow");
    }

    out[0..2].copy_from_slice(&txid.to_be_bytes());
    out[2..4].copy_from_slice(&(base_flags | rcode).to_be_bytes());
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // qdcount
    out[6..8].copy_from_slice(&ancount.to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes()); // nscount
    out[10..12].copy_from_slice(&0u16.to_be_bytes()); // arcount
    out[12..12 + question.len()].copy_from_slice(question);

    if ancount == 1 {
        let mut pos = 12 + question.len();
        out[pos..pos + 2].copy_from_slice(&0xC00Cu16.to_be_bytes());
        pos += 2;
        out[pos..pos + 2].copy_from_slice(&rr_type.to_be_bytes());
        pos += 2;
        out[pos..pos + 2].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pos += 2;
        out[pos..pos + 4].copy_from_slice(&DNS_TTL.to_be_bytes());
        pos += 4;
        out[pos..pos + 2].copy_from_slice(&(rdata_len as u16).to_be_bytes());
        pos += 2;
        if rr_type == DNS_TYPE_A {
            out[pos..pos + 4].copy_from_slice(&ipv4.octets());
        } else if let Some(v6) = ipv6 {
            out[pos..pos + 16].copy_from_slice(&v6.octets());
        }
    }
    Ok(ReplyMeta { len: total, status, qtype, qname, qname_len })
}
