//! Bounded audit inspection with escaped payloads and explicit trusted anchors.

use super::Ctx;
use crate::audit::{self, Error};
use alloc::string::String;
use lumen_audit::{Hex, parse_hash};

fn failure(ctx: &mut Ctx<'_>, error: Error) {
    match error {
        Error::Format(lumen_audit::Error::Corrupt { seq }) => ctx.fail(format_args!("audit verify: corrupt seq {seq}")),
        Error::Format(lumen_audit::Error::AnchorMismatch) => ctx.fail("audit verify: head mismatch"),
        other => ctx.fail(format_args!("audit: {other:?}")),
    }
}

pub fn command(ctx: &mut Ctx<'_>, args: &[String]) {
    match args {
        [] => {
            let head = match audit::head() {
                Ok(head) => head,
                Err(e) => return failure(ctx, e),
            };
            match audit::records(head.seq.saturating_sub(15).max(1)) {
                Ok(records) => {
                    if records.is_empty() {
                        let _ = writeln!(ctx.out, "audit: empty");
                    }
                    for record in records.into_iter().take(16) {
                        let payload = record.payload();
                        let (dropped, payload) = if payload.len() >= 8 {
                            (u64::from_le_bytes(payload[..8].try_into().unwrap()), &payload[8..])
                        } else {
                            (0, payload)
                        };
                        let _ = writeln!(
                            ctx.out,
                            "record {} time {} agent {} kind {} dropped {}",
                            record.seq,
                            record.time,
                            record.agent,
                            record.kind.as_str(),
                            dropped
                        );
                        // Worst-case escaping is four ASCII columns per byte; each
                        // payload line is at most 11 + 32 * 4 = 139 columns.
                        for chunk in payload.chunks(32) {
                            let mut escaped = String::new();
                            for byte in chunk {
                                for ascii in core::ascii::escape_default(*byte) {
                                    escaped.push(ascii as char);
                                }
                            }
                            let _ = writeln!(ctx.out, "  payload: {escaped}");
                        }
                    }
                }
                Err(e) => failure(ctx, e),
            }
        }
        [sub] if sub == "head" => match audit::head() {
            Ok(head) => {
                let _ = writeln!(ctx.out, "audit: head {} {}", head.seq, Hex(head.hash));
            }
            Err(e) => failure(ctx, e),
        },
        [sub, rest @ ..] if sub == "verify" && rest.len() <= 1 => {
            let anchor = match rest.first() {
                None => None,
                Some(text) => match parse_hash(text) {
                    Some(hash) => Some(hash),
                    None => return ctx.fail("audit verify: expected 64 hexadecimal digits"),
                },
            };
            match audit::verify(anchor) {
                Ok(head) => {
                    let _ = writeln!(ctx.out, "audit: verified {} head {}", head.seq, Hex(head.hash));
                }
                Err(e) => failure(ctx, e),
            }
        }
        _ => ctx.fail("usage: audit [head | verify [HASH]]"),
    }
}
