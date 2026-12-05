//! Bounded audit inspection with escaped payloads and explicit trusted anchors.

use super::Ctx;
use crate::audit::{self, Error};
use alloc::string::String;
use lumen_audit::{Hex, parse_hash};

fn failure(ctx: &mut Ctx<'_>, command: &str, error: Error) {
    ctx.fail(format_args!("{command}: {error}"));
}

pub fn command(ctx: &mut Ctx<'_>, args: &[String]) {
    match args {
        [] => {
            match audit::records_last(16) {
                Ok(records) => {
                    if records.is_empty() {
                        let _ = writeln!(ctx.out, "audit: empty");
                    }
                    for record in records {
                        let _ = writeln!(
                            ctx.out,
                            "record {} time {} agent {} kind {} dropped {}",
                            record.seq(),
                            record.time(),
                            record.agent(),
                            record.kind().as_str(),
                            record.dropped()
                        );
                        // Count escaped columns, retaining as much readable text
                        // per line as possible without exceeding 160 columns.
                        let mut payload = record.body();
                        while !payload.is_empty() {
                            let mut width = 0;
                            let count = payload
                                .iter()
                                .take_while(|byte| {
                                    width += core::ascii::escape_default(**byte).len();
                                    width <= 149
                                })
                                .count();
                            let _ = writeln!(ctx.out, "  payload: {}", payload[..count].escape_ascii());
                            payload = &payload[count..];
                        }
                    }
                }
                Err(e) => failure(ctx, "audit", e),
            }
        }
        [sub] if sub == "head" => match audit::head() {
            Ok((head, failed)) => {
                let _ = write!(ctx.out, "audit: head {} {}", head.seq, Hex(head.hash));
                if let Some(error) = failed {
                    let _ = write!(ctx.out, " (appends refused: {error})");
                }
                let _ = writeln!(ctx.out);
            }
            Err(e) => failure(ctx, "audit head", e),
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
                Err(e) => failure(ctx, "audit verify", e),
            }
        }
        _ => ctx.fail("usage: audit [head | verify [HASH]]"),
    }
}
