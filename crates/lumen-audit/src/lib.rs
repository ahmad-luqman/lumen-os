//! Allocation-free audit records, hash chains and SHA-256 (M11 C1, #659/#660).

#![no_std]

use sha2::{Digest, Sha256};

/// Return the SHA-256 digest of all of `data`, without allocating.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests;

mod record;
pub use record::*;
