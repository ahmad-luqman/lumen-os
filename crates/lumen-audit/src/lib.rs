//! Software-only SHA-256 for the audit log (M11 C1 dependency #659).

#![no_std]

use sha2::{Digest, Sha256};

/// Return the SHA-256 digest of all of `data`, without allocating.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests;
