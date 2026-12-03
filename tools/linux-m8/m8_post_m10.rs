//! Static entry point for #640's post-M10-small-syscalls mode.
#![no_std]
#![no_main]
#[macro_use]
mod common;
mod post_m10;

#[link(name = "c")]
unsafe extern "C" {}

#[unsafe(no_mangle)]
pub extern "C" fn main(argc: i32, argv: *const *const u8) -> i32 {
    // SAFETY: musl supplies argc/argv on the initial stack for the program's life.
    let (args, n) = unsafe { common::args(argc, argv) };
    match &args[..n] {
        [_, b"post-m10-small-syscalls"] => post_m10::run(),
        [_, b"post-m10-image"] => post_m10::image(),
        _ => common::USAGE_EXIT,
    }
}
