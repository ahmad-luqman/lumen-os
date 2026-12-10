use std::fmt::Write as _;
use std::path::Path;

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let target = std::env::var("TARGET").unwrap_or_default();
    // Only the bare-metal build uses our linker script; `cargo check` on the
    // host (e.g. from an editor) must not pick it up.
    if target == "x86_64-unknown-none" {
        println!("cargo:rustc-link-arg-bins=-T{dir}/linker.ld");
        println!("cargo:rustc-link-arg-bins=--no-pie");
    }
    println!("cargo:rerun-if-changed={dir}/linker.ld");
    let vdso = Path::new(&dir).join("../build/vdso/lumen-vdso.so");
    println!("cargo:rerun-if-changed={}", vdso.display());
    println!("cargo:rustc-env=LUMEN_VDSO={}", vdso.display());
    embed_apps(Path::new(&dir).join("../build/apps").as_path());
}

/// The longest app name: `app:<name>` fits in a thread's name
/// (`lumen_trace::ThreadName::MAX_LEN`, 15 bytes; `kernel/src/app.rs`
/// checks the two agree at compile time, `tools/new-app.sh` refuses longer).
const MAX_APP_NAME: usize = 11;

/// Embed the WASM apps `make apps` built (the layout: ARCHITECTURE section
/// 8, "Building and bundling") as `app::BUNDLED` and `app::TEST_APPS`, each
/// sorted by name, each an `App { name, thread, module }` (`thread` the
/// `app:<name>` string its thread is named with, made once here). A name
/// outside `[a-z0-9_-]`, longer than [`MAX_APP_NAME`] bytes, or in both
/// sets, fails the build; no build/apps at all (`make lint` runs before
/// `make build` in CI) gives empty lists, said in a warning, as does a
/// directory that can't be read.
fn embed_apps(apps: &Path) {
    println!("cargo:rerun-if-changed={}", apps.display());
    println!("cargo:rerun-if-changed={}", apps.join("tests").display());
    if !apps.is_dir() {
        println!("cargo:warning=no {} (run `make apps`): the kernel embeds no apps", apps.display());
    }
    let bundled = modules(apps);
    let tests = modules(&apps.join("tests"));
    for (name, _) in &bundled {
        assert!(!tests.iter().any(|(t, _)| t == name), "app {name} is both a bundled app and a test app");
    }
    let mut out = String::new();
    writeln!(out, "pub const MAX_APP_NAME: usize = {MAX_APP_NAME};").unwrap();
    for (list, set) in [("BUNDLED", &bundled), ("TEST_APPS", &tests)] {
        writeln!(out, "pub static {list}: &[App] = &[").unwrap();
        for (name, path) in set {
            println!("cargo:rerun-if-changed={}", path.display());
            writeln!(
                out,
                "    App {{ name: {name:?}, thread: \"app:{name}\", module: include_bytes!({:?}) }},",
                path.display().to_string()
            )
            .unwrap();
        }
        writeln!(out, "];").unwrap();
    }
    let dest = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("apps.rs");
    std::fs::write(dest, out).expect("writing apps.rs");
}

/// The `.wasm` files directly in `dir`, as (name, path), sorted by name.
/// A directory that isn't there is empty; one that can't be read, or an
/// entry that can't, is warned about.
fn modules(dir: &Path) -> Vec<(String, std::path::PathBuf)> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            println!("cargo:warning=can't read {}: {e}: the kernel embeds none of its apps", dir.display());
            return Vec::new();
        }
    };
    let mut found: Vec<_> = entries
        .filter_map(|entry| {
            entry.map_err(|e| println!("cargo:warning=can't read an entry of {}: {e}", dir.display())).ok()
        })
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "wasm"))
        .map(|p| {
            let name = p.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
            assert!(
                !name.is_empty()
                    && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'),
                "app name {name:?} ({}) isn't [a-z0-9_-]",
                p.display()
            );
            assert!(
                name.len() <= MAX_APP_NAME,
                "app name {name:?} ({}) is over {MAX_APP_NAME} bytes: its thread, app:<name>, wouldn't fit in a \
                 thread's name (15 bytes)",
                p.display()
            );
            let path = p.canonicalize().expect("an app's path");
            (name, path)
        })
        .collect();
    found.sort();
    found
}
