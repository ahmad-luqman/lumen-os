//! The runtime's ktests (#199): load refusals over hand-assembled modules,
//! a kill ending the app at a host call's entry however the call is made,
//! fuel, the code, memory and value-stack charges against the heap's
//! high-water mark, `trace_read`'s edges, `kill`'s lines, `launch`'s
//! refusals and the reaper; and #206's: the close grace's slice trigger, a
//! kill waking an app's window wait, the window calls' fuel (pixels,
//! glyphs, characters), a title capped before its copy and sanitised, the
//! launcher's list and every embedded app passing `precheck` (window calls
//! on `Desktop::without_screen`, through `AppCtx`'s ktest seam).
//!
//! The charge tests read the global heap's counters: they assume nothing
//! else allocates meanwhile (ktests run one at a time, no app runs, and
//! the other CPUs' threads are idle in the ktest kernel). A test that
//! launches an app waits for it to be reaped before it returns.

use super::modules::{self, leb128};
use super::runtime::{self, AppState, Phase};
use super::{BUNDLED, TEST_APPS, host};
use crate::desktop::{Animating, Wait};
use crate::mm::heap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;
use lumen_app_api::end::{EndReason, Outcome};
use lumen_app_api::host::{FUNCTIONS, MODULE, Ty};
use lumen_app_api::layout::{Canvas, Rect as LRect, TextDraw};
use lumen_app_api::limits::{
    APP_OVERHEAD, BYTE_FUEL, CALL_FUEL, CLOSE_GRACE_SLICES, CODE_FACTOR, EVENT_FUEL, LOG_FUEL, MEMORY_PAGES,
    MODULE_BYTES, PAGE_BYTES, PIXEL_FUEL, SLICE_FUEL, STORE_BYTES, SURFACES, TABLE_ELEMENTS, TEXT_CHAR_FUEL,
    VALUE_STACK_BYTES,
};
use lumen_app_api::{Error, Grants, manifest, text};
use wasmi::{Engine, Linker, Module, Store};

// --- A small module builder: just what the cases need. ---

fn leb(n: u32) -> Vec<u8> {
    let mut out = Vec::new();
    leb128(&mut out, n);
    out
}

fn name(s: &str) -> Vec<u8> {
    let mut out = leb(s.len() as u32);
    out.extend_from_slice(s.as_bytes());
    out
}

/// A section: its id, its size, its body.
fn frame(id: u8, body: &[u8]) -> Vec<u8> {
    [vec![id], leb(body.len() as u32), body.to_vec()].concat()
}

/// A section of `items`, counted.
fn section(id: u8, items: &[Vec<u8>]) -> Vec<u8> {
    frame(id, &[leb(items.len() as u32), items.concat()].concat())
}

fn custom(section_name: &str, payload: &[u8]) -> Vec<u8> {
    frame(0, &[name(section_name), payload.to_vec()].concat())
}

/// A memory's (or table's) limits: `min`, and `max` if any.
fn limits(min: u32, max: Option<u32>) -> Vec<u8> {
    match max {
        Some(max) => [vec![0x01], leb(min), leb(max)].concat(),
        None => [vec![0x00], leb(min)].concat(),
    }
}

/// A function type's bytes.
fn func_type(params: &[u8], results: &[u8]) -> Vec<u8> {
    [vec![0x60], leb(params.len() as u32), params.to_vec(), leb(results.len() as u32), results.to_vec()].concat()
}

/// A host function's signature as a function type's bytes.
fn host_type(params: &[Ty], results: &[Ty]) -> Vec<u8> {
    let val = |t: &Ty| match t {
        Ty::I32 => 0x7f,
        Ty::I64 => 0x7e,
    };
    func_type(&params.iter().map(val).collect::<Vec<_>>(), &results.iter().map(val).collect::<Vec<_>>())
}

/// What a test module holds; [`Spec::bytes`] assembles it.
#[derive(Clone)]
struct Spec {
    /// Types past the first two (`lumen_main`'s, `[] -> []`): index 2 on.
    types: Vec<Vec<u8>>,
    /// Imports' bytes (module, name, description).
    imports: Vec<Vec<u8>>,
    /// How many of `imports` are functions (they come first in the
    /// function index space).
    func_imports: u32,
    /// The function `lumen_main` exports: `None`, the first one defined
    /// (index `func_imports`).
    main_export: Option<u32>,
    memories: Vec<(u32, Option<u32>)>,
    tables: Vec<(u32, Option<u32>)>,
    /// `lumen_main`'s type: results (`[i32]` normally).
    main_results: Vec<u8>,
    export_memory: bool,
    export_main: bool,
    start: bool,
    /// `lumen_main`'s locals (their vector's bytes: none by default).
    locals: Vec<u8>,
    /// `lumen_main`'s body (without locals or `end`).
    body: Vec<u8>,
    manifests: Vec<&'static [u8]>,
    /// A custom section of this many bytes, to pass a size limit.
    padding: usize,
}

impl Default for Spec {
    fn default() -> Spec {
        Spec {
            types: Vec::new(),
            imports: Vec::new(),
            func_imports: 0,
            main_export: None,
            memories: vec![(1, Some(1))],
            tables: Vec::new(),
            main_results: vec![0x7f],
            export_memory: true,
            export_main: true,
            start: false,
            locals: vec![0x00],
            body: vec![0x41, 0x00], // i32.const 0
            manifests: vec![b"caps="],
            padding: 0,
        }
    }
}

const FUNC_TYPE_MAIN: u8 = 0; // [] -> results
const FUNC_TYPE_NONE: u8 = 1; // [] -> []

impl Spec {
    /// A spec importing these `lumen` functions (types 2.., in order).
    fn importing(names: &[&str]) -> Spec {
        let mut s = Spec::default();
        for (i, n) in names.iter().enumerate() {
            let f = lumen_app_api::host::lookup(n).expect("a host function");
            s.types.push(host_type(f.params, f.results));
            s.imports.push(func_import(MODULE, n, 2 + i as u8));
        }
        s.func_imports = names.len() as u32;
        s
    }

    fn bytes(&self) -> Vec<u8> {
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        let main_ty = func_type(&[], &self.main_results);
        let types = [vec![main_ty, func_type(&[], &[])], self.types.clone()].concat();
        m.extend(section(1, &types));
        if !self.imports.is_empty() {
            m.extend(section(2, &self.imports));
        }
        // Functions: lumen_main (type 0), and a start function (type 1).
        let funcs =
            if self.start { vec![vec![FUNC_TYPE_MAIN], vec![FUNC_TYPE_NONE]] } else { vec![vec![FUNC_TYPE_MAIN]] };
        m.extend(section(3, &funcs));
        if !self.tables.is_empty() {
            let tables: Vec<Vec<u8>> =
                self.tables.iter().map(|&(min, max)| [vec![0x70], limits(min, max)].concat()).collect();
            m.extend(section(4, &tables));
        }
        if !self.memories.is_empty() {
            let mems: Vec<Vec<u8>> = self.memories.iter().map(|&(min, max)| limits(min, max)).collect();
            m.extend(section(5, &mems));
        }
        let mut exports = Vec::new();
        if self.export_memory {
            exports.push([name("memory"), vec![0x02, 0x00]].concat());
        }
        if self.export_main {
            exports.push([name("lumen_main"), vec![0x00], leb(self.main_export.unwrap_or(self.func_imports))].concat());
        }
        m.extend(section(7, &exports));
        if self.start {
            m.extend(frame(8, &leb(self.func_imports + 1)));
        }
        let main_body = [self.locals.clone(), self.body.clone(), vec![0x0b]].concat();
        let mut bodies = vec![[leb(main_body.len() as u32), main_body].concat()];
        if self.start {
            bodies.push(vec![0x02, 0x00, 0x0b]);
        }
        m.extend(section(10, &bodies));
        for manifest in &self.manifests {
            m.extend(custom(manifest::SECTION, manifest));
        }
        if self.padding > 0 {
            m.extend(custom("padding", &vec![0; self.padding]));
        }
        m
    }
}

/// An import of `module.field`, a function of type `ty`.
fn func_import(module: &str, field: &str, ty: u8) -> Vec<u8> {
    [name(module), name(field), vec![0x00, ty]].concat()
}

/// A test app's state (not in the table; non-zero id so it never collides with
/// the shell/kernel owner id `0`).
fn test_state() -> Arc<AppState> {
    use core::sync::atomic::{AtomicU64, Ordering};
    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);
    Arc::new(AppState::new(NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed), "test"))
}

/// `bytes` loaded on this thread for `state`, holding `grants`.
fn load_as(
    bytes: &[u8],
    state: &Arc<AppState>,
    grants: Grants,
) -> Result<(Store<runtime::AppCtx>, wasmi::TypedFunc<(), i32>), &'static str> {
    runtime::load(bytes, runtime::new_ctx(state.clone(), grants, Vec::new())).map_err(|_| "the module didn't load")
}

/// An `i32.const` of `n` (signed LEB128).
fn i32_const(n: i32) -> Vec<u8> {
    let mut out = vec![0x41];
    let mut n = n as i64;
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if (n == 0 && b & 0x40 == 0) || (n == -1 && b & 0x40 != 0) {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

/// `call f` (a function index below 64: one byte).
fn call(f: u8) -> Vec<u8> {
    debug_assert!(f < 64);
    vec![0x10, f]
}

/// `local.get i`, `local.set i` (an index below 64).
fn local_get(i: u8) -> Vec<u8> {
    vec![0x20, i]
}

fn local_set(i: u8) -> Vec<u8> {
    vec![0x21, i]
}

/// `drop`.
const DROP: u8 = 0x1a;

/// `i32.const` of each of `ns`, in order: a call's arguments.
fn args(ns: &[i32]) -> Vec<u8> {
    ns.iter().flat_map(|&n| i32_const(n)).collect()
}

/// What `run` does with a module before its thread runs it, then the load
/// itself (on this thread): the reason it is refused, if it is.
fn try_load(bytes: &[u8]) -> Result<(), String> {
    runtime::precheck(bytes)?;
    runtime::load(bytes, runtime::new_ctx(test_state(), Grants::log(), Vec::new())).map(|_| ())
}

crate::ktest!(
    fn load_refuses_bad_modules() {
        crate::kassert!(try_load(&Spec::default().bytes()).is_ok());
        // (what, the module, a part of the reason it must give)
        let mut cases: Vec<(&str, Spec, &str)> = Vec::new();
        let mut add = |what, why, f: &dyn Fn(&mut Spec)| {
            let mut s = Spec::default();
            f(&mut s);
            cases.push((what, s, why));
        };
        add("an import from another module", "import env.f: only `lumen` imports", &|s| {
            s.imports = vec![func_import("env", "f", FUNC_TYPE_MAIN)];
            s.func_imports = 1;
        });
        add("an unknown lumen name", "import lumen.nope: no such host function", &|s| {
            s.imports = vec![func_import("lumen", "nope", FUNC_TYPE_MAIN)];
            s.func_imports = 1;
        });
        add("a lumen name with another signature", "import lumen.log: another signature", &|s| {
            s.imports = vec![func_import("lumen", "log", FUNC_TYPE_MAIN)];
            s.func_imports = 1;
        });
        add("an imported memory", "import lumen.mem: not a function", &|s| {
            // Its only memory, so this isn't a second memory too.
            s.imports = vec![[name("lumen"), name("mem"), vec![0x02], limits(1, Some(1))].concat()];
            s.memories = vec![];
        });
        add("an imported table", "import lumen.t: not a function", &|s| {
            s.imports = vec![[name("lumen"), name("t"), vec![0x01, 0x70], limits(1, None)].concat()]
        });
        add("an imported global", "import lumen.g: not a function", &|s| {
            s.imports = vec![[name("lumen"), name("g"), vec![0x03, 0x7f, 0x00]].concat()]
        });
        add("a second memory", "not valid: ", &|s| s.memories = vec![(1, Some(1)), (1, Some(1))]);
        add("a second table", "table", &|s| s.tables = vec![(1, Some(1)), (1, Some(1))]);
        add("a start section", "not valid: ", &|s| s.start = true);
        add("no memory export", "no export memory", &|s| s.export_memory = false);
        add("no lumen_main", "no export lumen_main", &|s| s.export_main = false);
        add("lumen_main of another signature", "export lumen_main: not [] -> [i32]", &|s| {
            s.main_results = vec![];
            s.body = vec![];
        });
        add("a memory without a maximum", "memory: not fixed", &|s| s.memories = vec![(1, None)]);
        add("a maximum unlike its initial size", "memory: not fixed", &|s| s.memories = vec![(1, Some(2))]);
        add("past MEMORY_PAGES", "memory: 257 pages, past 256", &|s| {
            s.memories = vec![(MEMORY_PAGES as u32 + 1, Some(MEMORY_PAGES as u32 + 1))]
        });
        add("past TABLE_ELEMENTS", "table", &|s| s.tables = vec![(TABLE_ELEMENTS as u32 + 1, None)]);
        add("no manifest", "no lumen.manifest section", &|s| s.manifests = vec![]);
        add("two manifests", "two lumen.manifest sections", &|s| s.manifests = vec![b"caps=", b"caps="]);
        add("an unknown grant", "the manifest names an unknown grant `log`", &|s| s.manifests = vec![b"caps=log"]);
        add("past MODULE_BYTES", "too big (", &|s| s.padding = MODULE_BYTES);
        // Well framed, with a manifest, but `lumen_main` leaves an i64
        // where it returns an i32: wasmi's validation refuses it.
        add("invalid wasm", "not valid: ", &|s| s.body = vec![0x42, 0x00]);

        // Each case twice: the first refusal may allocate for good (the
        // log's line, a lazily built table), the second must leave the heap
        // as it found it.
        let mut wrong = 0;
        let mut leaked = 0;
        for (what, spec, want) in &cases {
            let bytes = spec.bytes();
            let reason = try_load(&bytes).err();
            let before = heap::stats().used;
            let again = try_load(&bytes);
            drop(again);
            let after = heap::stats().used;
            drop(bytes);
            let why = reason.unwrap_or_else(|| String::from("ACCEPTED"));
            crate::ktest::diag(format_args!("{what}: {why}"));
            if !why.contains(want) {
                crate::ktest::diag(format_args!("{what}: wanted {want:?}"));
                wrong += 1;
            }
            if after != before {
                crate::ktest::diag(format_args!("{what}: heap used {before} before, {after} after"));
                leaked += 1;
            }
        }
        crate::kassert_eq!(wrong, 0);
        crate::kassert_eq!(leaked, 0);
        Ok(())
    }
);

/// Instantiate `bytes` against `define`'s functions alone (no checks of
/// ours): whether wasmi links it.
fn links(bytes: &[u8]) -> bool {
    let engine = Engine::new(&runtime::app_config());
    let Ok(module) = Module::new(&engine, bytes) else { return false };
    let mut linker = Linker::new(&engine);
    if host::define(&mut linker).is_err() {
        return false;
    }
    let mut store = Store::new(&engine, runtime::new_ctx(test_state(), Grants::log(), Vec::new()));
    linker.instantiate_and_start(&mut store, &module).is_ok()
}

crate::ktest!(
    fn every_host_function_is_defined_as_listed() {
        // A module importing every one with its listed signature links
        // (wasmi matches each import's name and type against `define`'s).
        let names: Vec<&str> = FUNCTIONS.iter().map(|f| f.name).collect();
        crate::kassert!(links(&Spec::importing(&names).bytes()));
        crate::kassert!(try_load(&Spec::importing(&names).bytes()).is_ok());
        // Which it would not with another type, or a name `define` lacks.
        let mut wrong_type = Spec::importing(&["args_len"]);
        wrong_type.types = vec![host_type(&[Ty::I32], &[Ty::I32])];
        crate::kassert!(!links(&wrong_type.bytes()));
        // (A name no host function has: its type is `args_len`'s, so only
        // the name can refuse it.)
        let mut unknown = Spec::importing(&["args_len"]);
        unknown.imports = vec![func_import(MODULE, "nope", 2)];
        crate::kassert!(!links(&unknown.bytes()));
        Ok(())
    }
);

/// `lumen_main` calling `args_len` (`[] -> [i32]`, like `lumen_main`):
/// by `call`, by `return_call`, or `lumen_main` the import itself.
fn probes() -> [(&'static str, Spec); 3] {
    let call = Spec { body: vec![0x10, 0x00], ..Spec::importing(&["args_len"]) };
    let tail = Spec { body: vec![0x12, 0x00], ..Spec::importing(&["args_len"]) };
    let exported = Spec { main_export: Some(0), ..Spec::importing(&["args_len"]) };
    [("call", call), ("return_call", tail), ("an exported import", exported)]
}

crate::ktest!(
    fn a_kill_at_a_host_call_is_never_a_trap() {
        for (how, spec) in probes() {
            let bytes = spec.bytes();
            // Without a kill: args_len's 0 is lumen_main's result.
            let (mut store, main) = load_as(&bytes, &test_state(), Grants::log())?;
            let ended = runtime::run_slices(&mut store, main);
            crate::ktest::diag(format_args!("{how}: {}", ended.what()));
            crate::kassert_eq!(ended, EndReason::Exited(0));
            // With the kill flag set: the call's entry ends the app, and
            // it's a kill however wasmi hands the host error back.
            let state = test_state();
            let (mut store, main) = load_as(&bytes, &state, Grants::log())?;
            state.ask_kill();
            let ended = runtime::run_slices(&mut store, main);
            crate::ktest::diag(format_args!("{how}, killed: {}", ended.what()));
            crate::kassert_eq!(ended, EndReason::Killed);
        }
        Ok(())
    }
);

crate::ktest!(
    fn a_kill_at_a_resume_is_never_a_trap() {
        // A loop past a slice's fuel, then `return_call args_len` from
        // `lumen_main`'s frame, in the last slice: a host error there comes
        // back from `resume` as a plain error.
        let mut body = [i32_const(300_000), vec![0x21, 0x00]].concat(); // local.set 0
        body.extend([0x03, 0x40, 0x20, 0x00, 0x41, 0x01, 0x6b, 0x22, 0x00, 0x0d, 0x00, 0x0b]); // loop: i -= 1 while i
        body.extend([0x12, 0x00]); // return_call args_len
        let spec = Spec { locals: vec![0x01, 0x01, 0x7f], body, ..Spec::importing(&["args_len"]) };
        let bytes = spec.bytes();
        // Unkilled: it ends `exited with 0`, after some slices.
        let state = test_state();
        let (mut store, main) = load_as(&bytes, &state, Grants::log())?;
        crate::kassert_eq!(runtime::run_slices(&mut store, main), EndReason::Exited(0));
        let slices = state.slices();
        crate::ktest::diag(format_args!("unkilled: {slices} slices"));
        crate::kassert!(slices >= 2);
        // The kill flag set just before the last resume: `killed`.
        let state = test_state();
        let (mut store, main) = load_as(&bytes, &state, Grants::log())?;
        state.kill_at_resume.store(slices - 1, core::sync::atomic::Ordering::Release);
        crate::kassert_eq!(runtime::run_slices(&mut store, main), EndReason::Killed);
        crate::kassert_eq!(state.slices(), slices);
        Ok(())
    }
);

crate::ktest!(
    fn host_calls_cost_fuel_however_many_in_one_block() {
        // 2 × SLICE_FUEL / CALL_FUEL calls to args_len in one block (wasmi
        // checks fuel only where a block starts): at least two slices, and
        // every call charged.
        let n = 2 * SLICE_FUEL / CALL_FUEL;
        let body: Vec<u8> = (0..n).flat_map(|_| [0x10, 0x00, 0x1a]).chain([0x41, 0x00]).collect();
        let state = test_state();
        let (mut store, main) =
            load_as(&Spec { body, ..Spec::importing(&["args_len"]) }.bytes(), &state, Grants::log())?;
        crate::kassert_eq!(runtime::run_slices(&mut store, main), EndReason::Exited(0));
        crate::ktest::diag(format_args!("{n} args_len: {} slices, {} fuel", state.slices(), state.fuel()));
        crate::kassert!(state.slices() >= 2);
        crate::kassert!(state.fuel() >= n * CALL_FUEL);
        // TRACE `log`s of 60 bytes in one block: their extra fuel past a
        // slice's end carried into the next.
        let per = CALL_FUEL + LOG_FUEL + 60 * BYTE_FUEL;
        let m = 2 * SLICE_FUEL / per + 1;
        let mut body = vec![0x41, 0x01, 0x10, 0x00, 0x21, 0x00]; // the log handle into local 0
        for _ in 0..m {
            body.extend([0x20, 0x00, 0x41, 0x05, 0x41, 0x00, 0x41, 60, 0x10, 0x01, 0x1a]);
        }
        body.extend([0x41, 0x00]);
        let spec = Spec { locals: vec![0x01, 0x01, 0x7f], body, ..Spec::importing(&["handle_find", "log"]) };
        let state = test_state();
        let (mut store, main) = load_as(&spec.bytes(), &state, Grants::log())?;
        crate::kassert_eq!(runtime::run_slices(&mut store, main), EndReason::Exited(0));
        crate::ktest::diag(format_args!("{m} logs: {} slices, {} fuel", state.slices(), state.fuel()));
        crate::kassert!(state.slices() >= 2);
        crate::kassert!(state.fuel() >= m * per + CALL_FUEL);
        Ok(())
    }
);

/// Run `bytes`' `lumen_main` once with a slice's fuel, holding `grants`,
/// after `prep` on its store: its result and the fuel it used.
fn fuel_used(
    bytes: &[u8],
    grants: Grants,
    prep: impl FnOnce(&mut Store<runtime::AppCtx>),
) -> Result<(i32, u64), &'static str> {
    let (mut store, main) = load_as(bytes, &test_state(), grants)?;
    prep(&mut store);
    store.set_fuel(SLICE_FUEL).map_err(|_| "no fuel")?;
    let result = main.call(&mut store, ()).map_err(|_| "lumen_main trapped")?;
    Ok((result, SLICE_FUEL - store.get_fuel().map_err(|_| "no fuel")?))
}

crate::ktest!(
    fn host_calls_charge_their_fuel() {
        // 50 calls to args_len, each `call 0; drop`: each costs CALL_FUEL,
        // far more than the module's own instructions.
        let n = 50u64;
        let body: Vec<u8> = (0..n).flat_map(|_| [0x10, 0x00, 0x1a]).chain([0x41, 0x00]).collect();
        let (_, used) = fuel_used(&Spec { body, ..Spec::importing(&["args_len"]) }.bytes(), Grants::log(), |_| {})?;
        crate::ktest::diag(format_args!("{n} args_len calls: {used} fuel"));
        crate::kassert!(used >= n * CALL_FUEL);
        // handle_find(Log), then one `log` of 60 bytes (NULs, at TRACE so
        // nothing prints): two calls, the line and its bytes. (Each
        // `i32.const` below 64, a one-byte signed LEB128.)
        let log = |level: u8| {
            let body = vec![0x41, 0x01, 0x10, 0x00, 0x41, level, 0x41, 0x00, 0x41, 60, 0x10, 0x01];
            Spec { body, ..Spec::importing(&["handle_find", "log"]) }.bytes()
        };
        let (result, used) = fuel_used(&log(5), Grants::log(), |_| {})?;
        crate::ktest::diag(format_args!("a 60-byte log: {result}, {used} fuel"));
        crate::kassert_eq!(result, 0);
        crate::kassert!(used >= 2 * CALL_FUEL + LOG_FUEL + 60 * BYTE_FUEL);
        // A refused one (level 0) still costs its call, and no line.
        let (result, used) = fuel_used(&log(0), Grants::log(), |_| {})?;
        crate::ktest::diag(format_args!("a refused log: {result}, {used} fuel"));
        crate::kassert_eq!(result, Error::BadArgument.returned());
        crate::kassert!((2 * CALL_FUEL..2 * CALL_FUEL + LOG_FUEL).contains(&used));
        // Bad UTF-8: refused, its copy paid for, no line.
        let bad = |store: &mut Store<runtime::AppCtx>| {
            let memory = store.data().memory.expect("a memory");
            memory.data_mut(store)[..60].fill(0xff);
        };
        let (result, used) = fuel_used(&log(5), Grants::log(), bad)?;
        crate::ktest::diag(format_args!("a bad UTF-8 log: {result}, {used} fuel"));
        crate::kassert_eq!(result, Error::BadArgument.returned());
        crate::kassert!((2 * CALL_FUEL + 60 * BYTE_FUEL..2 * CALL_FUEL + LOG_FUEL).contains(&used));
        // trace_read: EVENT_FUEL per event copied (room for 10).
        let cpu = crate::arch::cpu_index() as i32;
        let len = (lumen_app_api::trace::HEADER_SIZE + 10 * lumen_app_api::trace::EVENT_SIZE) as i32;
        let body = [
            vec![0x41, 0x05, 0x10, 0x00], // handle_find(Trace)
            vec![0x41, 0x00],             // stream 0
            i32_const(cpu),
            vec![0x42, 0x00, 0x41, 0x00], // since 0, buf 0
            i32_const(len),
            vec![0x10, 0x01], // trace_read
        ]
        .concat();
        let spec = Spec { body, ..Spec::importing(&["handle_find", "trace_read"]) };
        let (copied, used) = fuel_used(&spec.bytes(), Grants::log().with(lumen_app_api::Grant::Trace), |_| {})?;
        crate::ktest::diag(format_args!("a trace_read: {copied} events, {used} fuel"));
        crate::kassert!(copied > 0);
        crate::kassert!(used >= 2 * CALL_FUEL + copied as u64 * EVENT_FUEL);
        Ok(())
    }
);

crate::ktest!(
    fn a_kill_while_loading_runs_nothing() {
        let state = test_state();
        state.ask_kill();
        runtime::live(&probes()[0].1.bytes(), &state, Grants::log(), Vec::new());
        crate::kassert_eq!(state.outcome(), Some(Outcome::Ended(EndReason::Killed)));
        crate::kassert!(!state.ran());
        crate::kassert_eq!(state.slices(), 0);
        // What `run` sees, and prints, for it.
        crate::kassert_eq!(runtime::start_of(&state), runtime::Start::Ended(EndReason::Killed));
        crate::kassert_eq!(
            runtime::start_line("hello", 3, &runtime::Start::Ended(EndReason::Killed)),
            Some(Err(String::from("run: hello: killed")))
        );
        // And everything it loaded given back: a second time, the heap's
        // `used` unchanged.
        let again = test_state();
        again.ask_kill();
        let bytes = probes()[0].1.bytes();
        let before = heap::stats().used;
        runtime::live(&bytes, &again, Grants::log(), Vec::new());
        crate::kassert_eq!(heap::stats().used, before);
        Ok(())
    }
);

crate::ktest!(
    fn a_load_failure_is_kept_for_its_watcher() {
        // Watched (as `run` does): recorded, not logged, handed to the
        // watcher once.
        let state = test_state();
        runtime::live(&Spec { export_main: false, ..Spec::default() }.bytes(), &state, Grants::log(), Vec::new());
        let why = text::log_line("no export lumen_main");
        crate::kassert_eq!(state.outcome(), Some(Outcome::NotStarted(why.clone())));
        crate::kassert!(!state.ran());
        crate::kassert_eq!(state.stop_watching(), Some(why));
        crate::kassert_eq!(state.stop_watching(), None);
        Ok(())
    }
);

/// How many log lines in the kernel log's ring hold `text`.
fn logged(text: &str) -> usize {
    let mut buf = vec![0u8; 64 * 1024];
    let (n, _) = crate::klog::copy_recent(&mut buf);
    core::str::from_utf8(&buf[..n]).map_or(0, |s| s.lines().filter(|l| l.contains(text)).count())
}

crate::ktest!(
    fn a_load_failure_nobody_takes_is_logged_once() {
        let bad = Spec { export_main: false, ..Spec::default() }.bytes();
        let line = |id: u64| alloc::format!("WARN  app: test (app {id}) didn't start: no export lumen_main");
        // Nobody watching when it fails: its thread logs it.
        let state = Arc::new(AppState::new(9101, "test"));
        crate::kassert_eq!(state.stop_watching(), None);
        runtime::live(&bad, &state, Grants::log(), Vec::new());
        crate::kassert_eq!(logged(&line(9101)), 1);
        // Watched when it fails, then the watcher goes without taking it:
        // the watcher's drop logs it.
        let launched = runtime::Launched { state: Arc::new(AppState::new(9102, "test")) };
        runtime::live(&bad, &launched.state, Grants::log(), Vec::new());
        crate::kassert_eq!(logged(&line(9102)), 0);
        drop(launched);
        crate::kassert_eq!(logged(&line(9102)), 1);
        // `run`'s console closed: the failure isn't taken (nobody would see
        // it printed), so it is logged.
        let launched = runtime::Launched { state: Arc::new(AppState::new(9103, "test")) };
        runtime::live(&bad, &launched.state, Grants::log(), Vec::new());
        crate::kassert_eq!(runtime::stopped_by(&launched, "test", lumen_shell::Key::Closed), None);
        drop(launched);
        crate::kassert_eq!(logged(&line(9103)), 1);
        // The console closed before the load failed: `run`'s next pass
        // takes nothing, so it is logged.
        let launched = runtime::Launched { state: Arc::new(AppState::new(9105, "test")) };
        runtime::live(&bad, &launched.state, Grants::log(), Vec::new());
        crate::kassert!(runtime::start_seen(&launched.state, true).is_none());
        drop(launched);
        crate::kassert_eq!(logged(&line(9105)), 1);
        // `q`: `run` prints it, and it isn't logged.
        let launched = runtime::Launched { state: Arc::new(AppState::new(9104, "test")) };
        runtime::live(&bad, &launched.state, Grants::log(), Vec::new());
        crate::kassert_eq!(
            runtime::stopped_by(&launched, "test", lumen_shell::Key::Char('q')),
            Some(String::from("run: test: no export lumen_main"))
        );
        drop(launched);
        crate::kassert_eq!(logged(&line(9104)), 0);
        Ok(())
    }
);

crate::ktest!(
    fn run_prints_one_line_per_start() {
        use runtime::{Start, start_line};
        let why = text::log_line("no export lumen_main");
        let cases = [
            (Start::Started, Some(Ok("run: started hello as app 3"))),
            (Start::Failed(why), Some(Err("run: hello: no export lumen_main"))),
            (Start::Logged, Some(Err("run: hello: didn't start (see the log)"))),
            (Start::Ended(EndReason::Killed), Some(Err("run: hello: killed"))),
            (Start::Pending, None),
        ];
        for (start, want) in cases {
            let want = want.map(|r| r.map(String::from).map_err(String::from));
            crate::kassert_eq!(start_line("hello", 3, &start), want);
        }
        // Still loading, stopped by `q`: the kill hint.
        let launched = runtime::Launched { state: test_state() };
        let id = launched.state.id;
        crate::kassert_eq!(
            runtime::stopped_by(&launched, "hello", lumen_shell::Key::Char('q')),
            Some(alloc::format!("run: hello: still loading (kill {id} ends it)"))
        );
        Ok(())
    }
);

crate::ktest!(
    fn kill_says_where_the_app_is() {
        let ended = |outcome: Outcome| {
            let s = test_state();
            s.record(outcome);
            s.finish();
            runtime::kill_outcome(&s)
        };
        crate::kassert_eq!(ended(EndReason::Killed.into()), "killed");
        crate::kassert_eq!(ended(EndReason::Exited(0).into()), "had already ended: exited with 0");
        crate::kassert_eq!(
            ended(Outcome::NotStarted(text::log_line("memory: not fixed"))),
            "had already ended: didn't start: memory: not fixed"
        );
        // Each place, going through an app's phases forward.
        let s = test_state();
        let still = |place: &str| alloc::format!("still ending ({place})");
        crate::kassert_eq!(runtime::kill_outcome(&s), still("loading"));
        s.open_gate();
        crate::kassert_eq!(runtime::kill_outcome(&s), still("loading"));
        s.begin_running();
        crate::kassert_eq!(runtime::kill_outcome(&s), still("in a slice"));
        let waiting = s.waiting("time_sleep", || runtime::kill_outcome(&s));
        crate::kassert_eq!(waiting, still("in time_sleep"));
        crate::kassert_eq!(s.phase(), Phase::Running);
        // Killed, but its thread not yet done with it: still ending.
        s.record(EndReason::Killed);
        crate::kassert_eq!(runtime::kill_outcome(&s), still("ending"));
        s.finish();
        crate::kassert_eq!(runtime::kill_outcome(&s), "killed");
        Ok(())
    }
);

crate::ktest!(
    fn running_out_of_memory_is_not_enough_memory() {
        use wasmi::TrapCode;
        use wasmi::errors::{InstantiationError, MemoryError, TableError};
        // (Execution's stacks are infallible: a trap code isn't one of these.)
        // How wasmi says it, wherever it allocates fallibly.
        let oom = [
            wasmi::Error::from(MemoryError::OutOfSystemMemory),
            wasmi::Error::from(TableError::OutOfSystemMemory),
            wasmi::Error::from(InstantiationError::FailedToInstantiateMemory(MemoryError::OutOfSystemMemory)),
            wasmi::Error::from(InstantiationError::FailedToInstantiateTable(TableError::OutOfSystemMemory)),
        ];
        crate::kassert!(oom.iter().all(runtime::out_of_memory));
        let other = [
            wasmi::Error::from(MemoryError::OutOfBoundsGrowth),
            wasmi::Error::from(InstantiationError::FailedToInstantiateMemory(MemoryError::OutOfBoundsGrowth)),
            wasmi::Error::from(TrapCode::UnreachableCodeReached),
            wasmi::Error::from(TrapCode::OutOfSystemMemory),
        ];
        crate::kassert!(!other.iter().any(runtime::out_of_memory));
        // And the real path: a 16-page memory the heap refuses.
        let bytes = Spec { memories: vec![(16, Some(16))], ..Spec::default() }.bytes();
        heap::refuse_from(16 * PAGE_BYTES as usize);
        let refused = try_load(&bytes);
        heap::refuse_from(usize::MAX);
        crate::ktest::diag(format_args!("the memory refused: {refused:?}"));
        crate::kassert_eq!(refused, Err(String::from("not enough memory")));
        crate::kassert!(try_load(&bytes).is_ok());
        // And the translator's: a big body whose compiled code's buffer the
        // heap refuses past 128 KiB.
        let big = modules::large_body(60_000);
        heap::refuse_from(128 * 1024);
        let refused = runtime::load(&big, runtime::new_ctx(test_state(), Grants::log(), Vec::new())).map(|_| ());
        heap::refuse_from(usize::MAX);
        crate::ktest::diag(format_args!("compiling refused: {refused:?}"));
        crate::kassert_eq!(refused, Err(String::from("not enough memory")));
        Ok(())
    }
);

crate::ktest!(
    fn the_heaps_peak_follows_its_use() {
        let used = heap::stats().used;
        heap::reset_peak();
        crate::kassert_eq!(heap::peak(), used);
        let block = black_box(vec![0u8; 64 * 1024]);
        crate::kassert!(heap::peak() >= used + 64 * 1024);
        drop(block);
        crate::kassert_eq!(heap::stats().used, used);
        crate::kassert!(heap::peak() >= used + 64 * 1024);
        heap::reset_peak();
        crate::kassert_eq!(heap::peak(), used);
        Ok(())
    }
);

crate::ktest!(
    fn compiled_code_fits_its_charge() {
        let apps: Vec<_> = BUNDLED.iter().chain(TEST_APPS.iter()).collect();
        crate::kassert!(!apps.is_empty());
        let mut over = 0;
        for app in apps {
            let before = heap::stats().used;
            heap::reset_peak();
            let engine = Engine::new(&runtime::app_config());
            let module = Module::new(&engine, app.module).map_err(|_| "a bundled module didn't compile")?;
            let peak = heap::peak();
            drop(module);
            drop(engine);
            let grew = peak.saturating_sub(before) as u64;
            let charge = CODE_FACTOR * app.module.len() as u64;
            crate::ktest::diag(format_args!(
                "{}: {} bytes, peak {grew} over, charge {charge}",
                app.name,
                app.module.len()
            ));
            if grew > charge {
                over += 1;
            }
        }
        crate::kassert_eq!(over, 0);
        Ok(())
    }
);

crate::ktest!(
    fn a_fixed_memory_is_allocated_once() {
        // A 16-page fixed memory, and `lumen_main` returning
        // `memory.grow(1)`: -1, as the memory can't grow.
        let pages = 16u32;
        // i32.const 1, memory.grow 0
        let spec = Spec { memories: vec![(pages, Some(pages))], body: vec![0x41, 0x01, 0x40, 0x00], ..Spec::default() };
        let bytes = spec.bytes();
        let before = heap::stats().used;
        heap::reset_peak();
        let (mut store, main) = runtime::load(&bytes, runtime::new_ctx(test_state(), Grants::log(), Vec::new()))
            .map_err(|_| "the module didn't load")?;
        let grew = heap::peak().saturating_sub(before) as u64;
        let memory = u64::from(pages) * PAGE_BYTES;
        crate::ktest::diag(format_args!("instantiating: peak {grew} over, memory {memory}"));
        crate::kassert!(grew <= memory + APP_OVERHEAD);
        store.set_fuel(SLICE_FUEL).map_err(|_| "no fuel")?;
        // The first call allocates the value stack, whole: within its
        // charge beside the overhead.
        let before = heap::stats().used;
        heap::reset_peak();
        crate::kassert_eq!(main.call(&mut store, ()).map_err(|_| "lumen_main trapped")?, -1);
        let first = heap::peak().saturating_sub(before) as u64;
        crate::ktest::diag(format_args!("the first call: peak {first} over"));
        crate::kassert!(first <= VALUE_STACK_BYTES as u64 + APP_OVERHEAD);
        // Then the grow must allocate nothing.
        let used = heap::stats().used;
        heap::reset_peak();
        crate::kassert_eq!(main.call(&mut store, ()).map_err(|_| "lumen_main trapped")?, -1);
        crate::kassert_eq!(heap::stats().used, used);
        crate::kassert_eq!(heap::peak(), used);
        Ok(())
    }
);

crate::ktest!(
    fn the_value_stack_is_allocated_once_at_its_full_size() {
        // `depth(n)` recurses n deep (modules::LOOP), on an app's engine.
        let engine = Engine::new(&runtime::app_config());
        let module = Module::new(&engine, modules::LOOP).map_err(|_| "LOOP didn't compile")?;
        let mut store = Store::new(&engine, ());
        let instance = Linker::new(&engine).instantiate_and_start(&mut store, &module).map_err(|_| "no instance")?;
        let depth = instance.get_typed_func::<i32, i32>(&store, "depth").map_err(|_| "no depth")?;
        store.set_fuel(SLICE_FUEL).map_err(|_| "no fuel")?;
        // A shallow first call allocates the whole value stack.
        let before = heap::stats().used;
        heap::reset_peak();
        crate::kassert_eq!(depth.call(&mut store, 1).map_err(|_| "depth(1) trapped")?, 1);
        let first = heap::peak().saturating_sub(before);
        crate::ktest::diag(format_args!("depth(1): peak {first} over"));
        crate::kassert!(first >= VALUE_STACK_BYTES);
        // 900 deep the first time grows only wasmi's call stack (its
        // frames, within the store's part of the overhead), never the value
        // stack again ...
        let used = heap::stats().used;
        heap::reset_peak();
        crate::kassert_eq!(depth.call(&mut store, 900).map_err(|_| "depth(900) trapped")?, 900);
        let frames = heap::peak().saturating_sub(used) as u64;
        crate::ktest::diag(format_args!("depth(900): peak {frames} over"));
        crate::kassert!(frames <= STORE_BYTES);
        // ... and nothing at all after that.
        let used = heap::stats().used;
        heap::reset_peak();
        crate::kassert_eq!(depth.call(&mut store, 900).map_err(|_| "depth(900) trapped")?, 900);
        crate::kassert_eq!(heap::peak(), used);
        Ok(())
    }
);

crate::ktest!(
    fn trace_read_edges() {
        use lumen_app_api::limits::TRACE_EVENTS_PER_READ;
        use lumen_app_api::trace::{EVENT_SIZE, HEADER_SIZE, decode_event, decode_header};
        // CPU 1's ring, not the boot CPU's: lapping that one would break
        // the trace ktests that read the boot's events from it.
        const CPU: usize = 1;
        crate::kassert!(crate::sched::running_on(CPU));
        let cpu = CPU as i32;
        let one = HEADER_SIZE + EVENT_SIZE;
        // Too small, and exactly one event.
        crate::kassert_eq!(host::read_trace(0, cpu, 0, one - 1), Err(Error::BufferTooSmall));
        crate::kassert!(host::read_trace(0, cpu, 0, one).is_ok());
        // Unknown streams and CPUs, negative values.
        for (stream, c, since) in [(3, cpu, 0), (-1, cpu, 0), (0, -1, 0), (0, 99, 0), (0, cpu, -1)] {
            crate::kassert_eq!(host::read_trace(stream, c, since, one), Err(Error::BadArgument));
        }
        // Enough events on that CPU's main ring to pass one read's cap,
        // and to lap the ring, so a read from 0 has missed some: recorded
        // by a thread on it.
        let lap = crate::sched::spawn_on(CPU, "trace-lap", || {
            for i in 0..crate::trace::EVENTS as u64 + 10 {
                crate::ktrace!(crate::trace::Kind::Test, 0x199, i);
            }
        })
        .map_err(|_| "no thread on CPU 1")?;
        lap.join();
        // Every read: a header, then whole events numbered on from
        // `since + missed`, and `next` just past the last.
        let read = |since: u64, len: usize| -> Result<(usize, u64, u64), &'static str> {
            let bytes = host::read_trace(0, cpu, since as i64, len).map_err(|_| "a read failed")?;
            if bytes.len() < HEADER_SIZE || !(bytes.len() - HEADER_SIZE).is_multiple_of(EVENT_SIZE) {
                return Err("not a header and whole events");
            }
            let (next, missed) = decode_header(bytes[..HEADER_SIZE].try_into().unwrap());
            let copied = (bytes.len() - HEADER_SIZE) / EVENT_SIZE;
            for (i, e) in bytes[HEADER_SIZE..].as_chunks::<EVENT_SIZE>().0.iter().enumerate() {
                if decode_event(e).seq != since + missed + i as u64 {
                    return Err("events not numbered on from since + missed");
                }
            }
            if next != since + missed + copied as u64 {
                return Err("next isn't since + missed + copied");
            }
            Ok((copied, next, missed))
        };
        // Room for two: two copied.
        crate::kassert_eq!(read(0, HEADER_SIZE + 2 * EVENT_SIZE)?.0, 2);
        // From 0 with room for everything: the cap, and the numbers the
        // ring has lapped counted missed.
        let (copied, mut since, missed) = read(0, usize::MAX / 2)?;
        crate::kassert_eq!(copied, TRACE_EVENTS_PER_READ);
        crate::kassert!(missed > 0);
        // A `since` past the ring's next number is refused; one at `next`
        // reads what has come since: once that is nothing, just a header.
        crate::kassert_eq!(host::read_trace(0, cpu, i64::MAX, one), Err(Error::BadArgument));
        let mut caught_up = false;
        for _ in 0..1000 {
            let (copied, next, _) = read(since, usize::MAX / 2)?;
            if copied == 0 {
                crate::kassert_eq!(next, since);
                caught_up = true;
                break;
            }
            since = next;
        }
        crate::kassert!(caught_up);
        let x = host::read_trace(1, cpu, 0, one).map_err(|_| "the X-ray ring refused")?;
        crate::kassert!(x.len() >= HEADER_SIZE);
        let l = host::read_trace(2, cpu, 0, one).map_err(|_| "the Linux ring refused")?;
        crate::kassert!(l.len() >= HEADER_SIZE);
        Ok(())
    }
);

crate::ktest!(
    fn trace_linux_host_calls_validate_and_round_trip() {
        use crate::arch::syscall::SyscallFrame;
        use crate::linux::process::in_test_process;
        use crate::trace::{LinuxFilter, LinuxFilterGuard};
        use lumen_app_api::trace::{
            LINUX_COUNTS_HEADER_SIZE, LinuxTraceMode, decode_linux_counts, decode_linux_counts_header,
        };
        let _guard = LinuxFilterGuard::set(LinuxFilter::Off);

        // Bad modes and mismatched pids are refused.
        for (mode, pid) in [(-1, 0), (3, 0), (0, 1), (1, 1), (2, 0), (2, -5)] {
            crate::kassert_eq!(host::set_trace_linux(mode, pid), Err(Error::BadArgument));
        }
        crate::kassert_eq!(host::set_trace_linux(LinuxTraceMode::All as i32, 0), Ok(()));
        crate::kassert_eq!(crate::trace::linux_filter(), LinuxFilter::All);
        crate::kassert_eq!(host::set_trace_linux(LinuxTraceMode::Pid as i32, 42), Ok(()));
        crate::kassert_eq!(crate::trace::linux_filter(), LinuxFilter::Pid(42));
        crate::kassert_eq!(host::set_trace_linux(LinuxTraceMode::Off as i32, 0), Ok(()));
        crate::kassert_eq!(crate::trace::linux_filter(), LinuxFilter::Off);

        // Global filter ownership: ending the app that last enabled it turns it
        // off, unless another caller changed it since.
        crate::trace::set_linux_filter_by(LinuxFilter::All, 10);
        crate::trace::set_linux_filter_by(LinuxFilter::All, 11);
        crate::trace::release_linux_filter(10);
        crate::kassert_eq!(crate::trace::linux_filter(), LinuxFilter::All);
        crate::trace::release_linux_filter(11);
        crate::kassert_eq!(crate::trace::linux_filter(), LinuxFilter::Off);

        // Below header size is refused without writing a header.
        crate::kassert_eq!(host::read_linux_counts(LINUX_COUNTS_HEADER_SIZE - 1), Err(Vec::new()));

        // Under All: an idle process (zero counters) is omitted; after N
        // getppid syscalls it appears with exact counts; BufferTooSmall returns
        // the 24-byte header with `needed`; once it exits its pid disappears.
        crate::kassert_eq!(host::set_trace_linux(LinuxTraceMode::All as i32, 0), Ok(()));
        const N: u32 = 7;
        let child_pid = in_test_process(|pid| -> Result<u32, &'static str> {
            // Before any traced event, this live process is idle and excluded.
            let idle_bytes = host::read_linux_counts(64 * 1024).map_err(|_| "expected Ok counts reply (idle)")?;
            let (_, idle_procs) = decode_linux_counts(&idle_bytes).ok_or("decode_linux_counts idle failed")?;
            crate::kassert!(!idle_procs.iter().any(|p| p.pid == pid));

            for _ in 0..N {
                let mut frame = SyscallFrame { rax: 110, ..Default::default() }; // getppid
                let _ = crate::user::dispatch_syscall(&mut frame);
            }
            let bytes = host::read_linux_counts(64 * 1024).map_err(|_| "expected Ok counts reply")?;
            let (hdr, procs) = decode_linux_counts(&bytes).ok_or("decode_linux_counts failed")?;
            crate::kassert_eq!(hdr.mode, LinuxTraceMode::All as u32);
            crate::kassert_eq!(hdr.pid, 0);
            crate::kassert_eq!(hdr.needed as usize, bytes.len());
            let row = procs.iter().find(|p| p.pid == pid).ok_or("missing live test process")?;
            crate::kassert_eq!(row.syscalls_total, u64::from(N));
            crate::kassert_eq!(row.syscalls.as_slice(), &[(110, N)]);

            // Buffer with room only for the header returns Err(hdr_bytes)
            // with `needed` set; retrying with `needed` bytes succeeds.
            let Err(hdr_bytes) = host::read_linux_counts(LINUX_COUNTS_HEADER_SIZE) else {
                return Err("expected Err(header) for header-sized buffer");
            };
            crate::kassert_eq!(hdr_bytes.len(), LINUX_COUNTS_HEADER_SIZE);
            let small_hdr = decode_linux_counts_header(&hdr_bytes).ok_or("decode header")?;
            crate::kassert_eq!(small_hdr.mode, LinuxTraceMode::All as u32);
            crate::kassert!(small_hdr.needed as usize > LINUX_COUNTS_HEADER_SIZE);
            let exact = host::read_linux_counts(small_hdr.needed as usize)
                .map_err(|_| "retry at needed size should succeed")?;
            crate::kassert_eq!(exact.len(), small_hdr.needed as usize);
            Ok(pid)
        })??;

        // After the test process ends, its pid is gone from trace_linux_counts.
        let after = host::read_linux_counts(64 * 1024).map_err(|_| "expected Ok counts after child exit")?;
        let (_, procs) = decode_linux_counts(&after).ok_or("decode after exit")?;
        crate::kassert!(!procs.iter().any(|p| p.pid == child_pid));
        Ok(())
    }
);

/// Poll `done` until it holds or `ms` milliseconds pass (a safety bound,
/// not a measurement): whether it held.
fn wait_for(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..ms {
        if done() {
            return true;
        }
        let _ = crate::sched::sleep(1_000_000);
    }
    done()
}

crate::ktest!(
    fn launch_refuses_before_taking_a_slot() {
        let before = runtime::table_counts();
        let long = "a".repeat(lumen_app_api::limits::ARGS_BYTES);
        let refusals = [
            ("hello", vec![long], "run: hello: arguments too long (past 1024 bytes)"),
            ("hello", vec![String::from("a\0b")], "run: hello: an argument holds a NUL"),
            ("nope", vec![], "run: no app nope"),
        ];
        for (app, args, want) in refusals {
            match runtime::launch(app, &args, Grants::NONE) {
                Ok(_) => return Err("launched"),
                Err(why) => crate::kassert_eq!(why, want),
            }
        }
        // No slot or id taken.
        crate::kassert_eq!(runtime::table_counts(), before);
        Ok(())
    }
);

crate::ktest!(
    fn a_reaper_that_failed_to_start_is_started_by_a_later_run() {
        // Whatever ran before: no reaper.
        runtime::stop_reaper();
        crate::kassert!(!runtime::reaper_running());
        // Its spawn fails once: the app still runs and ends, but nothing
        // joins it, so it keeps its entry (and its slot).
        runtime::FAIL_REAPER_SPAWN.store(true, core::sync::atomic::Ordering::Release);
        let first = runtime::launch("hello", &[], Grants::NONE).map_err(|_| "hello didn't launch")?;
        crate::kassert!(wait_for(10_000, || first.state.has_ended()));
        crate::kassert!(!runtime::reaper_running());
        crate::kassert!(runtime::listed(first.state.id));
        // The next run starts it, and both apps are joined and gone.
        let second = runtime::launch("hello", &[], Grants::NONE).map_err(|why| {
            crate::ktest::diag(format_args!("{why}"));
            "hello didn't launch again"
        })?;
        crate::kassert!(runtime::reaper_running());
        let (a, b) = (first.state.id, second.state.id);
        crate::kassert!(wait_for(10_000, || !runtime::listed(a) && !runtime::listed(b)));
        Ok(())
    }
);

crate::ktest!(
    fn a_restarted_reaper_frees_the_only_slot_before_admission() {
        // Whatever ran before: no reaper.
        runtime::stop_reaper();
        crate::kassert!(!runtime::reaper_running());
        // Its spawn fails once: the app still runs and ends, but nothing
        // joins it, so it keeps its entry (and its slot).
        runtime::FAIL_REAPER_SPAWN.store(true, core::sync::atomic::Ordering::Release);
        let first = runtime::launch_with_slots("hello", &[], Grants::NONE, 1).map_err(|_| "hello didn't launch")?;
        crate::kassert!(wait_for(10_000, || first.state.has_ended()));
        crate::kassert!(!runtime::reaper_running());
        crate::kassert!(runtime::listed(first.state.id));
        // The next run starts it, and both apps are joined and gone.
        let second = runtime::launch_with_slots("hello", &[], Grants::NONE, 1).map_err(|why| {
            crate::ktest::diag(format_args!("{why}"));
            "hello didn't launch again"
        })?;
        crate::kassert!(runtime::reaper_running());
        let (a, b) = (first.state.id, second.state.id);
        crate::kassert!(wait_for(10_000, || !runtime::listed(a) && !runtime::listed(b)));
        Ok(())
    }
);

crate::ktest!(
    fn the_close_grace_ends_an_app_at_its_slice_ends() {
        let state = test_state();
        let (mut store, _) = load_as(&Spec::default().bytes(), &state, Grants::log())?;
        runtime::begin_slice(&mut store, 0).map_err(|_| "no slice")?;
        // Not given `Close`: slice ends don't count.
        for _ in 0..2 * CLOSE_GRACE_SLICES {
            crate::kassert!(runtime::end_slice(&mut store).is_ok());
        }
        // Given it (`window_next_event` handing it over): the grace's last
        // slice end ends the app.
        store.data_mut().given_close();
        for _ in 1..CLOSE_GRACE_SLICES {
            crate::kassert!(runtime::end_slice(&mut store).is_ok());
        }
        crate::kassert_eq!(runtime::end_slice(&mut store), Err(EndReason::CloseGrace));
        // A kill outranks it: checked first at the same slice end.
        let state = test_state();
        let (mut store, _) = load_as(&Spec::default().bytes(), &state, Grants::log())?;
        store.data_mut().given_close();
        for _ in 1..CLOSE_GRACE_SLICES {
            crate::kassert!(runtime::end_slice(&mut store).is_ok());
        }
        state.ask_kill();
        crate::kassert_eq!(runtime::end_slice(&mut store), Err(EndReason::Killed));
        Ok(())
    }
);

crate::ktest!(
    fn a_kill_wakes_the_app_s_window_wait() {
        let desktop = crate::desktop::Desktop::without_screen();
        let mut window = desktop.open_window("app", 16, 16, crate::desktop::Focus::Take).map_err(|_| "no window")?;
        let state = test_state();
        state.set_window(Some(window.waker()));
        // Its first event (the theme) taken: nothing more to read.
        while window.next_event().is_some() {}
        // The kill comes before the wait: the waker's poke is sticky, so the
        // wait ends at once, woken, with no event (a kill while it is blocked
        // wakes it the same way: test_kill_wakes_an_app_waiting_on_its_window),
        // and `window_wait` then sees the kill flag.
        state.ask_kill();
        let woke = window.wait_event_until(None, Animating::No);
        crate::kassert!(matches!(woke, Wait::Woken));
        crate::kassert!(state.kill_asked());
        // Without a window, a kill wakes nothing more (and doesn't fail).
        state.set_window(None);
        state.ask_kill();
        Ok(())
    }
);

crate::ktest!(
    fn every_bundled_app_passes_precheck() {
        // An app grown past MODULE_BYTES, or with a bad manifest, fails here
        // rather than silently leaving the launcher (which warns).
        for app in BUNDLED.iter().chain(TEST_APPS) {
            if let Err(why) = runtime::precheck(app.module) {
                crate::ktest::diag(format_args!("{}: {why}", app.name));
                return Err("an embedded app fails precheck");
            }
        }
        crate::kassert!(!BUNDLED.is_empty());
        Ok(())
    }
);

crate::ktest!(
    fn the_launcher_lists_the_apps_granting_desktop() {
        // Over the test apps: exactly those whose manifest grants
        // `desktop` (abuse's `caps=time,desktop,trace`, window's
        // `caps=desktop`), none of the others.
        crate::kassert_eq!(runtime::desktop_apps_in(TEST_APPS), vec!["abuse", "window"]);
        crate::kassert!(!runtime::desktop_apps().iter().any(|n| TEST_APPS.iter().any(|t| t.name == *n)));
        crate::kassert!(runtime::desktop_apps().contains(&"template"));
        Ok(())
    }
);

/// Bytes put into a test module's memory before it runs.
fn poke(store: &mut Store<runtime::AppCtx>, at: usize, bytes: &[u8]) {
    let memory = store.data().memory.expect("a memory");
    memory.data_mut(store)[at..at + bytes.len()].copy_from_slice(bytes);
}

/// `lumen_main` of a module importing `handle_find`, `window_open`,
/// `window_commit`, `text_draw`, `text_measure` and `window_publish`
/// (functions 0 to 5): it
/// opens a 16 × 16 window titled by
/// the byte at 128, then runs `then` (with the desktop handle in local 0
/// and the window's in local 1), and returns the window's handle.
fn window_module(then: &[u8]) -> Vec<u8> {
    let body = [
        args(&[3]), // local 0 = handle_find(Desktop)
        call(0),
        local_set(0),
        local_get(0), // local 1 = window_open(desk, title at 128, 1 byte, 16 × 16)
        args(&[128, 1, 16, 16]),
        call(1),
        local_set(1),
        then.to_vec(),
        local_get(1), // return it
    ]
    .concat();
    let spec = Spec::importing(&[
        "handle_find",
        "window_open",
        "window_commit",
        "text_draw",
        "text_measure",
        "window_publish",
    ]);
    Spec { body, locals: vec![0x01, 0x02, 0x7f], ..spec }.bytes()
}

/// Run a window module on a desktop with no screen, its memory laid out
/// for [`window_module`]: a 16 × 16 canvas at 1024 (its layout at 0), one
/// rectangle over it at 16, a `TextDraw` at 64 (`draw`), the title at 128
/// and `text` at 256. What `lumen_main` returned, the fuel it used (debt
/// included) and the glyphs its cache rasterized.
fn run_window_module(bytes: &[u8], draw: TextDraw, text: &[u8]) -> Result<(i32, u64, u64), &'static str> {
    let grants = Grants::log().with(lumen_app_api::Grant::Desktop);
    let (mut store, main) = load_as(bytes, &test_state(), grants)?;
    store.data_mut().desktop = Some(crate::desktop::Desktop::without_screen());
    poke(&mut store, 0, &Canvas { ptr: 1024, stride: 16, w: 16, h: 16 }.encode());
    poke(&mut store, 16, &LRect::new(0, 0, 16, 16).encode());
    poke(&mut store, 64, &draw.encode());
    poke(&mut store, 128, b"t");
    poke(&mut store, 256, text);
    store.set_fuel(SLICE_FUEL).map_err(|_| "no fuel")?;
    let result = main.call(&mut store, ()).map_err(|_| "lumen_main trapped")?;
    let used = SLICE_FUEL - store.get_fuel().map_err(|_| "no fuel")? + store.data().debt();
    Ok((result, used, store.data().glyphs_rasterized()))
}

crate::ktest!(
    fn window_publish_charges_by_the_byte_and_the_node() {
        // window_publish of 89 buttons and a list of 10 items (100 nodes,
        // items counted): BYTE_FUEL per
        // byte copied in and NODE_FUEL per node decoded, items counted, on
        // top of the open's; a refused tree (an id twice, found once every
        // node was decoded) pays for its bytes and its nodes too. Floors
        // only.
        use lumen_app_api::limits::{BYTE_FUEL, NODE_FUEL};
        use lumen_app_api::tree::{Common, Node, Text, Tree};
        use lumen_app_api::wire::CappedVec;
        let pixels = 16 * 16;
        let none = TextDraw::default();
        let common =
            |id| Common { id, name: Text::cut("b"), bounds: LRect::new(0, 0, 1, 1), disabled: false, hidden: false };
        let button = |id| Node::Button { common: common(id), focused: false };
        let items = CappedVec::new((91..=100).map(common).collect()).ok_or("items")?;
        let mut nodes: Vec<Node> = (1..=89).map(button).collect();
        nodes.push(Node::List { common: common(90), focused: false, selected: None, items });
        let tree = Tree::new(nodes).map_err(|_| "a tree")?.encode().map_err(|_| "encoded")?;
        // window_publish(window, tree at 256, its length)
        let publish = [local_get(1), args(&[256, tree.len() as i32]), call(5), vec![DROP]].concat();
        let (win, used, _) = run_window_module(&window_module(&publish), none, &tree)?;
        crate::ktest::diag(format_args!("window_publish of 100 nodes, {} bytes: {used} fuel", tree.len()));
        crate::kassert!(win > 0);
        let open = 2 * CALL_FUEL + SURFACES * pixels * PIXEL_FUEL;
        crate::kassert!(used >= open + CALL_FUEL + BYTE_FUEL * tree.len() as u64 + NODE_FUEL * 100);
        let first = Tree::new(alloc::vec![button(1)]).map_err(|_| "a tree")?.encode().map_err(|_| "encoded")?;
        let twice = [&tree[..], &first[..]].concat();
        let publish = [local_get(1), args(&[256, twice.len() as i32]), call(5), vec![DROP]].concat();
        let (win, used, _) = run_window_module(&window_module(&publish), none, &twice)?;
        crate::ktest::diag(format_args!("a refused tree of {} bytes: {used} fuel", twice.len()));
        crate::kassert!(win > 0);
        crate::kassert!(used >= open + CALL_FUEL + BYTE_FUEL * twice.len() as u64 + NODE_FUEL * 101);
        Ok(())
    }
);

/// `lumen_main` of a module importing `window_publish` and `window_answer`
/// (functions 0 and 1) calling function `f` with the handle at 0, bytes at
/// 256 and the length at 4: its result.
fn tree_call_module(f: u8) -> Vec<u8> {
    // i32.load (align 2, offset 0) of the address on the stack.
    let load = |at| [i32_const(at), vec![0x28, 0x02, 0x00]].concat();
    let body = [load(0), i32_const(256), load(4), call(f)].concat();
    // Two pages: room for a tree a byte past TREE_BYTES (65,537 bytes) at
    // 256.
    Spec { body, memories: vec![(2, Some(2))], ..Spec::importing(&["window_publish", "window_answer"]) }.bytes()
}

/// A loaded app: its store, `lumen_main`, and a window's handle.
type Loaded = (Store<runtime::AppCtx>, wasmi::TypedFunc<(), i32>, i32);

/// Load `tree_call_module(f)` with a window on a screenless desktop (a
/// request running on it if `running`): the store, `lumen_main`, the
/// window's handle (poked at 0).
fn with_window(f: u8, running: bool) -> Result<Loaded, &'static str> {
    let grants = Grants::log().with(lumen_app_api::Grant::Desktop);
    let (mut store, main) = load_as(&tree_call_module(f), &test_state(), grants)?;
    store.data_mut().desktop = Some(crate::desktop::Desktop::without_screen());
    let h = super::window::ktest_window(store.data_mut(), running)?;
    poke(&mut store, 0, &h.to_le_bytes());
    Ok((store, main, h))
}

/// Call `main` with `len` at 4: its result, and how far the heap's peak
/// rose (`used` before it).
fn call_measured(
    store: &mut Store<runtime::AppCtx>,
    main: &wasmi::TypedFunc<(), i32>,
    len: i32,
) -> Result<(i32, usize), &'static str> {
    poke(store, 4, &len.to_le_bytes());
    store.set_fuel(SLICE_FUEL).map_err(|_| "no fuel")?;
    let before = heap::stats().used;
    heap::reset_peak();
    let result = main.call(&mut *store, ()).map_err(|_| "lumen_main trapped")?;
    Ok((result, heap::peak() - before))
}

/// A tree of 1,024 labels with ids from `first`, each name and text of
/// ESC characters (the kernel shows each as U+FFFD: 3 bytes), as long as
/// `TREE_BYTES` allows: the costliest tree to publish.
fn esc_labels(first: u64) -> Result<Vec<u8>, &'static str> {
    use lumen_app_api::limits::TREE_NODES;
    use lumen_app_api::tree::{Common, Node, Text, Tree};
    let esc = |n: usize| Text::cut(&"\u{1b}".repeat(n));
    let label = |id| Node::Label {
        common: Common { id, name: esc(25), bounds: LRect::new(0, 0, 1, 1), disabled: false, hidden: false },
        text: esc(24),
    };
    let nodes = (first..first + TREE_NODES as u64).map(label).collect();
    Tree::new(nodes).map_err(|_| "a tree")?.encode().map_err(|_| "encoded")
}

crate::ktest!(
    fn a_disjoint_republish_pays_for_both_trees() {
        // Publishing a tree of 1,024 ESC labels in place of another with
        // none of its ids (the old one held until the new is swapped in, then
        // freed): BYTE_FUEL per byte and NODE_FUEL per node of both trees,
        // the old one's freed too (floors only). The diag lines give the
        // time per fuel unit of these publishes and of a plain wasm loop in
        // the same run: what NODE_FUEL is priced from (limits.rs).
        use lumen_app_api::limits::{BYTE_FUEL, NODE_FUEL, TREE_NODES};
        let a = esc_labels(1)?;
        let b = esc_labels(5001)?;
        let (mut store, main, _) = with_window(0, false)?;
        let mut worst = 0u64;
        for (i, tree) in [&a, &b, &a, &b, &a, &b, &a, &b].into_iter().enumerate() {
            poke(&mut store, 256, tree);
            poke(&mut store, 4, &(tree.len() as i32).to_le_bytes());
            store.set_fuel(SLICE_FUEL).map_err(|_| "no fuel")?;
            let debt = store.data().debt();
            let start = crate::time::now_ns();
            let result = main.call(&mut store, ()).map_err(|_| "lumen_main trapped")?;
            let ns = crate::time::now_ns() - start;
            // This call's: what it took from the slice, and the debt it
            // added (a charge past the slice carries over).
            let used = SLICE_FUEL - store.get_fuel().map_err(|_| "no fuel")? + store.data().debt() - debt;
            crate::ktest::diag(format_args!("republish {i}: {result}, {} bytes, {used} fuel, {ns} ns", tree.len()));
            crate::kassert_eq!(result, 0);
            let freed = if i == 0 { 0 } else { TREE_NODES as u64 };
            crate::kassert!(
                used >= CALL_FUEL + BYTE_FUEL * tree.len() as u64 + NODE_FUEL * (TREE_NODES as u64 + freed)
            );
            if i > 0 {
                worst = worst.max(ns * 1000 / used);
            }
        }
        // The baseline: a plain wasm loop (i -= 1 while i) of about a slice.
        let body = [
            i32_const(200_000),
            local_set(0),
            vec![0x03, 0x40, 0x20, 0x00, 0x41, 0x01, 0x6b, 0x22, 0x00, 0x0d, 0x00, 0x0b],
            i32_const(0),
        ]
        .concat();
        let bytes = Spec { body, locals: vec![0x01, 0x01, 0x7f], ..Spec::default() }.bytes();
        let (mut store, main) = load_as(&bytes, &test_state(), Grants::log())?;
        store.set_fuel(10 * SLICE_FUEL).map_err(|_| "no fuel")?;
        main.call(&mut store, ()).map_err(|_| "the loop trapped")?;
        store.set_fuel(10 * SLICE_FUEL).map_err(|_| "no fuel")?;
        let start = crate::time::now_ns();
        main.call(&mut store, ()).map_err(|_| "the loop trapped")?;
        let ns = crate::time::now_ns() - start;
        let used = 10 * SLICE_FUEL - store.get_fuel().map_err(|_| "no fuel")?;
        crate::ktest::diag(format_args!(
            "a wasm loop: {used} fuel, {ns} ns ({} ps a fuel unit); the republishes' worst {worst} ps a unit",
            ns * 1000 / used
        ));
        Ok(())
    }
);

crate::ktest!(
    fn tree_and_answer_caps_are_checked_before_the_copy() {
        // window_publish and window_answer with 60,000 bytes (inside the
        // memory; past TREE_BYTES is 65,537, so 60,000 is past ANSWER_BYTES
        // only): the answer is refused before a byte is copied (the heap's
        // peak doesn't move), the request still running; a tree a byte
        // past TREE_BYTES likewise.
        use lumen_app_api::limits::{ANSWER_BYTES, TREE_BYTES};
        crate::kassert!(60_000 > ANSWER_BYTES && 60_000 < TREE_BYTES);
        let (mut store, main, h) = with_window(1, true)?;
        // A first call allocates the value stack: a refused 1-byte answer.
        poke(&mut store, 256, &[9]);
        crate::kassert_eq!(call_measured(&mut store, &main, 1)?.0, Error::BadArgument.returned());
        let (result, rise) = call_measured(&mut store, &main, 60_000)?;
        crate::ktest::diag(format_args!("an answer of 60000 bytes: {result}, the peak rose {rise}"));
        crate::kassert_eq!(result, Error::BadArgument.returned());
        crate::kassert_eq!(rise, 0);
        // Still running: a good answer (`Ran`) is taken.
        poke(&mut store, 256, &[0]);
        crate::kassert_eq!(call_measured(&mut store, &main, 1)?.0, 0);
        crate::kassert!(store.data_mut().window_mut(h).is_ok());
        let (mut store, main, _) = with_window(0, false)?;
        crate::kassert_eq!(call_measured(&mut store, &main, 0)?.0, 0);
        let past = TREE_BYTES as i32 + 1;
        let (result, rise) = call_measured(&mut store, &main, past)?;
        crate::ktest::diag(format_args!("a tree of {past} bytes: {result}, the peak rose {rise}"));
        crate::kassert_eq!(result, Error::BadArgument.returned());
        crate::kassert_eq!(rise, 0);
        Ok(())
    }
);

crate::ktest!(
    fn window_answer_charges_by_the_byte() {
        // A `Failed` answer of 1,003 bytes: CALL_FUEL and BYTE_FUEL per
        // byte copied in (a floor).
        use lumen_app_api::limits::BYTE_FUEL;
        let (mut store, main, _) = with_window(1, true)?;
        let mut answer = alloc::vec![3u8, 0xe8, 0x07];
        answer.resize(1003, b'x');
        poke(&mut store, 256, &answer);
        poke(&mut store, 4, &1003i32.to_le_bytes());
        store.set_fuel(SLICE_FUEL).map_err(|_| "no fuel")?;
        let result = main.call(&mut store, ()).map_err(|_| "lumen_main trapped")?;
        let used = SLICE_FUEL - store.get_fuel().map_err(|_| "no fuel")? + store.data().debt();
        crate::ktest::diag(format_args!("an answer of 1003 bytes: {result}, {used} fuel"));
        crate::kassert_eq!(result, 0);
        crate::kassert!(used >= CALL_FUEL + BYTE_FUEL * 1003);
        Ok(())
    }
);

crate::ktest!(
    fn window_calls_charge_their_fuel() {
        let pixels = 16 * 16;
        let none = TextDraw::default();
        // window_open: its call, and its three surfaces' pixels.
        let (win, used, _) = run_window_module(&window_module(&[]), none, &[])?;
        crate::ktest::diag(format_args!("window_open: handle {win}, {used} fuel"));
        crate::kassert!(win > 0);
        crate::kassert!(used >= 2 * CALL_FUEL + SURFACES * pixels * PIXEL_FUEL);
        // window_commit of the whole canvas: its pixels too.
        // window_commit(window, canvas at 0, rects at 16, 1)
        let commit = [local_get(1), args(&[0, 16, 1]), call(2), vec![DROP]].concat();
        let (win, used, _) = run_window_module(&window_module(&commit), none, &[])?;
        crate::ktest::diag(format_args!("window_commit: {used} fuel"));
        crate::kassert!(win > 0);
        crate::kassert!(used >= 3 * CALL_FUEL + (SURFACES + 1) * pixels * PIXEL_FUEL);
        // text_draw of 94 characters (93 different glyphs: `!` becomes a
        // second `W`) at px 32 into the 16 × 16 canvas,
        // from a cold cache: only the glyphs whose box reaches the clip (the
        // first, a `W`, and perhaps its neighbour) are rasterized, each
        // charged px² pixels on top of the clip's.
        let text: Vec<u8> = (b'!'..=b'~').collect();
        let mut text = text;
        text[0] = b'W';
        let draw = TextDraw { x: 0, y: 0, px: 32, rgb: 0xffffff, clip: LRect::new(0, 0, 16, 16) };
        // text_draw(desk, canvas at 0, args at 64, text at 256, its length)
        let td = [local_get(0), args(&[0, 64, 256, text.len() as i32]), call(3), vec![DROP]].concat();
        let (win, used, glyphs) = run_window_module(&window_module(&td), draw, &text)?;
        crate::ktest::diag(format_args!("text_draw: {glyphs} glyphs rasterized, {used} fuel"));
        crate::kassert!(win > 0);
        crate::kassert!((1..10).contains(&glyphs));
        let passes = 2 * text.len() as u64 * TEXT_CHAR_FUEL;
        crate::kassert!(
            used >= 3 * CALL_FUEL + passes + SURFACES * pixels * PIXEL_FUEL + (pixels + glyphs * 32 * 32) * PIXEL_FUEL
        );
        // Layout is paid by the character, whatever reaches the clip:
        // text_measure of 1,024 characters (one pass), and a text_draw of
        // them with nothing reaching the clip (two passes, no glyph).
        let long = vec![b'a'; 1024];
        // text_measure(desk, px 16, text at 256, 1024)
        let measure = [local_get(0), args(&[16, 256, 1024]), call(4), vec![DROP]].concat();
        let (win, used, glyphs) = run_window_module(&window_module(&measure), none, &long)?;
        crate::ktest::diag(format_args!("text_measure of 1024: {used} fuel"));
        crate::kassert!(win > 0 && glyphs == 0);
        crate::kassert!(used >= 3 * CALL_FUEL + SURFACES * pixels * PIXEL_FUEL + 1024 * TEXT_CHAR_FUEL);
        let away = TextDraw { x: 0, y: -1000, px: 16, rgb: 0xffffff, clip: LRect::new(0, 0, 16, 16) };
        let td = [local_get(0), args(&[0, 64, 256, 1024]), call(3), vec![DROP]].concat();
        let (win, used, glyphs) = run_window_module(&window_module(&td), away, &long)?;
        crate::ktest::diag(format_args!("text_draw of 1024, none in the clip: {glyphs} glyphs, {used} fuel"));
        crate::kassert!(win > 0 && glyphs == 0);
        crate::kassert!(
            used >= 3 * CALL_FUEL + SURFACES * pixels * PIXEL_FUEL + 2 * 1024 * TEXT_CHAR_FUEL + pixels * PIXEL_FUEL
        );
        Ok(())
    }
);

crate::ktest!(
    fn a_title_is_capped_before_it_is_copied() {
        // window_open with a 60,000-byte title (inside the memory): refused
        // past TITLE_BYTES before a byte is copied, so the heap's peak
        // doesn't move at all.
        // window_open(handle_find(Desktop), title at 0, 60,000 bytes, 16 × 16)
        let body = [args(&[3]), call(0), args(&[0, 60_000, 16, 16]), call(1)].concat();
        let bytes = Spec { body, ..Spec::importing(&["handle_find", "window_open"]) }.bytes();
        let grants = Grants::log().with(lumen_app_api::Grant::Desktop);
        let (mut store, main) = load_as(&bytes, &test_state(), grants)?;
        store.set_fuel(SLICE_FUEL).map_err(|_| "no fuel")?;
        // A first call allocates the value stack (VALUE_STACK_BYTES): the
        // second is measured.
        main.call(&mut store, ()).map_err(|_| "lumen_main trapped")?;
        store.set_fuel(SLICE_FUEL).map_err(|_| "no fuel")?;
        let before = heap::stats().used;
        heap::reset_peak();
        let result = main.call(&mut store, ()).map_err(|_| "lumen_main trapped")?;
        let rise = heap::peak() - before;
        crate::ktest::diag(format_args!("refused: {result}, the peak rose {rise} bytes"));
        crate::kassert_eq!(result, Error::BadArgument.returned());
        crate::kassert_eq!(rise, 0);
        Ok(())
    }
);

crate::ktest!(
    fn a_window_title_is_sanitised() {
        // window_open(desk, 128, 4, 16, 16) with the title `a ESC b LF` at
        // 128: each control character shown as U+FFFD, on the desktop's own
        // copy (the shell's table printing would hide a missed one).
        let body = [args(&[3]), call(0), args(&[128, 4, 16, 16]), call(1)].concat();
        let bytes = Spec { body, ..Spec::importing(&["handle_find", "window_open"]) }.bytes();
        let grants = Grants::log().with(lumen_app_api::Grant::Desktop);
        let (mut store, main) = load_as(&bytes, &test_state(), grants)?;
        store.data_mut().desktop = Some(crate::desktop::Desktop::without_screen());
        poke(&mut store, 128, b"a\x1bb\n");
        store.set_fuel(SLICE_FUEL).map_err(|_| "no fuel")?;
        let h = main.call(&mut store, ()).map_err(|_| "lumen_main trapped")?;
        crate::kassert!(h > 0);
        let title = alloc::string::String::from(&*store.data_mut().window_mut(h).map_err(|_| "no window")?.title());
        crate::kassert_eq!(title.as_str(), "a\u{fffd}b\u{fffd}");
        Ok(())
    }
);
