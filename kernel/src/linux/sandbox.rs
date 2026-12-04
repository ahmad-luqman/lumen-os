//! Kernel launcher for M11 S1 grants. No credential setup failure enters userspace.
use super::{
    exec::Exec,
    process::{self, ConsoleIo, Stdio},
};
use crate::{shell::Ctx, term::Place};
use alloc::{string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
use lumen_cred::{CAP_IPC_LOCK, CAP_NET_BIND_SERVICE, Creds};

static NEXT: AtomicU32 = AtomicU32::new(1);
static LAUNCH: crate::sync::SleepMutex<()> = crate::sync::SleepMutex::new(());

/// Run with a unique non-root identity and an explicit, bounded ambient grant.
#[cfg_attr(feature = "ktest", allow(dead_code))]
pub fn command(ctx: &mut Ctx<'_>, args: &[String]) {
    if ctx.piped() {
        return ctx.fail("sandbox: not in a pipeline");
    }
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut uid = 100000u32.saturating_add(number);
    let mut gid = None;
    let mut grant = 0;
    let mut i = 0;
    while i < args.len() && args[i] != "--" {
        let Some(value) = args.get(i + 1) else {
            return ctx.fail("sandbox: missing option value");
        };
        match args[i].as_str() {
            "--uid" => match value.parse() {
                Ok(n) => uid = n,
                Err(_) => return ctx.fail("sandbox: invalid uid"),
            },
            "--gid" => match value.parse() {
                Ok(n) => gid = Some(n),
                Err(_) => return ctx.fail("sandbox: invalid gid"),
            },
            "--caps" => {
                for cap in value.split(',') {
                    grant |= match cap {
                        "net_bind_service" => 1 << CAP_NET_BIND_SERVICE,
                        "ipc_lock" => 1 << CAP_IPC_LOCK,
                        _ => return ctx.fail("sandbox: capability not in allowlist"),
                    };
                }
            }
            _ => return ctx.fail("sandbox: unknown option"),
        }
        i += 2;
    }
    if args.get(i).is_none_or(|s| s != "--") || i + 1 == args.len() {
        return ctx.fail("sandbox: expected -- cmd args...");
    }
    let Ok(creds) = Creds::sandbox(uid, gid.unwrap_or(uid), grant) else {
        return ctx.fail("sandbox: invalid ids or grant");
    };
    let io = match ctx.out.place() {
        Place::Anywhere => ConsoleIo::Serial,
        Place::Vt(vt) => match process::VtId::new(vt) {
            Some(vt) => ConsoleIo::Vt(vt),
            None => return ctx.fail("sandbox: invalid terminal"),
        },
        Place::Window(_) => return ctx.fail("sandbox: use serial or a virtual terminal"),
    };
    let _launch = LAUNCH.lock();
    if process::active_pids().into_iter().filter_map(process::lookup).any(|p| {
        if p.address_space().is_none() {
            return false;
        }
        let c = p.creds();
        [c.uids().real, c.uids().effective, c.uids().saved, c.uids().fs].contains(&uid)
    }) {
        return ctx.fail("sandbox: uid belongs to a live process");
    }
    let command = &args[i + 1..];
    let module = if command[0].starts_with('/') { None } else { super::modules::find(&command[0]) };
    let path = if command[0].starts_with('/') || module.is_some() {
        command[0].clone()
    } else {
        alloc::format!("/usr/local/bin/{}", command[0])
    };
    let command: Vec<String> = command.to_vec();
    let space = match crate::mm::user_vm::AddressSpace::new() {
        Ok(space) => space,
        Err(_) => return ctx.fail("sandbox: address space allocation failed"),
    };
    let stdio = match Stdio::open_console(io) {
        Ok(s) => s,
        Err(_) => return ctx.fail("sandbox: stdio failed"),
    };
    let thread_name = lumen_trace::ThreadName::from_path(&path);
    let out = Arc::new(crate::sync::SpinLock::new(None));
    let output = out.clone();
    let error = Arc::new(crate::sync::SpinLock::new(None));
    let failure = error.clone();
    let ready = Arc::new(core::sync::atomic::AtomicBool::new(false));
    let published = ready.clone();
    let handle = match crate::sched::spawn_user_on(crate::arch::cpu_index(), thread_name, Arc::new(space), move || {
        let pid = process::register_current(io, false, Vec::new(), None, stdio);
        let p = process::current_process();
        p.no_new_privs.store(true, Ordering::Release);
        p.update_creds(|_| Ok((creds.clone(), ()))).expect("kernel launch grant");
        p.dumpable.store(0, Ordering::Release);
        published.store(true, Ordering::Release);
        // Resolve and load with the sandbox's credentials, including directory
        // search and interpreter permissions, before entering any user code.
        let setup = (|| {
            let exec = match module {
                Some(module) => Exec::from_image(alloc::borrow::Cow::Borrowed(module.bytes)),
                None => Exec::from_path(&path),
            }
            .map_err(|e| alloc::format!("{e}"))?;
            let facts = exec.credential_facts(&creds, true, false).map_err(|e| alloc::format!("{e}"))?;
            let result = creds.exec(facts).map_err(|_| String::from("executable permission denied"))?;
            let argv: Vec<&[u8]> = command.iter().map(|s| s.as_bytes()).collect();
            let envp: [&[u8]; 3] = [b"PATH=/usr/local/bin:/bin:/usr/bin", b"HOME=/tmp", b"TERM=vt100"];
            let (space, program) = exec.load(&argv, &envp, path.as_bytes()).map_err(|e| alloc::format!("{e}"))?;
            space
                .set_exec_ids(program.rsp + ((argv.len() + envp.len() + 3) * 8) as u64, exec.has_interp(), &result)
                .map_err(|_| String::from("initial stack failed"))?;
            p.update_creds(|_| Ok((result.creds.clone(), ()))).expect("initial exec credentials");
            p.dumpable.store(u8::from(result.dumpable), Ordering::Release);
            process::set_exe_path(exec.exe_path());
            process::replace_current_mm(Arc::new(space));
            Ok::<_, String>(program)
        })();
        match setup {
            Ok(program) => {
                log::info!(target: "sandbox", "sandbox {number}: pid {pid} ({thread_name}) uid {uid} caps {grant:#x} nnp");
                // SAFETY: this fresh process owns the loaded address space and initial stack.
                unsafe { crate::arch::syscall::enter_ring3(program.entry, program.rsp, 0x0202) };
            }
            Err(message) => {
                *failure.lock() = Some(message);
            }
        }
        let ended = process::take_current();
        *output.lock() = ended.exit;
    }) {
        Ok(h) => h,
        Err(_) => return ctx.fail("sandbox: spawn failed"),
    };
    // Once registered, the live-process UID check protects the reservation.
    while !ready.load(Ordering::Acquire) {
        crate::sched::yield_now();
    }
    drop(_launch);
    handle.join_exits();
    if let Some(error) = error.lock().take() {
        return ctx.fail(format_args!("sandbox: {error}"));
    }
    let status = match out.lock().take() {
        Some(crate::user::UserExit::Exited(code)) => code,
        _ => 1,
    };
    let _ = writeln!(ctx.out, "sandbox: exit={status}");
}
