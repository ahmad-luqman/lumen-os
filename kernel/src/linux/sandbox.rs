//! Kernel launcher for M11 credentials, private mount roots, `--net` peer
//! grants and `--mem` memory budgets.
//! Failed mount or credential setup never enters userspace.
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
    let mut root_dir = None;
    let mut binds = Vec::new();
    let mut net_policy = None;
    let mut net_seen = false;
    let mut memory_pages = None;
    let mut i = 0;
    while i < args.len() && args[i] != "--" {
        let Some(value) = args.get(i + 1) else {
            return ctx.fail("sandbox: missing option value");
        };
        match args[i].as_str() {
            "--root" => root_dir = Some(value.clone()),
            "--net" => {
                if core::mem::replace(&mut net_seen, true) {
                    return ctx.fail("sandbox: repeated --net");
                }
                net_policy = if value == "none" {
                    None
                } else if let Some(rules) = value.strip_prefix("allow=") {
                    match rules.parse::<lumen_net::namespace::NetPolicy>() {
                        Ok(policy) => Some(Arc::new(policy)),
                        Err(_) => return ctx.fail("sandbox: invalid network allowlist"),
                    }
                } else {
                    return ctx.fail("sandbox: expected --net none|allow=IP[/PREFIX]:PORT[-PORT][/tcp|udp|any],...");
                };
            }
            "--mem" => {
                if memory_pages.is_some() {
                    return ctx.fail("sandbox: repeated --mem");
                }
                match memory_limit(value) {
                    Some(pages) => memory_pages = Some(pages),
                    None => return ctx.fail("sandbox: invalid memory size (bytes or K, M, G)"),
                }
            }
            "--bind" => match Bind::parse(value) {
                Some(bind) => binds.push(bind),
                None => return ctx.fail("sandbox: expected --bind SRC:DST[:ro] with an absolute destination"),
            },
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
    let namespace = match crate::net::namespace::NetNs::new(u64::from(number), net_policy) {
        Ok(ns) => ns,
        Err(_) => return ctx.fail("sandbox: network namespace allocation failed"),
    };
    let budget = memory_pages.map(|pages| Arc::new(lumen_proc::budget::MemBudget::new(u64::from(number), pages)));
    let space = match crate::mm::user_vm::AddressSpace::new_with_budget(budget) {
        Ok(space) => space,
        Err(_) => return ctx.fail("sandbox: address space allocation failed"),
    };
    let stdio = match Stdio::open_console(&io) {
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
    let cleanup_default = root_dir.is_none();
    let handle = match crate::sched::spawn_user_on(crate::arch::cpu_index(), thread_name, Arc::new(space), move || {
        let pid = process::register_current(io, false, Vec::new(), None, stdio);
        let p = process::current_process();
        p.install_net_namespace(namespace);

        // Resolve and load with the sandbox's credentials, including directory
        // search and interpreter permissions, before entering any user code.
        let setup = (|| {
            setup_mounts(number, root_dir.as_deref(), &binds).map_err(|e| alloc::format!("mount setup: {e}"))?;
            p.no_new_privs.store(true, Ordering::Release);
            p.update_creds(|_| Ok((creds.clone(), ()))).expect("kernel launch grant");
            p.dumpable.store(0, Ordering::Release);
            let exec = match module {
                Some(module) => Exec::from_image(alloc::borrow::Cow::Borrowed(module.bytes)),
                None => Exec::from_path(&path),
            }
            .map_err(|e| alloc::format!("{e}"))?;
            let facts = exec.credential_facts().map_err(|e| alloc::format!("{e}"))?;
            let result = creds.exec(facts, true, false);
            let argv: Vec<&[u8]> = command.iter().map(|s| s.as_bytes()).collect();
            let envp: [&[u8]; 3] = [b"PATH=/usr/local/bin:/bin:/usr/bin", b"HOME=/tmp", b"TERM=vt100"];
            let (space, program) = exec
                .load_with_stack(
                    &argv,
                    &envp,
                    path.as_bytes(),
                    lumen_vm::StackSize::DEFAULT,
                    u64::MAX,
                    p.address_space().and_then(|mm| mm.budget().cloned()),
                )
                .map_err(|e| alloc::format!("{e}"))?;
            space
                .set_exec_ids(program.aux_start(argv.len(), envp.len()), exec.has_interp(), &result)
                .map_err(|_| String::from("initial stack failed"))?;
            p.update_creds(|_| Ok((result.creds.clone(), ()))).expect("initial exec credentials");
            process::set_exe_path(exec.exe_path());
            process::set_exe_location(exec.exe_location());
            process::replace_current_mm(Arc::new(space));
            p.dumpable.store(u8::from(result.dumpable), Ordering::Release);
            Ok::<_, String>(program)
        })();
        published.store(true, Ordering::Release);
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
    if cleanup_default {
        let path = alloc::format!("/tmp/.sandbox-{number}");
        if let Err(error) = lumen_vfs::unlink_at(crate::vfs::tables(), None, path.as_bytes(), true)
            && error != lumen_vfs::VfsError::NoEnt
        {
            log::warn!(target: "sandbox", "sandbox {number}: removing {path}: {error}");
        }
    }
    if let Some(error) = error.lock().take() {
        return ctx.fail(format_args!("sandbox: {error}"));
    }
    let status = match out.lock().take() {
        Some(crate::user::UserExit::Exited(code)) => code,
        _ => 1,
    };
    let _ = writeln!(ctx.out, "sandbox: exit={status}");
}

struct Bind {
    source: String,
    target: String,
    readonly: bool,
}
impl Bind {
    fn parse(value: &str) -> Option<Self> {
        let mut fields = value.split(':');
        let source = fields.next()?;
        let target = fields.next()?;
        let readonly = match fields.next() {
            None => false,
            Some("ro") => true,
            _ => return None,
        };
        if source.is_empty() || !safe_absolute(target) || fields.next().is_some() {
            return None;
        }
        Some(Self { source: String::from(source), target: String::from(target), readonly })
    }
}
fn safe_absolute(path: &str) -> bool {
    path.starts_with('/') && !path.split('/').any(|part| part == "." || part == "..")
}

/// Resolve every mountpoint component without following symlinks. Root is the
/// lookup boundary, so user destinations cannot name a directory outside it.
fn mountpoint(root: &lumen_vfs::Path, name: &str, create: bool) -> Result<lumen_vfs::Path, lumen_vfs::VfsError> {
    use super::syscall::mount::resolve_from;
    use lumen_vfs::{InodeType, ResolveFlags, VfsError};
    if !safe_absolute(name) {
        return Err(VfsError::Inval);
    }
    let mut current = root.clone();
    for part in name.split('/').filter(|p| !p.is_empty()) {
        let flags = ResolveFlags { follow_final: false, ..Default::default() };
        current = match resolve_from(root, &current, part.as_bytes(), flags) {
            Ok(path) => path,
            Err(VfsError::NoEnt) if create => {
                lumen_vfs::mkdir_at(
                    crate::vfs::tables(),
                    lumen_vfs::resolve::LookupStart::Path { root, start: &current },
                    part.as_bytes(),
                    0o755,
                    0,
                )?;
                resolve_from(root, &current, part.as_bytes(), flags)?
            }
            Err(error) => return Err(error),
        };
        if current.inode().inode_type() == InodeType::Symlink {
            return Err(VfsError::Loop);
        }
        if current.inode().inode_type() != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
    }
    Ok(current)
}

fn file_mountpoint(root: &lumen_vfs::Path, target: &str) -> Result<lumen_vfs::Path, lumen_vfs::VfsError> {
    use super::syscall::mount::resolve_from;
    use lumen_vfs::VfsError;
    let (parent, name) = target.rsplit_once('/').ok_or(VfsError::Inval)?;
    let parent = mountpoint(root, if parent.is_empty() { "/" } else { parent }, true)?;
    let start = lumen_vfs::resolve::LookupStart::Path { root, start: &parent };
    let flags = lumen_vfs::ResolveFlags { follow_final: false, ..Default::default() };
    match resolve_from(root, &parent, name.as_bytes(), flags) {
        Ok(path) => {
            if path.inode().inode_type() == lumen_vfs::InodeType::Symlink {
                return Err(VfsError::Loop);
            }
            Ok(path)
        }
        Err(VfsError::NoEnt) => {
            let created = lumen_vfs::open_inode_guarded(
                crate::vfs::tables(),
                start,
                name.as_bytes(),
                lumen_vfs::OpenFlags(lumen_vfs::OpenFlags::O_CREAT | lumen_vfs::OpenFlags::O_EXCL),
                0o644,
                0,
            )?;
            drop(created);
            resolve_from(root, &parent, name.as_bytes(), flags)
        }
        Err(error) => Err(error),
    }
}

/// Linux setup order: copy the namespace while privileged, install a root and
/// restricted binds, mount private tmp/proc/dev, pivot, and detach the old tree.
/// Credentials are dropped only after this succeeds; only stdio was inherited.
fn setup_mounts(number: u32, explicit: Option<&str>, binds: &[Bind]) -> Result<(), lumen_vfs::VfsError> {
    use super::syscall::mount::{bind_paths, mount_at, pivot, resolve_from};
    use lumen_vfs::OpenGuard;
    use lumen_vfs::mount::{MNT_DETACH, MS_NODEV, MS_NOEXEC, MS_NOSUID, MountPolicy};
    use lumen_vfs::namespace::resolve::follow_mounts;
    let process = process::current_process();
    let (ns, fs) = process.prepare_mount_namespace()?;
    process.install_mount_namespace(ns.clone(), fs);
    let (outer, _) = process::current_fs_paths();
    let default = alloc::format!("/tmp/.sandbox-{number}");
    let directory = explicit.unwrap_or(&default);
    let target = mountpoint(&outer, directory, explicit.is_none())?;
    if explicit.is_some() {
        bind_paths(&target, &target, false)?;
    } else {
        mount_at(b"", &target, b"tmpfs", MS_NOSUID | MS_NODEV, b"size=64M,mode=0755")?;
    }
    let root = follow_mounts(&target);
    if explicit.is_some() {
        ns.remount_bind(&root, root.mount().flags() | MountPolicy::NOSUID | MountPolicy::NODEV, false)?;
    }
    let defaults: Vec<Bind> = if explicit.is_none() {
        ["/bin", "/lib", "/usr", "/etc"]
            .into_iter()
            .map(|name| Bind { source: String::from(name), target: String::from(name), readonly: true })
            .collect()
    } else {
        Vec::new()
    };
    for bind in defaults.iter().chain(binds) {
        let source = resolve_from(
            &outer,
            &outer,
            bind.source.as_bytes(),
            lumen_vfs::ResolveFlags { follow_final: true, ..Default::default() },
        )?;
        let destination = if source.inode().inode_type() == lumen_vfs::InodeType::Dir {
            mountpoint(&root, &bind.target, true)?
        } else {
            file_mountpoint(&root, &bind.target)?
        };
        bind_paths(&source, &destination, false)?;
        let mounted = follow_mounts(&destination);
        ns.remount_bind(
            &mounted,
            source.mount().flags()
                | MountPolicy::NOSUID
                | MountPolicy::NODEV
                | if bind.readonly { MountPolicy::RDONLY } else { 0 },
            false,
        )?;
    }
    for (name, kind, flags, data) in [
        ("/tmp", b"tmpfs".as_slice(), MS_NOSUID | MS_NODEV, b"size=64M,mode=1777".as_slice()),
        ("/proc", b"proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, b""),
        ("/dev", b"devfs", MS_NOSUID, b"nodes=null,zero,full,random,urandom,tty,ptmx,pts"),
    ] {
        mount_at(b"", &mountpoint(&root, name, true)?, kind, flags, data)?;
    }
    mount_at(b"", &mountpoint(&root, "/dev/pts", false)?, b"devpts", MS_NOSUID, b"")?;
    pivot(&root, &root)?;
    ns.umount(&follow_mounts(&root), MNT_DETACH)?;
    let cwd = process::Cwd::new(OpenGuard::try_from_path(&root)?, b"/")?;
    process::set_current_cwd(cwd);
    log::info!(target: "sandbox", "sandbox {number}: root {directory}, {} binds, mount ns {}", defaults.len() + binds.len(), ns.id());
    Ok(())
}

crate::ktest!(
    fn sandbox_bind_rejects_explicit_rw_suffix() {
        crate::kassert!(Bind::parse("/src:/dst:rw").is_none());
        crate::kassert!(Bind::parse(":rw").is_none());
        crate::kassert!(Bind::parse("/src:/dst").is_some());
        crate::kassert!(Bind::parse("/src:/dst:ro").is_some());
        Ok(())
    }
);

/// Parse positive, page-aligned binary sizes without wrapping or rounding up.
fn memory_limit(value: &str) -> Option<u64> {
    let (number, scale) = if let Some(number) = value.strip_suffix(['K', 'M', 'G']) {
        let scale = match value.as_bytes().last()? {
            b'K' => 1024u64,
            b'M' => 1024 * 1024,
            b'G' => 1024 * 1024 * 1024,
            _ => unreachable!(),
        };
        (number, scale)
    } else {
        (value, 1)
    };
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bytes = number.parse::<u64>().ok()?.checked_mul(scale)?;
    (bytes >= lumen_vm::PAGE_SIZE && bytes.is_multiple_of(lumen_vm::PAGE_SIZE)).then_some(bytes / lumen_vm::PAGE_SIZE)
}

crate::ktest!(
    fn sandbox_memory_size_validates_units_alignment_and_overflow() {
        use crate::kassert_eq;
        for (input, pages) in [("4096", 1), ("4K", 1), ("32M", 8192), ("1G", 262144)] {
            kassert_eq!(memory_limit(input), Some(pages));
        }
        for input in ["+4K", "0", "1", "4097", "1K", "-1M", "32m", "18446744073709551615G", ""] {
            kassert_eq!(memory_limit(input), None);
        }
        Ok(())
    }
);
