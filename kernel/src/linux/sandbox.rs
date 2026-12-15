//! Kernel launcher for M11 credentials, private mount roots, `--net` peer
//! grants, `--mem` memory budgets and `--store` snapshot quotas.
//! Failed mount or credential setup never enters userspace.
use super::{
    exec::Exec,
    process::{self, ConsoleIo, Stdio},
};
use crate::{mm::user_vm::LoadedProgram, shell::Ctx, term::Place};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
use lumen_cred::{CAP_IPC_LOCK, CAP_NET_BIND_SERVICE, Creds};

static NEXT: AtomicU32 = AtomicU32::new(1);
static LAUNCH: crate::sync::SleepMutex<Vec<u32>> = crate::sync::SleepMutex::new(Vec::new());

/// True if any live process with an address space carries `uid` as its real,
/// effective, saved or filesystem UID.
pub(crate) fn uid_in_use(uid: u32) -> bool {
    process::active_pids()
        .into_iter()
        .filter_map(process::lookup)
        .any(|p| p.address_space().is_some() && p.has_uid(uid))
}

fn check_agent_launch_uids(agent_uids: &mut Vec<u32>, uid: u32) -> Result<(), String> {
    agent_uids.retain(|&u| uid_in_use(u));
    if !agent_uids.is_empty() {
        return Err("an earlier agent process is still alive".into());
    }
    if uid_in_use(uid) {
        return Err("sandbox uid belongs to a live process".into());
    }
    Ok(())
}

/// Perform the initial exec load, credential commit and mm installation shared
/// by `sandbox` and `launch_agent`. Each caller keeps its own `dumpable` policy.
fn load_initial(
    p: &process::Process,
    exec: &Exec,
    creds: &Creds,
    argv: &[&[u8]],
    envp: &[&[u8]],
    path: &[u8],
) -> Result<(LoadedProgram, lumen_cred::ExecResult), String> {
    let facts = exec.credential_facts().map_err(|e| format!("{e}"))?;
    let result = creds.exec(facts, true, false);
    let (space, program) = exec
        .load_with_stack(
            argv,
            envp,
            path,
            lumen_vm::StackSize::DEFAULT,
            u64::MAX,
            p.address_space().and_then(|mm| mm.budget().cloned()),
        )
        .map_err(|e| format!("{e}"))?;
    space
        .set_exec_ids(program.aux_start(argv.len(), envp.len()), &result)
        .map_err(|_| String::from("initial stack failed"))?;
    p.update_creds(|_| Ok((result.creds.clone(), ()))).map_err(|_| String::from("initial exec credentials"))?;
    process::set_exe_path(exec.exe_path());
    process::set_exe_location(exec.exe_location());
    process::replace_current_mm(Arc::new(space));
    Ok((program, result))
}

/// Run with a unique non-root identity and an explicit, bounded ambient grant.
#[cfg_attr(feature = "ktest", allow(dead_code))]
pub fn command(ctx: &mut Ctx<'_>, args: &[String]) {
    if ctx.piped() {
        return ctx.fail("sandbox: not in a pipeline");
    }
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut uid = SANDBOX_UID_BASE.saturating_add(number);
    let mut gid = None;
    let mut grant = 0;
    let mut root_dir = None;
    let mut binds = Vec::new();
    let mut net_policy = None;
    let mut net_seen = false;
    let mut memory_pages = None;
    let mut store_blocks = None;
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
            "--store" => {
                if store_blocks.is_some() {
                    return ctx.fail("sandbox: repeated --store");
                }
                match store_limit(value) {
                    Ok(blocks) => store_blocks = Some(blocks),
                    Err(message) => return ctx.fail(format_args!("sandbox: {message}")),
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
    let creds = match sandbox_creds(uid, gid, grant) {
        Ok(creds) => creds,
        Err(error) => return ctx.fail(format_args!("sandbox: {error}")),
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
    if uid_in_use(uid) {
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
    let store_blocks = store_blocks.and_then(|blocks| {
        store_install_limit(blocks, |message| {
            let _ = writeln!(ctx.out, "sandbox {number}: {message}");
        })
    });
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
        if let Some(blocks) = store_blocks {
            p.install_store_quota(Arc::new(process::store_quota::StoreQuota::new(u64::from(number), blocks)));
        }

        #[cfg(feature = "ktest")]
        if capture_store_launch(&p) {
            process::take_current();
            published.store(true, Ordering::Release);
            return;
        }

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
            let argv: Vec<&[u8]> = command.iter().map(|s| s.as_bytes()).collect();
            let envp: [&[u8]; 3] = [b"PATH=/usr/local/bin:/bin:/usr/bin", b"HOME=/tmp", b"TERM=vt100"];
            let (program, result) = load_initial(&p, &exec, &creds, &argv, &envp, path.as_bytes())?;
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
    process.sandboxed.store(true, core::sync::atomic::Ordering::Release);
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
    fn sandbox_setup_denies_vfio() {
        use crate::{kassert_eq, vfs::vfio};
        // Exercise the real mount setup before dropping any capabilities.
        // Calling the file API directly bypasses the sandbox devfs allowlist.
        let result = process::in_test_process(|_| {
            kassert_eq!(vfio::check(), Ok(()));
            // The ktest tmpfs has no Alpine /bin, /lib, /usr or /etc.
            // Supply an empty explicit root to skip the default binds.
            mountpoint(&process::current_fs_paths().0, "/tmp/.sandbox-735", true).map_err(|_| "sandbox root")?;
            setup_mounts(735, Some("/tmp/.sandbox-735"), &[]).map_err(|_| "sandbox mounts")?;
            kassert_eq!(vfio::File::open(None).err(), Some(lumen_vfs::VfsError::Perm));
            Ok(())
        })?;
        for suffix in ["/tmp", "/proc", "/dev", ""] {
            let path = alloc::format!("/tmp/.sandbox-735{suffix}");
            if let Err(e) = lumen_vfs::unlink_at(crate::vfs::tables(), None, path.as_bytes(), true)
                && e != lumen_vfs::VfsError::NoEnt
            {
                return Err("remove sandbox root");
            }
        }
        result
    }
);

crate::ktest!(
    fn sandbox_bind_rejects_explicit_rw_suffix() {
        crate::kassert!(Bind::parse("/src:/dst:rw").is_none());
        crate::kassert!(Bind::parse(":rw").is_none());
        crate::kassert!(Bind::parse("/src:/dst").is_some());
        crate::kassert!(Bind::parse("/src:/dst:ro").is_some());
        Ok(())
    }
);

/// Parse the shared positive, block-aligned store size grammar.
pub(crate) fn store_limit(value: &str) -> Result<u64, &'static str> {
    memory_limit(value).ok_or("invalid store size (bytes or K, M, G)")
}

fn store_install_limit(blocks: u64, report: impl FnOnce(&str)) -> Option<u64> {
    #[cfg(feature = "ktest")]
    let probe = STORE_LAUNCH_PROBE.lock().clone();
    #[cfg(feature = "ktest")]
    let pool = if let Some(probe) = probe { probe.pool } else { boot_store_pool() };
    #[cfg(not(feature = "ktest"))]
    let pool = boot_store_pool();
    match pool {
        Some(pool) => {
            if blocks > pool {
                report(&format!("store quota clamped from {blocks} to {pool} blocks"));
            }
            Some(blocks.min(pool))
        }
        None => {
            report("no snapshot store attached; --store is inert");
            None
        }
    }
}

fn boot_store_pool() -> Option<u64> {
    Some(crate::vfs::root_ext4()?.snap_device()?.status().pool_blocks)
}

/// Parse positive, page-aligned binary sizes without wrapping or rounding up.
pub(crate) fn memory_limit(value: &str) -> Option<u64> {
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

const LAUNCH_WAIT_SLEEP_NS: u64 = 1_000_000;
const LAUNCH_WARN_ROUNDS: u32 = 30_000;
/// Default sandbox and agent uids are this plus the sandbox number, which starts at 1.
const SANDBOX_UID_BASE: u32 = 100_000;
/// Shared primary group for every agent session so later sessions can edit,
/// rename and remove files earlier sessions created in `/srv/agent`. Chosen
/// above Alpine's `/etc/group` and 16-bit special IDs (`0..=65535`) and below
/// the default sandbox ids.
const AGENT_GID: u32 = 99_000;
const AGENT_WORKSPACE_MODE: u16 = 0o2775;
const _: () = assert!(AGENT_GID > 65_535 && AGENT_GID < SANDBOX_UID_BASE);

/// Build a plain `sandbox` process's credentials, reserving [`AGENT_GID`] for
/// agent sessions.
fn sandbox_creds(uid: u32, gid: Option<u32>, grant: u64) -> Result<Creds, String> {
    let gid = gid.unwrap_or(uid);
    if gid == AGENT_GID {
        return Err(format!("gid {AGENT_GID} is reserved for agent sessions"));
    }
    Creds::sandbox(uid, gid, grant).map_err(|_| String::from("invalid ids or grant"))
}

crate::ktest!(
    fn sandbox_creds_reserves_agent_gid() {
        use crate::kassert_eq;
        let reserved = format!("gid {AGENT_GID} is reserved for agent sessions");
        kassert_eq!(sandbox_creds(SANDBOX_UID_BASE + 1, Some(AGENT_GID), 0), Err(reserved.clone()));
        kassert_eq!(sandbox_creds(AGENT_GID, None, 0), Err(reserved));
        let ok = sandbox_creds(AGENT_GID, Some(5000), 0).map_err(|_| "explicit non-agent gid")?;
        kassert_eq!((ok.uids().effective, ok.gids().effective), (AGENT_GID, 5000));
        kassert_eq!(sandbox_creds(0, None, 0), Err(String::from("invalid ids or grant")));
        kassert_eq!(sandbox_creds(SANDBOX_UID_BASE + 1, Some(5), 0), Err(String::from("invalid ids or grant")));
        Ok(())
    }
);

/// Build an agent session's initial credentials: its own UID, the shared
/// [`AGENT_GID`], and no capabilities.
fn agent_creds(uid: u32) -> Result<Creds, &'static str> {
    Creds::sandbox(uid, AGENT_GID, 0).map_err(|_| "sandbox credentials")
}

/// Own `/srv/agent` as `uid:AGENT_GID` with mode `02775` (setgid and
/// group-writable) so new children inherit [`AGENT_GID`] and subdirectories
/// inherit SGID. Existing children are not walked or re-chowned. If `set_mode`
/// fails after `set_owner`, the next launch retries both and repairs the mode.
fn prepare_agent_workspace(inode: &dyn lumen_vfs::VfsInode, uid: u32) -> Result<(), String> {
    inode.set_owner(Some(uid), Some(AGENT_GID)).map_err(|e| format!("workspace owner: {e}"))?;
    inode.set_mode(AGENT_WORKSPACE_MODE).map_err(|e| format!("workspace mode: {e}"))
}

fn check_env_metadata(uid: u32, mode: u16) -> Result<(), &'static str> {
    if uid != 0 || mode & 0o077 != 0 {
        return Err("/etc/lumen-agent.env must be root-owned with no group or other access");
    }
    Ok(())
}

crate::ktest!(
    fn sandbox_agent_env_metadata_requires_root_and_private_mode() {
        use crate::{kassert, kassert_eq};
        kassert_eq!(check_env_metadata(0, 0o100600), Ok(()));
        kassert_eq!(check_env_metadata(0, 0o600), Ok(()));
        kassert_eq!(check_env_metadata(0, 0o100700), Ok(()));
        kassert_eq!(check_env_metadata(0, 0o700), Ok(()));
        kassert!(check_env_metadata(0, 0o100640).is_err());
        kassert!(check_env_metadata(0, 0o100604).is_err());
        kassert!(check_env_metadata(1000, 0o100600).is_err());
        Ok(())
    }
);

/// Reserve the monotonic sandbox identity used by C2's audit and namespaces.
pub(crate) fn agent_identity() -> Result<(u32, u32), String> {
    let number = NEXT
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map_err(|_| "sandbox ids exhausted")?;
    let uid = SANDBOX_UID_BASE.checked_add(number).ok_or("sandbox uids exhausted")?;
    Ok((number, uid))
}

/// Named launch budgets keep memory pages and store blocks distinct at call sites.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AgentLimits {
    pub memory_pages: u64,
    pub store_blocks: u64,
    pub store_is_default: bool,
}

/// Launch C2 through the same checked mount setup and credential transition as
/// `sandbox`. Only null/pipe stdio exists before node loads; fd 3 is added last.
pub(crate) fn launch_agent(
    session: Arc<process::agent::Session>,
    peer: lumen_shell::agent::Peer,
    limits: AgentLimits,
    task: String,
) -> Result<(), String> {
    use lumen_vfs::OpenFlags;
    let store_blocks = store_install_limit(limits.store_blocks, |message| {
        let default =
            if limits.store_is_default && message.starts_with("store quota clamped") { "default " } else { "" };
        let notice = format!("agent {}: {default}{message}", session.number);
        #[cfg(feature = "ktest")]
        {
            let probe = STORE_LAUNCH_PROBE.lock().clone();
            if let Some(probe) = probe {
                let captured = notice.clone();
                *probe.notice.lock() = Some(captured);
            }
        }
        session.print(&notice);
    });
    let mut agent_uids = LAUNCH.lock();
    let number = session.sandbox;
    let uid = session.uid;
    check_agent_launch_uids(&mut agent_uids, uid)?;
    let mut env = alloc::vec![
        String::from("PATH=/usr/local/bin:/bin:/usr/bin"),
        String::from("HOME=/"),
        format!("ANTHROPIC_BASE_URL=https://{peer}"),
        String::from("NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt")
    ];
    // Read trusted launch configuration before pivoting. The key enters node's
    // environment (not its task, logs or the sandbox filesystem); `agent.mjs`
    // strips `ANTHROPIC_*` before spawning `run` children. Lumen has no
    // `/proc/<pid>/environ`, `mem` or ptrace, so the key is reachable only
    // inside node; leaving `dumpable` at 0 keeps node's other `/proc/<pid>`
    // entries root-owned.
    #[cfg(feature = "ktest")]
    let probe = STORE_LAUNCH_PROBE.lock().is_some();
    #[cfg(not(feature = "ktest"))]
    let probe = false;
    if !probe {
        let config = process::open_kernel_file(b"/etc/lumen-agent.env", OpenFlags::O_RDONLY, 0)
            .map_err(|e| format!("/etc/lumen-agent.env: {e}"))?;
        let metadata = config.inode().stat().map_err(|e| format!("agent environment metadata: {e}"))?;
        check_env_metadata(metadata.uid, metadata.mode)?;
        let mut bytes = [0; lumen_shell::agent::LINE_LIMIT + 1];
        let n = config.read_at(0, &mut bytes).map_err(|e| format!("agent environment: {e}"))?;
        for entry in lumen_shell::agent::parse_env(&bytes[..n])? {
            env.push(entry.into());
        }
        drop(config);
    }
    let creds = agent_creds(uid)?;
    let budget = Arc::new(lumen_proc::budget::MemBudget::new(u64::from(number), limits.memory_pages));
    let space = crate::mm::user_vm::AddressSpace::new_with_budget(Some(budget)).map_err(|_| "agent address space")?;
    let (reader, writer) = super::pipe::new_pipe(false).map_err(|_| "agent pipe")?;
    let result: Arc<crate::sync::SpinLock<Option<Result<(), String>>>> = Arc::new(crate::sync::SpinLock::new(None));
    let out = result.clone();
    let child = session.clone();
    // The reader starts before node, so a full output pipe never stalls launch.
    let _ = crate::sched::spawn("agent-output", move || process::agent::drain(session, reader))
        .map_err(|_| "output worker")?;
    agent_uids.push(uid);
    let handle = match crate::sched::spawn_user_on(
        crate::arch::cpu_index(),
        lumen_trace::ThreadName::from_path("node"),
        Arc::new(space),
        move || {
            let stdio = match Stdio::agent(writer) {
                Ok(stdio) => stdio,
                Err(error) => {
                    let failure = Err(format!("agent stdio: {error}"));
                    *out.lock() = Some(failure);
                    child.exited();
                    return;
                }
            };
            let pid = process::register_current(ConsoleIo::Serial, false, Vec::new(), None, stdio);
            let p = process::current_process();
            p.install_net_namespace(child.ns.clone());
            if let Some(blocks) = store_blocks {
                p.install_store_quota(Arc::new(process::store_quota::StoreQuota::new(u64::from(number), blocks)));
            }
            #[cfg(feature = "ktest")]
            if capture_store_launch(&p) {
                process::take_current();
                child.exited();
                *out.lock() = Some(Ok(()));
                return;
            }
            let setup = (|| {
                // register_current links a fresh root as its own group/session leader.
                // A second setsid would correctly return EPERM for that leader.
                if process::getsid(0) != Ok(pid) || p.controlling_tty().is_some() {
                    return Err(String::from("agent session isolation"));
                }
                let binds: Vec<Bind> = ["/bin", "/lib", "/usr", "/etc/ssl"]
                    .into_iter()
                    .map(|path| Bind { source: path.into(), target: path.into(), readonly: true })
                    .collect();
                // The persistent workspace is trusted only as a no-symlink directory.
                let (root, _) = process::current_fs_paths();
                let workspace = mountpoint(&root, "/srv/agent", false).map_err(|e| format!("workspace: {e}"))?;
                prepare_agent_workspace(workspace.inode().as_ref(), uid)?;
                // Mountpoint stubs `setup_mounts` creates on a fresh workspace inherit AGENT_GID (root-owned, not group-writable).
                setup_mounts(number, Some("/srv/agent"), &binds).map_err(|e| format!("agent mounts: {e}"))?;
                p.no_new_privs.store(true, Ordering::Release);
                p.update_creds(|_| Ok((creds.clone(), ()))).map_err(|_| String::from("agent credentials"))?;
                // Keep dumpable at 0 across node's initial exec so node's other
                // `/proc/<pid>` entries remain root-owned (Lumen has no
                // `/proc/<pid>/environ`, `mem` or ptrace).
                p.dumpable.store(0, Ordering::Release);
                let exec = Exec::from_path("/usr/bin/node").map_err(|e| format!("{e}"))?;
                let argv: [&[u8]; 3] = [b"/usr/bin/node", b"/usr/lib/lumen-agent/agent.mjs", task.as_bytes()];
                let envp: Vec<&[u8]> = env.iter().map(|s| s.as_bytes()).collect();
                let (program, _) = load_initial(&p, &exec, &creds, &argv, &envp, b"/usr/bin/node")?;
                process::agent::install_control(child.clone()).map_err(|e| format!("agent fd: {e}"))?;
                child.started(pid)?;
                Ok::<_, String>(program)
            })();
            match setup {
                Ok(program) => {
                    *out.lock() = Some(Ok(()));
                    // SAFETY: this process owns the loaded node image and its initial stack.
                    unsafe { crate::arch::syscall::enter_ring3(program.entry, program.rsp, 0x0202) };
                }
                Err(e) => *out.lock() = Some(Err(e)),
            }
            process::take_current();
            child.exited();
        },
    ) {
        Ok(handle) => handle,
        Err(_) => {
            agent_uids.pop();
            return Err("agent spawn".into());
        }
    };
    let mut rounds: u32 = 0;
    let mut warned = false;
    let outcome = loop {
        if let Some(outcome) = result.lock().take() {
            break outcome;
        }
        rounds = rounds.saturating_add(1);
        if !warned && rounds == LAUNCH_WARN_ROUNDS {
            log::warn!(target: "agent", "agent launch for uid {uid} is still waiting for setup");
            warned = true;
        }
        crate::time::sleep(LAUNCH_WAIT_SLEEP_NS);
    };
    // Dropping JoinHandle detaches; the process owns its teardown continuation.
    drop(handle);
    outcome
}

#[cfg(feature = "ktest")]
pub(crate) fn check_and_record_agent_uid_for_test(uid: u32, record: bool) -> Result<(), String> {
    let mut agent_uids = LAUNCH.lock();
    check_agent_launch_uids(&mut agent_uids, uid)?;
    if record {
        agent_uids.push(uid);
    }
    Ok(())
}

crate::ktest!(
    fn sandbox_store_size_and_repeat_are_refused() {
        use crate::kassert_eq;
        kassert_eq!(store_limit("4K"), Ok(1));
        kassert_eq!(store_limit("1K"), Err("invalid store size (bytes or K, M, G)"));
        let mut console = crate::shell::Captured::default();
        let history = lumen_shell::History::new(0);
        let args = ["--store", "4K", "--store", "8K", "--", "ignored"].map(String::from);
        command(&mut Ctx::new(&mut console, false, &history), &args);
        kassert_eq!(console.text.as_str(), "sandbox: repeated --store\n");
        Ok(())
    }
);

// A launch test substitutes the boot store capacity and work after registration;
// the agent also skips reading and checking /etc/lumen-agent.env. It runs the
// real parser, clamp, spawn and install statements; observations come from the
// launched thread's current process, and notices retain the printed text.
#[cfg(feature = "ktest")]
static STORE_LAUNCH_PROBE: crate::sync::SpinLock<Option<Arc<StoreLaunchObservation>>> =
    crate::sync::SpinLock::new(None);
#[cfg(feature = "ktest")]
struct StoreLaunchObservation {
    pool: Option<u64>,
    limit: crate::sync::SpinLock<Option<Option<u64>>>,
    notice: crate::sync::SpinLock<Option<String>>,
}
#[cfg(feature = "ktest")]
pub(crate) struct StoreLaunchProbe(Arc<StoreLaunchObservation>);
#[cfg(feature = "ktest")]
impl StoreLaunchProbe {
    pub(crate) fn new(pool: Option<u64>) -> Self {
        let observation = Arc::new(StoreLaunchObservation {
            pool,
            limit: crate::sync::SpinLock::new(None),
            notice: crate::sync::SpinLock::new(None),
        });
        assert!(STORE_LAUNCH_PROBE.lock().replace(observation.clone()).is_none());
        Self(observation)
    }
    pub(crate) fn take_notice(&self) -> Option<String> {
        self.0.notice.lock().take()
    }
    pub(crate) fn observed(&self) -> Option<Option<u64>> {
        *self.0.limit.lock()
    }
}
#[cfg(feature = "ktest")]
impl Drop for StoreLaunchProbe {
    fn drop(&mut self) {
        *STORE_LAUNCH_PROBE.lock() = None;
    }
}
#[cfg(feature = "ktest")]
fn capture_store_launch(p: &process::Process) -> bool {
    let probe = STORE_LAUNCH_PROBE.lock().clone();
    if let Some(probe) = probe {
        *probe.limit.lock() = Some(p.store_quota().map(|q| q.limit()));
        true
    } else {
        false
    }
}

crate::ktest!(
    fn sandbox_store_options_install_clamped_quota_in_launched_thread() {
        use crate::kassert_eq;
        for (option, pool, expected, message) in [
            (None, Some(8), None, None),
            (Some("4K"), Some(8), Some(1), None),
            (Some("4G"), Some(8), Some(8), Some("store quota clamped from 1048576 to 8 blocks")),
            (Some("4K"), None, None, Some("no snapshot store attached; --store is inert")),
        ] {
            let probe = StoreLaunchProbe::new(pool);
            let mut args = Vec::new();
            if let Some(value) = option {
                args.extend([String::from("--store"), String::from(value)]);
            }
            args.extend([String::from("--"), String::from("ignored")]);
            let mut console = crate::shell::Captured::default();
            let history = lumen_shell::History::new(0);
            command(&mut Ctx::new(&mut console, false, &history), &args);
            kassert_eq!(probe.observed(), Some(expected));
            if let Some(message) = message {
                kassert_eq!(console.text.matches(message).count(), 1);
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn sandbox_agent_workspace_shared_group_allows_later_session_writes() {
        use crate::{kassert, kassert_eq, vfs::ext4};
        use lumen_vfs::{OpenFlags, RenameFlags, VfsError, VfsInode, ops};

        const UID_A: u32 = SANDBOX_UID_BASE + 1;
        const UID_B: u32 = SANDBOX_UID_BASE + 2;
        const UID_OTHER: u32 = SANDBOX_UID_BASE + 3;
        const AGENT_UMASK: u16 = 0o002;

        process::in_test_process(|_| {
            let ext = ext4::ktest_util::mount(crate::vfs::build_minimal_ext4_image_blocks(256), 676)?;
            let p = process::current_process();
            let create = |path: &[u8]| {
                ops::open_inode(
                    &ext.tables,
                    None,
                    path,
                    OpenFlags(OpenFlags::O_CREAT | OpenFlags::O_WRONLY),
                    0o666,
                    AGENT_UMASK,
                )
                .map(|(inode, _)| inode)
            };
            let append = |path: &[u8]| {
                ops::open_inode(
                    &ext.tables,
                    None,
                    path,
                    OpenFlags(OpenFlags::O_WRONLY | OpenFlags::O_APPEND),
                    0,
                    AGENT_UMASK,
                )
                .map(|(inode, _)| inode)
            };
            let gone = |path: &[u8]| {
                ops::open_inode(&ext.tables, None, path, OpenFlags(OpenFlags::O_RDONLY), 0, 0).err()
                    == Some(VfsError::NoEnt)
            };
            let owner_mode =
                |inode: &dyn VfsInode| inode.stat().map(|m| (m.uid, m.gid, m.mode & 0o7777)).map_err(|_| "stat");

            // `/agent` starts root:root 0755, as the image stages it.
            let workspace = ops::mkdir_at(&ext.tables, None, b"/agent", 0o755, 0).map_err(|_| "mkdir workspace")?;
            kassert_eq!(owner_mode(workspace.as_ref())?, (0, 0, 0o755));
            // Pre-existing legacy file owned uid_a:uid_a 0644 must not be walked or re-chowned at launch.
            let legacy = create(b"/agent/legacy.txt").map_err(|_| "create legacy")?;
            legacy.set_owner(Some(UID_A), Some(UID_A)).map_err(|_| "legacy owner")?;
            legacy.set_mode(0o644).map_err(|_| "legacy mode")?;

            // Session 1: launch setup as root, then drop to session 1's agent credentials.
            kassert_eq!(prepare_agent_workspace(workspace.as_ref(), UID_A), Ok(()));
            kassert_eq!(owner_mode(workspace.as_ref())?, (UID_A, AGENT_GID, 0o2775));

            // Prove SGID inheritance by behaviour: root's own gid is 0, yet a file created here gets AGENT_GID.
            let root_probe = create(b"/agent/root-probe.txt").map_err(|_| "root probe")?;
            kassert_eq!(owner_mode(root_probe.as_ref())?, (0, AGENT_GID, 0o664));
            ops::unlink_at(&ext.tables, None, b"/agent/root-probe.txt", false).map_err(|_| "unlink probe")?;

            let creds_a = agent_creds(UID_A)?;
            kassert_eq!((creds_a.uids().effective, creds_a.gids().effective), (UID_A, AGENT_GID));
            p.update_creds(|_| Ok((creds_a.clone(), ()))).map_err(|_| "creds session 1")?;

            let note = create(b"/agent/note.txt").map_err(|_| "session 1 create note")?;
            kassert_eq!(note.write_at(0, b"first\n"), Ok(6));
            kassert_eq!(owner_mode(note.as_ref())?, (UID_A, AGENT_GID, 0o664));

            let sub = ops::mkdir_at(&ext.tables, None, b"/agent/sub", 0o777, AGENT_UMASK)
                .map_err(|_| "session 1 mkdir sub")?;
            kassert_eq!(owner_mode(sub.as_ref())?, (UID_A, AGENT_GID, 0o2775));

            let nested = create(b"/agent/sub/nested.txt").map_err(|_| "session 1 create nested")?;
            kassert_eq!(nested.write_at(0, b"nested\n"), Ok(7));
            kassert_eq!(owner_mode(nested.as_ref())?, (UID_A, AGENT_GID, 0o664));

            // Session 2: launch setup as root, then drop to session 2's agent credentials.
            p.update_creds(|_| Ok((Creds::root(), ()))).map_err(|_| "restore root")?;
            kassert_eq!(prepare_agent_workspace(workspace.as_ref(), UID_B), Ok(()));
            kassert_eq!(owner_mode(workspace.as_ref())?, (UID_B, AGENT_GID, 0o2775));

            let creds_b = agent_creds(UID_B)?;
            p.update_creds(|_| Ok((creds_b.clone(), ()))).map_err(|_| "creds session 2")?;

            // Legacy file kept uid_a:uid_a 0644: in-place write is refused, unlink in the group-writable root succeeds.
            kassert_eq!(owner_mode(legacy.as_ref())?, (UID_A, UID_A, 0o644));
            kassert_eq!(append(b"/agent/legacy.txt").err(), Some(VfsError::Acces));
            ops::unlink_at(&ext.tables, None, b"/agent/legacy.txt", false).map_err(|_| "unlink legacy")?;
            kassert!(gone(b"/agent/legacy.txt"));

            // Session 2 appends to and renames session 1's file.
            let appended = append(b"/agent/note.txt").map_err(|_| "session 2 append open")?;
            let len = appended.stat().map_err(|_| "stat before append")?.size;
            kassert_eq!(appended.write_at(len, b"second\n"), Ok(7));
            ops::rename_at2(&ext.tables, None, b"/agent/note.txt", None, b"/agent/renamed.txt", RenameFlags::default())
                .map_err(|_| "session 2 rename")?;
            let renamed =
                ops::open_inode(&ext.tables, None, b"/agent/renamed.txt", OpenFlags(OpenFlags::O_RDONLY), 0, 0)
                    .map_err(|_| "open renamed")?
                    .0;
            kassert_eq!(owner_mode(renamed.as_ref())?, (UID_A, AGENT_GID, 0o664));
            let mut content = [0u8; 16];
            let read = renamed.read_at(0, &mut content).map_err(|_| "read renamed")?;
            kassert_eq!(&content[..read], b"first\nsecond\n");

            // Session 2 overwrites session 1's file with O_WRONLY|O_CREAT|O_TRUNC (what write_file does).
            let overwritten = ops::open_inode(
                &ext.tables,
                None,
                b"/agent/renamed.txt",
                OpenFlags(OpenFlags::O_WRONLY | OpenFlags::O_CREAT | OpenFlags::O_TRUNC),
                0o666,
                AGENT_UMASK,
            )
            .map_err(|_| "session 2 overwrite")?
            .0;
            kassert_eq!(overwritten.write_at(0, b"new"), Ok(3));
            kassert_eq!(overwritten.stat().map_err(|_| "stat overwritten")?.size, 3);
            let read = overwritten.read_at(0, &mut content).map_err(|_| "read overwritten")?;
            kassert_eq!(&content[..read], b"new");

            // Session 2 creates a file in and deletes session 1's file from session 1's subdirectory.
            let from_two = create(b"/agent/sub/from-two.txt").map_err(|_| "session 2 create in sub")?;
            kassert_eq!(from_two.write_at(0, b"two\n"), Ok(4));
            kassert_eq!(owner_mode(from_two.as_ref())?, (UID_B, AGENT_GID, 0o664));
            ops::unlink_at(&ext.tables, None, b"/agent/sub/nested.txt", false)
                .map_err(|_| "session 2 delete nested")?;
            kassert!(gone(b"/agent/sub/nested.txt"));

            // A third identity without AGENT_GID gets EACCES on writes, creates, renames and deletes.
            let outsider = Creds::sandbox(UID_OTHER, UID_OTHER, 0).map_err(|_| "outsider creds")?;
            p.update_creds(|_| Ok((outsider.clone(), ()))).map_err(|_| "creds outsider")?;
            kassert_eq!(append(b"/agent/renamed.txt").err(), Some(VfsError::Acces));
            kassert_eq!(create(b"/agent/sub/outsider.txt").err(), Some(VfsError::Acces));
            kassert_eq!(
                ops::rename_at2(
                    &ext.tables,
                    None,
                    b"/agent/renamed.txt",
                    None,
                    b"/agent/stolen.txt",
                    RenameFlags::default(),
                )
                .err(),
                Some(VfsError::Acces)
            );
            kassert_eq!(ops::unlink_at(&ext.tables, None, b"/agent/renamed.txt", false).err(), Some(VfsError::Acces));

            // Session 2 can also delete session 1's renamed file in the workspace root.
            p.update_creds(|_| Ok((creds_b.clone(), ()))).map_err(|_| "restore session 2")?;
            ops::unlink_at(&ext.tables, None, b"/agent/renamed.txt", false).map_err(|_| "session 2 delete renamed")?;
            kassert!(gone(b"/agent/renamed.txt"));
            Ok(())
        })?
    }
);
