"""M11 S1: credential drops, exec, procfs isolation, and ambient grants."""

import re

from lumen_harness.klog import SANDBOX_MOUNT_ROOT, without_stamp
from lumen_harness.qemu import Devices
from lumen_harness.rng import boot_with_virtio_rng
from lumen_harness.rootfs import copy_rootfs
from lumen_harness.shell import run

PROBE = "/usr/local/bin/m11_cred"
SUID = PROBE + "_suid"


def test_sandbox_drops_capabilities_and_uid(boot, tmp_path):
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    parked = run(m, f"linux {PROBE} --park", 90)
    target = int(re.search(r"ready (\d+)", parked)[1])
    out = run(m, f"sandbox --root / -- m11_cred --probe {target}", 90)
    uid = int(re.search(r"uid=(\d+) euid=\d+", out)[1])
    assert uid >= 100000, out
    for name in ("CapPrm", "CapEff", "CapBnd", "CapAmb"):
        assert re.search(rf"{name}:\s+0000000000000000", out), out
    assert re.search(r"NoNewPrivs:\s+1", out), out
    assert re.findall(r"^ok (\w+) errno=\d+$", out, re.MULTILINE) == [
        "capset",
        "setuid",
        "kill",
        "tkill",
        "groupkill",
        "secret",
        "search",
        "create_search",
        "create",
        "mkdir",
        "unlink",
        "rdwr",
        "truncate",
        "otrunc",
        "faccessat",
        "sticky",
        "utimensat",
        "priority",
        "setscheduler",
        "setparam",
        "affinity",
        "bind",
        "raw",
        "unix",
        "robust",
        "inotify",
        "tiocsctty",
        "owner",
        "chown",
        "chmod_sgid",
        "exe",
        "namespace",
        "procfd",
        "maps",
    ], out
    assert "secure=0" in out, out
    assert "sandbox: exit=0" in out, out
    control = run(m, f"linux {PROBE} --as 1000 -- {SUID}", 90)
    assert "uid=1000 euid=0 suid=0" in control, control
    assert "secure=1 dumpable=0" in control, control
    assert re.search(r"CapPrm:\s+000001ffffffffff", control), control
    inside = run(m, f"sandbox -- {SUID}", 90)
    ids = re.search(r"uid=(\d+) euid=(\d+) suid=(\d+)", inside)
    assert ids and len(set(ids.groups())) == 1, inside
    assert "secure=0" in inside, inside
    assert int(ids[1]) != uid, inside
    assert re.search(r"CapPrm:\s+0000000000000000", inside), inside
    grant = run(m, "sandbox --caps net_bind_service -- m11_cred --exec-self", 90)
    for name in ("CapPrm", "CapEff", "CapBnd", "CapAmb"):
        assert re.search(rf"{name}:\s+0000000000000400", grant), grant
    refused = run(m, "sandbox --caps sys_admin -- m11_cred", 90)
    assert "capability not in allowlist" in refused, refused
    outside = run(m, f"linux /bin/busybox setpriv --nnp --inh-caps +net_bind_service {PROBE}", 90)
    assert re.search(r"NoNewPrivs:\s+1", outside), outside
    assert re.search(r"CapInh:\s+0000000000000400", outside), outside
    module = run(m, "sandbox -- busybox id", 90)
    assert re.search(r"uid=100\d+.*gid=100\d+", module), module
    assert "sandbox: exit=0" in module, module
    for options in ("--uid 0", "--gid 5"):
        refused = run(m, f"sandbox {options} -- m11_cred", 90)
        assert "invalid ids or grant" in refused, refused

    parked_user = run(m, f"linux {PROBE} --park-user", 90)
    assert re.search(r"ready (\d+)", parked_user), parked_user
    refused = run(m, "sandbox --uid 1000 -- m11_cred", 90)
    assert "uid belongs to a live process" in refused, refused


def test_linux_mount_namespace_tools(boot, tmp_path):
    """Busybox unshare/pivot_root/chroot/nsenter use the Linux namespace ABI."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    before = run(m, "linux /bin/busybox cat /proc/self/mountinfo", 90)
    script = (
        "set -e; mkdir -p /tmp/s2-tools/bin /tmp/s2-tools/lib "
        "/tmp/s2-tools/usr /tmp/s2-tools/old; "
        "echo S2_ROOT_MARKER > /tmp/s2-tools/marker; "
        "mount --bind /tmp/s2-tools /tmp/s2-tools; "
        "mount --bind /bin /tmp/s2-tools/bin; "
        "mount --bind /lib /tmp/s2-tools/lib; "
        "mount --bind /usr /tmp/s2-tools/usr; "
        "/bin/busybox chroot /tmp/s2-tools /bin/cat /marker; "
        "/bin/busybox pivot_root /tmp/s2-tools /tmp/s2-tools/old; "
        "umount -l /old; cat /marker; "
        "exec /usr/local/bin/m11_cred --park-user"
    )
    for command in script.split("; "):
        run(m, f"linux /bin/sh -c 'echo \"{command}\" >> /tmp/s2-script'", 90)
    out = run(m, "linux /bin/busybox unshare -m /bin/sh /tmp/s2-script", 90)
    assert out.count("S2_ROOT_MARKER") == 2, out
    target = int(re.search(r"ready (\d+)", out)[1])
    entered = run(m, f"linux /bin/busybox nsenter -t {target} -m /bin/cat /marker", 90)
    assert "S2_ROOT_MARKER" in entered, entered
    after = run(m, "linux /bin/busybox cat /proc/self/mountinfo", 90)
    rows = lambda text: [line for line in text.splitlines() if " - " in line]
    assert rows(after) == rows(before), (before, after)
    run(m, f"linux /bin/busybox kill -9 {target}", 90)
    run(m, "linux /bin/busybox rm -rf /tmp/s2-tools /tmp/s2-script", 90)


def test_scoped_mount_namespace_blocks_escape(boot, tmp_path):
    """The launcher drops outside paths, capabilities and writable bind access."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    parked = run(m, f"linux {PROBE} --park", 90)
    target = int(re.search(r"ready (\d+)", parked)[1])
    out = run(
        m,
        f"sandbox --root /srv/box --bind /srv/data:/data:ro -- m11_escape {target}",
        90,
    )
    expected = {
        "inherited_fd",
        "root_dotdot",
        "fchdir_root",
        "bind_dotdot",
        "absolute_symlink",
        "hidden_host",
        "chroot",
        "mount",
        "umount",
        "pivot",
        "unshare",
        "own_namespace",
        "setns",
        "open_handle",
        "create",
        "write_open",
        "access_write",
        "unix_bind",
        "truncate_open",
        "truncate",
        "mkdir",
        "unlink",
        "rmdir",
        "symlink",
        "link_ro",
        "rename_ro",
        "chmod",
        "chown",
        "utimens",
        "mknod",
        "link_cross_mount",
        "rename_cross_mount",
        "read_data",
        "fchmod",
        "fchown",
        "mmap_readonly_fd",
        "mountinfo",
        "outside_mountinfo",
        "outside_mounts",
        "outside_root",
        "outside_cwd",
        "outside_fd",
        "outside_ns",
        "only_stdio",
    }
    assert set(re.findall(r"^ok (\w+)", out, re.MULTILINE)) == expected, out
    assert "FAIL" not in out and "sandbox: exit=0" in out, out
    mount_logs = [re.fullmatch(SANDBOX_MOUNT_ROOT, without_stamp(log)) for log in out.logs]
    assert any(
        match and match["root"] == "/srv/box" and match["binds"] == "1" for match in mount_logs
    ), out.logs
    default = run(m, "sandbox -- /bin/sh -c 'ls /; cat /proc/self/mountinfo'", 90)
    assert "sandbox: exit=0" in default, default
    for hidden in ("srv", "home", "run", "var"):
        assert hidden not in default.split(), default
    rows = [line.split() for line in default.splitlines() if " - " in line]
    options = {row[4]: set(row[5].split(",")) for row in rows}
    for point in ("/bin", "/lib", "/usr", "/etc"):
        assert {"ro", "nosuid", "nodev"} <= options.get(point, set()), default
    writable = run(
        m, "sandbox --bind /srv/data:/rw -- /bin/sh -c 'echo S2_RW_BIND > /rw/from-sandbox'", 90
    )
    assert "sandbox: exit=0" in writable, writable
    outside = run(m, "linux /bin/cat /srv/data/from-sandbox", 90)
    assert "S2_RW_BIND" in outside, outside
    default_roots = [
        match["root"]
        for log in default.logs + writable.logs
        if (match := re.fullmatch(SANDBOX_MOUNT_ROOT, without_stamp(log)))
    ]
    assert len(default_roots) == 2, (default.logs, writable.logs)
    for leftover in ["/srv/box/.old-root", *default_roots]:
        cleaned = run(m, f"linux /bin/busybox test ! -e {leftover}", 90)
        assert "exit=0" in cleaned, cleaned
    # A launcher bind retains the source's ro/noexec restrictions even when
    # --bind itself does not request :ro.
    for command in (
        "mount --bind /srv/data /srv/data",
        "mount -o remount,bind,ro,noexec /srv/data",
    ):
        mounted = run(m, f"linux /bin/{command}", 90)
        assert "exit=0" in mounted, mounted
    restricted = run(m, "sandbox --bind /srv/data:/locked -- /bin/cat /proc/self/mountinfo", 90)
    rows = [line.split() for line in restricted.splitlines() if " - " in line]
    options = {row[4]: set(row[5].split(",")) for row in rows}
    assert {"ro", "nosuid", "nodev", "noexec"} <= options.get("/locked", set()), restricted
    detached = run(m, "linux /bin/umount /srv/data", 90)
    assert "exit=0" in detached, detached
    for command in ("mount --bind /srv/box /srv/box", "mount -o remount,bind,ro /srv/box"):
        mounted = run(m, f"linux /bin/{command}", 90)
        assert "exit=0" in mounted, mounted
    readonly_root = run(m, "sandbox --root /srv/box -- /bin/echo S2_READONLY_ROOT", 90)
    assert "S2_READONLY_ROOT" in readonly_root and "sandbox: exit=0" in readonly_root, readonly_root
    detached = run(m, "linux /bin/umount /srv/box", 90)
    assert "exit=0" in detached, detached
    for command in (
        "mount --bind /srv/box /srv/box",
        "mount -o remount,bind,noexec /srv/box",
    ):
        mounted = run(m, f"linux /bin/{command}", 90)
        assert "exit=0" in mounted, mounted
    noexec_root = run(m, "sandbox --root /srv/box -- m11_cred", 90)
    assert "EACCES" in noexec_root and "sandbox: exit=0" not in noexec_root, noexec_root
    detached = run(m, "linux /bin/umount /srv/box", 90)
    assert "exit=0" in detached, detached
    run(m, "linux /bin/busybox ln -s /tmp /srv/box/trap", 90)
    refused = run(
        m, "sandbox --root /srv/box --bind /srv/data:/trap -- /bin/busybox echo ESCAPED", 90
    )
    assert "mount setup: ELOOP" in refused and "ESCAPED" not in refused, refused


def test_mount_nosuid_without_no_new_privs(boot, tmp_path):
    """A bind's nosuid flag suppresses set-ID with NNP explicitly clear."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    plain = run(m, f"linux {PROBE} --as 1000 -- {SUID}", 90)
    assert "uid=1000 euid=0 suid=0" in plain, plain
    assert re.search(r"NoNewPrivs:\s+0", plain), plain
    for command in (
        "set -e",
        "mkdir /tmp/s2-suid",
        "mount --bind /usr/local/bin /tmp/s2-suid",
        "mount -o remount,bind,nosuid /tmp/s2-suid",
        "exec /usr/local/bin/m11_cred --as 1000 -- /tmp/s2-suid/m11_cred_suid",
    ):
        run(m, f"linux /bin/sh -c 'echo \"{command}\" >> /tmp/s2-nosuid'", 90)
    out = run(m, "linux /bin/busybox unshare -m /bin/sh /tmp/s2-nosuid", 90)
    assert "uid=1000 euid=1000 suid=1000" in out, out
    assert re.search(r"NoNewPrivs:\s+0", out), out
    assert re.search(r"CapPrm:\s+0000000000000000", out), out


def test_boot_namespace_bind_keeps_process_launch_paths(boot, tmp_path):
    """Two views of root/devfs cannot make the next launch's cwd/stdio ambiguous."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    run(m, "linux /bin/mkdir /tmp/s2-root-bind /tmp/s2-dev-bind", 90)
    first = run(m, "linux /bin/mount --bind / /tmp/s2-root-bind", 90)
    assert "exit=0" in first, first
    second = run(m, "linux /bin/mount --bind /dev /tmp/s2-dev-bind", 90)
    assert "exit=0" in second, second
    launched = run(m, "linux /bin/sh -c 'pwd; echo BOOT_BIND_OK > /tmp/s2-dev-bind/null'", 90)
    assert re.search(r"^/\r?$", launched, re.MULTILINE), launched
    assert "exit=0" in launched, launched
    for target in ("/tmp/s2-dev-bind", "/tmp/s2-root-bind"):
        detached = run(m, f"linux /bin/umount {target}", 90)
        assert "exit=0" in detached, detached
    cleaned = run(m, "linux /bin/rmdir /tmp/s2-root-bind /tmp/s2-dev-bind", 90)
    assert "exit=0" in cleaned, cleaned
