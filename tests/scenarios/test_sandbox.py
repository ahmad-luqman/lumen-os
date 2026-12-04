"""M11 S1: credential drops, exec, procfs isolation, and ambient grants."""

import re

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
    out = run(m, f"sandbox -- m11_cred --probe {target}", 90)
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
