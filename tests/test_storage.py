"""Storage: the drive tiles, the progressive disk usage scan and the Disk Manager's guards.

No test here touches a real drive. lsblk, the mount table and every command are faked; the
commands a change would run are recorded and compared.
"""
import json
import sys
import time
from pathlib import Path

import pytest

from backend import diskusage, storage

ROOT = Path(__file__).resolve().parent.parent
GIB = 1024 ** 3
MIB = storage.MIB


def part(name, size, fstype="", label="", mps=(), parttype="Linux filesystem", uuid="", children=None):
    n = {"name": name, "path": f"/dev/{name}", "type": "part", "size": size, "fstype": fstype or None, "label": label or None,
         "uuid": uuid or None, "partuuid": None, "mountpoints": list(mps) or [None], "parttypename": parttype}
    if children:
        n["children"] = children
    return n


def disk(name, size, kids=(), pttype="gpt", tran="sata", rm=False, model="Test Disk", **extra):
    return {"name": name, "path": f"/dev/{name}", "type": "disk", "size": size, "fstype": None, "mountpoints": [None], "model": model,
            "vendor": "ACME", "serial": "S1", "tran": tran, "rm": rm, "ro": False, "pttype": pttype, "hotplug": rm, "rota": True,
            "children": list(kids), **extra}


LAYOUT = [
    disk("nvme0n1", 256 * GIB, [
        part("nvme0n1p1", 512 * MIB, "vfat", "bootfs", ["/boot/firmware"], "EFI System"),
        part("nvme0n1p2", 200 * GIB, "ext4", "rootfs", ["/"]),
        part("nvme0n1p3", 20 * GIB, "ext4", "data", ["/srv/data"], uuid="1111-data"),
    ], tran="nvme", model="Fast NVMe"),
    disk("sda", 4000 * GIB, [
        part("sda1", 16 * MIB, parttype="Microsoft reserved"),
        part("sda2", 1000 * GIB, "ntfs", "Movies", ["/media/a51/Movies"], "Microsoft basic data", uuid="AAAA"),
    ], tran="usb", rm=True, model="Big USB"),
    disk("sdb", 500 * GIB, [], pttype=None, tran="usb", rm=True, model="Blank Stick"),
    disk("sdc", 100 * GIB, [part("sdc1", 50 * GIB, "LVM2_member", children=[{"name": "vg-root", "type": "lvm", "mountpoints": ["/var"]}])]),
    {"name": "loop0", "type": "loop", "size": 2 * GIB, "mountpoints": [None]},
    {"name": "mmcblk0boot0", "type": "disk", "size": 4 * MIB, "mountpoints": [None]},
    {"name": "zram0", "type": "disk", "size": GIB, "mountpoints": ["[SWAP]"]},
]
STARTS = {"nvme0n1p1": 1 * MIB, "nvme0n1p2": 513 * MIB, "nvme0n1p3": 513 * MIB + 200 * GIB,
          "sda1": 1 * MIB, "sda2": 17 * MIB, "sdc1": 1 * MIB}
NUMBERS = {"nvme0n1p1": 1, "nvme0n1p2": 2, "nvme0n1p3": 3, "sda1": 1, "sda2": 2, "sdc1": 1}


@pytest.fixture
def fake(monkeypatch, tmp_path):
    """A machine with a system NVMe, a USB drive with data, a blank stick and an LVM disk. Returns the commands run."""
    ran = []

    def run(argv, stdin=None, timeout=120):
        ran.append((list(argv), stdin))
        return 0, ""

    def read(path):
        name = path.split("/")[4] if path.startswith("/sys/class/block/") else ""
        if path.endswith("/start"):
            return str(STARTS.get(name, 0) // 512)
        if path.endswith("/partition"):
            return str(NUMBERS.get(name, ""))
        return ""
    fstab = tmp_path / "fstab"
    fstab.write_text("proc /proc proc defaults 0 0\nUUID=1111-data /srv/data ext4 defaults 0 2\n")
    monkeypatch.setattr(storage, "IS_LINUX", True)
    monkeypatch.setattr(storage, "_lsblk", lambda: json.loads(json.dumps(LAYOUT)))
    monkeypatch.setattr(storage, "_run", run)
    monkeypatch.setattr(storage, "_read", read)
    monkeypatch.setattr(storage, "_which", lambda tool: None if tool in ("mkfs.xfs", "smartctl") else f"/usr/sbin/{tool}")
    monkeypatch.setattr(storage, "FSTAB", fstab)
    monkeypatch.setattr(storage, "FSTAB_BACKUP", tmp_path / "fstab.bak")
    monkeypatch.setattr(storage, "_mountinfo", lambda: [])
    monkeypatch.setattr(storage.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(storage.psutil, "disk_usage", lambda mp: type("U", (), {"total": 100, "used": 40, "free": 60, "percent": 40.0})())
    monkeypatch.setattr(storage.jobs, "launch_fn", lambda title, fn, meta=None: storage.jobs.FnJob(title, fn, meta=meta))   # made, never started
    monkeypatch.delenv("AURORA_STORAGE_LOOP", raising=False)
    yield ran
    assert storage._BUSY.acquire(blocking=False), "an operation left the one-at-a-time lock held"
    storage._BUSY.release()


def names(ran):
    return [" ".join(a) for a, _ in ran]


# ----------------------------------------------------------------------------- reading the drives
def test_overview_lists_real_drives_and_marks_what_the_system_needs(fake):
    ov = storage.overview()
    assert [d["name"] for d in ov["disks"]] == ["nvme0n1", "sdc", "sda", "sdb"]   # system first, removable last; loops, zram and eMMC boot areas left out
    nv, sdc, sda, sdb = ov["disks"]
    assert nv["system"] and nv["model"] == "Fast NVMe" and nv["bus"] == "nvme"
    assert [p["locked"] for p in nv["partitions"]] == ["system", "system", None]
    assert nv["partitions"][2]["at_start"] == "manual"                     # a hand-written fstab line
    assert sdc["system"] and sdc["partitions"][0]["locked"] == "system"   # /var sits on LVM on top of it
    assert not sda["system"] and sda["removable"] and [p["locked"] for p in sda["partitions"]] == [None, None]
    assert sda["partitions"][1]["mountpoints"] == ["/media/a51/Movies"] and sda["partitions"][1]["used"] == 40
    assert sdb["blank"] and not sdb["partitions"] and sdb["free"] == []
    assert ov["can_manage"] and not ov["smart"]
    fs = {f["id"]: f for f in ov["filesystems"]}
    assert fs["ext4"]["available"] and not fs["xfs"]["available"] and fs["xfs"]["package"] == "xfsprogs"


def test_free_space_is_found_between_and_after_partitions(fake):
    sda = next(d for d in storage.overview()["disks"] if d["name"] == "sda")
    (gap,) = sda["free"]
    assert gap["start"] == 17 * MIB + 1000 * GIB and gap["start"] % MIB == 0
    assert gap["start"] + gap["size"] == 4000 * GIB - MIB                  # the end of a GPT disk holds its backup table
    # leftovers of a few MB are alignment, not space; logical partitions of an MBR disk live inside the extended one
    parts = [{"start": MIB, "size": 10 * GIB, "number": 1}, {"start": 10 * GIB + 9 * MIB, "size": 20 * GIB, "number": 2},
             {"start": 12 * GIB, "size": GIB, "number": 5}]
    assert storage._gaps(40 * GIB, "dos", parts) == [{"start": 30 * GIB + 9 * MIB, "size": 10 * GIB - 9 * MIB}]
    assert storage._gaps(40 * GIB, "", parts) == []


# ----------------------------------------------------------------------------- the guards
@pytest.mark.parametrize("call", [
    lambda: storage.format_volume("nvme0n1p2", "ext4", "x", "nvme0n1p2"),
    lambda: storage.format_volume("/dev/nvme0n1p1", "vfat", "", "nvme0n1p1"),
    lambda: storage.delete_partition("nvme0n1p2", "nvme0n1p2"),
    lambda: storage.unmount("nvme0n1p2"),
    lambda: storage.erase_disk("nvme0n1", "gpt", "ext4", "", "nvme0n1"),
    lambda: storage.erase_disk("sdc", "gpt", "", "", "sdc"),
    lambda: storage.eject("nvme0n1"),
    lambda: storage.format_volume("sdc1", "ext4", "", "sdc1"),
    lambda: storage.set_label("nvme0n1p2", "x"),
    lambda: storage.check("nvme0n1p2"),
])
def test_nothing_the_system_runs_from_can_be_changed(fake, call):
    with pytest.raises(storage.StorageError):
        call()
    assert fake == [], "a refused change must not run a single command"


@pytest.mark.parametrize("call,needs", [
    (lambda c: storage.format_volume("sda2", "ext4", "", c), "sda2"),
    (lambda c: storage.delete_partition("sda2", c), "sda2"),
    (lambda c: storage.erase_disk("sda", "gpt", "ext4", "", c), "sda"),
])
def test_destructive_changes_want_the_device_name_typed_back(fake, call, needs):
    for typed in ("", "yes", "sda1", needs + "x"):
        with pytest.raises(storage.StorageError, match=f"Type {needs} to confirm"):
            call(typed)
    assert fake == []


def test_bad_names_labels_filesystems_and_places(fake):
    for dev in ("../etc/passwd", "sda2; reboot", "", "nope"):
        with pytest.raises(storage.StorageError):
            storage.unmount(dev)
    with pytest.raises(storage.StorageError, match="letters"):
        storage.format_volume("sda2", "ext4", "bad;label", "sda2")
    with pytest.raises(storage.StorageError, match="16 characters"):
        storage.format_volume("sda2", "ext4", "x" * 17, "sda2")
    with pytest.raises(storage.StorageError, match="xfsprogs"):
        storage.format_volume("sda2", "xfs", "", "sda2")
    with pytest.raises(storage.StorageError, match="Unknown"):
        storage.format_volume("sda2", "zfs", "", "sda2")
    with pytest.raises(storage.StorageError, match="already mounted"):
        storage.mount("sda2")
    with pytest.raises(storage.StorageError, match="no filesystem"):
        storage.mount("sda1", "/mnt/x")
    with pytest.raises(storage.StorageError, match="over 2 TB"):
        storage.erase_disk("sda", "dos", "", "", "sda")
    with pytest.raises(storage.StorageError, match="not free any more"):
        storage.create_partition("sda", 20 * MIB, GIB, "ext4")
    with pytest.raises(storage.StorageError, match="by hand"):
        storage.set_at_start("nvme0n1p3", False)
    assert fake == []


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="mount points are Linux paths")
def test_mount_refuses_system_folders_and_folders_with_files(fake, monkeypatch, tmp_path):
    monkeypatch.setattr(storage, "_lsblk", lambda: [disk("sdd", 10 * GIB, [part("sdd1", 9 * GIB, "ext4", "stuff", uuid="U-1")], tran="usb", rm=True)])
    for mp in ("/", "/etc", "/home", "relative/path", "/mnt/../etc"):
        with pytest.raises(storage.StorageError):
            storage.mount("sdd1", mp)
    full = tmp_path / "full"; full.mkdir(); (full / "a.txt").write_text("x")
    with pytest.raises(storage.StorageError, match="not an empty folder"):
        storage.mount("sdd1", str(full))
    assert fake == []


def test_needs_root(fake, monkeypatch):
    monkeypatch.setattr(storage.os, "geteuid", lambda: 1000, raising=False)
    with pytest.raises(storage.StorageError, match="root"):
        storage.format_volume("sda2", "ext4", "", "sda2")
    assert not storage.overview()["can_manage"]


# ----------------------------------------------------------------------------- what a change runs
def test_format_unmounts_wipes_and_makes_the_filesystem(fake):
    job = storage.format_volume("sda2", "exfat", "Travel", "sda2")
    assert fake == []                                    # nothing happens before the job runs
    log = type("L", (), {"__call__": lambda s, line: None, "progress": lambda s, *a: None})()
    assert job.fn(log) == {"device": "/dev/sda2"}
    ran = names(fake)
    assert ran[0] == "umount /media/a51/Movies"
    assert "wipefs -a /dev/sda2" in ran and "mkfs.exfat -n Travel /dev/sda2" in ran   # the fake exfat tool is not exfatprogs: -n
    assert f"sfdisk --no-reread --part-type /dev/sda 2 {storage.GPT_DATA}" in ran
    assert ran.index("umount /media/a51/Movies") < ran.index("wipefs -a /dev/sda2") < ran.index("mkfs.exfat -n Travel /dev/sda2")


def test_erase_writes_a_new_table_with_one_partition(fake, monkeypatch):
    job = storage.erase_disk("sda", "gpt", "", "", "sda")
    log = type("L", (), {"__call__": lambda s, line: None, "progress": lambda s, *a: None})()
    job.fn(log)
    cmds = {" ".join(a): stdin for a, stdin in fake}
    assert cmds["sfdisk --wipe always --wipe-partitions always /dev/sda"] == "label: gpt\n"
    assert "wipefs -a /dev/sda" in cmds and "wipefs -a /dev/sda2" in cmds and "umount /media/a51/Movies" in cmds
    assert not any(c.startswith("mkfs") for c in cmds)
    fake.clear()
    job = storage.erase_disk("sda", "gpt", "ext4", "Data", "sda")
    job.fn(log)
    cmds = {" ".join(a): stdin for a, stdin in fake}
    assert cmds["sfdisk --wipe always --wipe-partitions always /dev/sda"] == f"label: gpt\ntype={storage.GPT_LINUX}\n"
    assert "mkfs.ext4 -F -q -L Data /dev/sda1" in cmds


def test_new_partition_goes_into_the_free_space_asked_for(fake, monkeypatch):
    sda = next(d for d in storage.overview()["disks"] if d["name"] == "sda")
    gap = sda["free"][0]
    job = storage.create_partition("sda", gap["start"], 100 * GIB + 12345, "", "")
    grown = json.loads(json.dumps(LAYOUT))
    grown[1]["children"].append(part("sda3", 100 * GIB))
    monkeypatch.setattr(storage, "_lsblk", lambda: grown)
    log = type("L", (), {"__call__": lambda s, line: None, "progress": lambda s, *a: None})()
    assert job.fn(log) == {"device": "/dev/sda3"}
    argv, stdin = next((a, s) for a, s in fake if a[:2] == ["sfdisk", "--append"])
    assert argv == ["sfdisk", "--append", "--no-reread", "--wipe-partitions", "always", "/dev/sda"]
    assert stdin == f"start={gap['start'] // 512}, size={100 * GIB // 512}, type={storage.GPT_LINUX}\n"   # whole MiB, in sectors


def test_delete_partition(fake):
    assert storage.delete_partition("sda2", "sda2") == {"ok": True}
    ran = names(fake)
    assert ran[:3] == ["umount /media/a51/Movies", "wipefs -a /dev/sda2", "sfdisk --no-reread --delete /dev/sda 2"]


def test_grow_takes_the_free_space_right_behind(fake, monkeypatch):
    layout = [disk("sdd", 100 * GIB, [part("sdd1", 40 * GIB, "ext4", "d", ["/mnt/d"])], tran="usb", rm=True)]
    monkeypatch.setattr(storage, "_lsblk", lambda: layout)
    monkeypatch.setattr(storage, "_read", lambda p: "2048" if p.endswith("/start") else "1" if p.endswith("/partition") else "")
    r = storage.grow("sdd1")
    assert r["ok"] and r["added"] == 100 * GIB - MIB - (40 * GIB + MIB)
    cmds = {" ".join(a): stdin for a, stdin in fake}
    assert cmds["sfdisk --no-reread -N 1 /dev/sdd"] == ", +\n" and "resize2fs /dev/sdd1" in cmds
    assert "e2fsck -f -p /dev/sdd1" not in cmds          # mounted: it grows while in use
    layout[0]["children"][0]["fstype"] = "ntfs"
    with pytest.raises(storage.StorageError, match="can't be grown"):
        storage.grow("sdd1")


def test_only_one_operation_at_a_time(fake):
    storage._BUSY.acquire()
    try:
        with pytest.raises(storage.StorageError, match="Another disk operation"):
            storage.delete_partition("sda2", "sda2")
    finally:
        storage._BUSY.release()
    assert fake == []


# ----------------------------------------------------------------------------- mount at start
def test_mount_at_start_adds_a_safe_fstab_line_and_takes_only_its_own_back(fake, monkeypatch):
    monkeypatch.setattr(storage, "_owner", lambda: (1000, 1000))
    monkeypatch.setattr(storage, "_mountinfo", lambda: [{"mountpoint": "/media/a51/Movies", "fstype": "fuseblk", "opts": "rw,relatime", "root": "/", "source": "/dev/sda2", "dev": "8:2"}])
    before = storage.FSTAB.read_text()
    storage.set_at_start("sda2", True)
    lines = storage.FSTAB.read_text().splitlines()
    assert lines[-2] == "# aurora-storage: /dev/sda2"
    spec, mp, fstype, opts, *_ = lines[-1].split()
    assert (spec, mp, fstype) == ("UUID=AAAA", "/media/a51/Movies", "ntfs")       # not "fuseblk", which fstab can't mount
    assert "nofail" in opts.split(",") and "uid=1000" in opts.split(",")       # a missing drive never stops the server starting
    assert storage.FSTAB_BACKUP.read_text() == before
    assert next(p for d in storage.overview()["disks"] for p in d["partitions"] if p["name"] == "sda2")["at_start"] == "panel"
    storage.set_at_start("sda2", False)
    assert storage.FSTAB.read_text() == before
    assert storage._fstab_escape("/mnt/my drive") == "/mnt/my\\040drive"


# ----------------------------------------------------------------------------- drive tiles
def test_mounts_are_named_for_people_and_linked_folders_do_not_count_twice(monkeypatch):
    P = lambda dev, mp, fs: type("P", (), {"device": dev, "mountpoint": mp, "fstype": fs})()
    monkeypatch.setattr(storage.psutil, "disk_partitions", lambda all=False: [
        P("/dev/nvme0n1p2", "/", "ext4"), P("/dev/nvme0n1p2", "/sftp/scan/incoming", "ext4"), P("/dev/nvme0n1p1", "/boot/firmware", "vfat"),
        P("/dev/sda2", "/media/a51/Movies", "ntfs3"), P("/dev/loop3", "/snap/core/1", "squashfs")])
    monkeypatch.setattr(storage.psutil, "disk_usage", lambda mp: type("U", (), {"total": 1000, "used": 400, "free": 600, "percent": 40.0})())
    monkeypatch.setattr(storage, "_lsblk", lambda: json.loads(json.dumps(LAYOUT)))
    mi = lambda mp, root, fs, src: {"mountpoint": mp, "root": root, "fstype": fs, "source": src, "opts": "rw", "dev": "0:0"}
    monkeypatch.setattr(storage, "_mountinfo", lambda: [
        mi("/", "/", "ext4", "/dev/nvme0n1p2"), mi("/sftp/scan/incoming", "/var/www/incoming", "ext4", "/dev/nvme0n1p2"),
        mi("/boot/firmware", "/", "vfat", "/dev/nvme0n1p1"), mi("/media/a51/Movies", "/", "ntfs3", "/dev/sda2"),
        mi("/mnt/nas", "/", "nfs4", "nas:/export")])
    got = storage.mounts()
    assert [(m["kind"], m["name"], m["mountpoint"]) for m in got] == [
        ("system", "System disk", "/"), ("removable", "Movies", "/media/a51/Movies"), ("network", "nas", "/mnt/nas"),
        ("linked", "incoming", "/sftp/scan/incoming"), ("boot", "Boot files", "/boot/firmware")]
    linked = got[3]
    assert linked["duplicate"] and linked["linked_from"] == "/var/www/incoming"
    assert sum(m["total"] for m in got if not m["duplicate"]) == 4000
    for m in got:   # the dashboard and the alerts read these
        assert {"device", "mountpoint", "fstype", "total", "used", "free", "percent"} <= set(m)


# ----------------------------------------------------------------------------- disk usage
def test_scan_answers_at_once_then_fills_in_and_is_kept(tmp_path, monkeypatch):
    (tmp_path / "big").mkdir(); (tmp_path / "big" / "f.bin").write_bytes(b"x" * 300_000)
    (tmp_path / "small").mkdir(); (tmp_path / "small" / "f.txt").write_bytes(b"y" * 10)
    (tmp_path / "note.txt").write_bytes(b"z" * 5000)
    calls = []
    real = diskusage._du_one

    def slow(path):
        calls.append(path)
        time.sleep(0.15)
        return real(path)
    monkeypatch.setattr(diskusage, "_du_one", slow)
    monkeypatch.setattr(diskusage, "_scans", {})
    first = diskusage.scan(str(tmp_path))
    assert not first["done"] and first["pending"] == 2 and {e["name"] for e in first["entries"]} == {"big", "small", "note.txt"}
    assert next(e for e in first["entries"] if e["name"] == "note.txt")["size"] >= 5000   # files are known at once
    for _ in range(100):
        r = diskusage.scan(str(tmp_path))
        if r["done"]:
            break
        time.sleep(0.05)
    assert r["done"] and r["pending"] == 0 and [e["name"] for e in r["entries"]][0] == "big"
    assert r["total"] == sum(e["size"] for e in r["entries"]) >= 305_000
    assert r["parent"] == str(tmp_path.parent) and r["filesystem"] is None or r["filesystem"]["total"] > 0
    diskusage.scan(str(tmp_path))
    assert len(calls) == 2                                # going back to a folder measures nothing again
    assert not diskusage.scan(str(tmp_path), refresh=True)["done"]     # "Measure again" starts over
    for _ in range(100):
        if diskusage.scan(str(tmp_path))["done"]:
            break
        time.sleep(0.05)
    assert len(calls) == 4
    with pytest.raises(diskusage.DiskUsageError):
        diskusage.scan("relative")
    with pytest.raises(diskusage.DiskUsageError):
        diskusage.scan(str(tmp_path / "missing"))


# ----------------------------------------------------------------------------- routes and the page
def test_routes(admin, monkeypatch, fake):
    r = admin.get("/api/storage/disks")
    assert r.status_code == 200 and [d["name"] for d in r.json()["disks"]][0] == "nvme0n1"
    r = admin.post("/api/storage/format", json={"device": "nvme0n1p2", "fstype": "ext4", "confirm": "nvme0n1p2"})
    assert r.status_code == 400 and "running system" in r.json()["detail"]
    r = admin.post("/api/storage/format", json={"device": "sda2", "fstype": "ext4", "confirm": "sda2"})
    assert r.status_code == 200 and list(r.json()) == ["job"]
    storage._BUSY.release()                               # the faked job never ran, so it never gave the lock back
    assert admin.get("/api/storage/health", params={"device": "sda"}).json() == {"available": False}
    assert admin.get("/api/diskusage/scan", params={"path": "relative"}).status_code == 400


def test_viewers_and_read_tokens_cannot_change_disks():
    from backend import authz, permissions
    assert permissions.cap_for("viewer", "GET", "/api/diskusage/scan") == "disk_usage"
    viewer = {"role": "viewer", "name": "v"}
    for path in ("/api/storage/format", "/api/storage/erase", "/api/storage/mount", "/api/storage/partition/delete"):
        assert authz._decide(viewer, "POST", path) is not None
        assert authz.decide_token("read", "POST", path) is not None and authz.decide_token("fleet", "POST", path) is not None


def test_frontend_wires_the_storage_pages():
    front = ROOT / "frontend"
    html = (front / "index.html").read_text(encoding="utf-8")
    assert html.index("/js/storage.js") < html.index("/js/app.js") and 'data-view="disks"' in html
    app_js = (front / "js" / "app.js").read_text(encoding="utf-8")
    assert "disks: (r) => storViews().viewDisks(r)" in app_js and "disk: (r) => storViews().viewDiskUsage(r)" in app_js
    assert 'rbtn("gear", "disks", "Disk Manager' in app_js                       # the gear on the dashboard's Storage card
    assert "storViews().tiles({ compact: true, onPick: (m) => fmLoad(m.mountpoint) })" in app_js   # File Manager
    assert "storViews().folderPicker({" in app_js                           # Backups
    assert '{ label: "Disk Manager", icon: "hdd", view: "disks" }' in app_js and 'disks: "Disk Manager"' in app_js
    js = (front / "js" / "storage.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js and "confirm(" not in js.replace("typeToConfirm(", "") and "alert(" not in js
    for needle in ("API.diskScan(path, fresh)", "API.storageFormat(", "API.storageErase(", "API.storagePartCreate(", "typeToConfirm(p.name, go)", "typeToConfirm(d.name, go)"):
        assert needle in js, needle


# ----------------------------------------------------------------------------- File Manager: windows, viewers
def test_pdf_opens_in_the_page_and_nothing_else_does(admin, files_root):
    (files_root / "doc.pdf").write_bytes(b"%PDF-1.4\n%fake\n")
    (files_root / "page.html").write_text("<script>alert(1)</script>")
    (files_root / "fake.pdf").write_text("<script>alert(1)</script>")
    r = admin.get("/api/files/view", params={"path": str(files_root / "doc.pdf")})
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"].startswith("inline") and r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "SAMEORIGIN" and "frame-ancestors 'self'" in r.headers["content-security-policy"]
    assert "x-aurora-inline" not in r.headers
    for name in ("page.html", "fake.pdf"):      # a page, or a page named .pdf, is never served to show inline
        assert admin.get("/api/files/view", params={"path": str(files_root / name)}).status_code == 400
    r = admin.get("/api/files/download", params={"path": str(files_root / "doc.pdf")})
    assert r.headers["x-frame-options"] == "DENY" and "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_viewers_cannot_open_documents():
    from backend import authz
    assert authz._decide({"role": "viewer"}, "GET", "/api/files/view") is not None


def test_file_manager_has_windows_viewers_and_a_player():
    app_js = (ROOT / "frontend" / "js" / "app.js").read_text(encoding="utf-8")
    js = (ROOT / "frontend" / "js" / "storage.js").read_text(encoding="utf-8")
    assert '[1, 2, 3, 4].map((n) => el("button", { type: "button", "data-n": n' in app_js and "SV.filePane({" in app_js
    assert 'n === 3 ? ["1 / 3", "2 / 1 / 3 / 4"] : ["1 / 3", "2 / 1", "2 / 3"]' in app_js   # 3: two over one, 4: two by two
    assert 'class: "fm-gutter"' in app_js and "setPointerCapture" in app_js              # the divider between windows
    assert 'ev.dataTransfer.setData("application/x-aurora-src", fmState.cwd)' in app_js   # a drag says which folder it comes from
    assert "storViews().transfer(src, names, target, ev.ctrlKey" in app_js
    assert "function filePane(opts)" in js and "async function transfer(src, names, dest, copy, done)" in js
    assert "if (fmMediaKind(entry.name)) return fmPlay(entry);" in app_js and "return fmPdf(entry);" in app_js
    assert 'el("iframe", { class: "fm-doc-preview", sandbox: "", title: "Preview" })' in app_js   # scripts of a previewed page never run
    assert '(data.roots || []).some((r) => r === "/" ||' in app_js                        # every folder of the path line is a link


def test_eject_unmounts_but_keeps_the_drive_listed(fake):
    assert storage.eject("sda") == {"ok": True}
    ran = names(fake)
    assert ran[0] == "umount /media/a51/Movies" and "sync" in ran
    assert not any("power-off" in c for c in ran)        # powered down, a drive vanishes until it is replugged


def test_rescan_never_touches_a_hub_with_a_drive_in_use(fake, monkeypatch, tmp_path):
    hubs = tmp_path / "hub"; hubs.mkdir()
    monkeypatch.setattr(storage, "USB_HUBS", hubs)
    monkeypatch.setattr(storage.time, "sleep", lambda s: None)
    (hubs / "unbind").write_text(""); (hubs / "bind").write_text("")
    assert storage.rescan() == {"ok": True, "found": []}
    assert (hubs / "unbind").read_text() == ""            # no hubs here: nothing was unbound
