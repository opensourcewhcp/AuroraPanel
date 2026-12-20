"""Storage: the places files live (mounts) and the drives behind them (Disk Manager).

Two halves:
  mounts()    what the File Manager, Disk Usage, Backups and the dashboard show as tiles.
  overview()  every drive with its partitions and free space, plus the actions on them:
              mount, unmount, mount at start (fstab), eject, label, format, erase, new partition,
              delete partition, grow, check.

Everything destructive is refused on the partitions the running system lives on, wants the device
name typed back as confirmation, and goes through util-linux (lsblk, sfdisk, wipefs), which every
Linux has. Only one disk operation runs at a time.
"""
from __future__ import annotations

import json
import os
import platform
import posixpath
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

import psutil

from . import distro, jobs

IS_LINUX = platform.system() == "Linux"
MIB = 1024 * 1024
MIN_GAP = 32 * MIB  # smaller leftovers between partitions are alignment, not space worth offering
FSTAB = Path("/etc/fstab")
FSTAB_BACKUP = Path("/etc/fstab.aurora-storage.bak")
FSTAB_MARK = "# aurora-storage:"
SYSTEM_MOUNTS = ("/", "/boot", "/boot/firmware", "/boot/efi", "/efi", "/usr", "/var", "/etc")
NETWORK_FS = {"nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse.sshfs", "fuse.rclone", "ceph", "glusterfs", "davfs"}
# Mounts that are plumbing, not places a person keeps files.
HIDDEN_FS = {"squashfs", "overlay", "tmpfs", "devtmpfs", "iso9660", "erofs"}
HIDDEN_PREFIX = ("/snap/", "/var/lib/docker/", "/var/lib/containers/", "/run/", "/proc/", "/sys/", "/dev/")
MEMBER_FS = {"LVM2_member", "linux_raid_member", "crypto_LUKS", "zfs_member", "bcache"}
RESERVED_TYPES = ("EFI System", "BIOS boot", "Microsoft reserved")
MOUNT_REFUSED = {"/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/media", "/mnt", "/opt", "/proc", "/root", "/run",
                 "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var"}

GPT_LINUX = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
GPT_DATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
GPT_SWAP = "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F"

# id -> how to make it. "tool" decides whether it is offered; "package" is what to install when it is not.
FILESYSTEMS: dict[str, dict] = {
    "ext4":  {"label": "ext4", "desc": "Linux. The best choice for a drive that stays on this server.",
              "tool": "mkfs.ext4", "args": ["-F", "-q"], "lopt": "-L", "max": 16, "gpt": GPT_LINUX, "dos": "83", "package": "e2fsprogs"},
    "exfat": {"label": "exFAT", "desc": "Works on Windows, macOS and Linux. Good for a drive you carry around.",
              "tool": "mkfs.exfat", "args": [], "lopt": "-L", "max": 15, "gpt": GPT_DATA, "dos": "7", "package": "exfatprogs"},
    "ntfs":  {"label": "NTFS", "desc": "Windows. Read and write on Linux, read only on macOS.",
              "tool": "mkfs.ntfs", "args": ["-f", "-q"], "lopt": "-L", "max": 32, "gpt": GPT_DATA, "dos": "7", "package": "ntfs-3g"},
    "vfat":  {"label": "FAT32", "desc": "Works everywhere, but no file over 4 GB. For small sticks and cards.",
              "tool": "mkfs.vfat", "args": ["-F", "32"], "lopt": "-n", "max": 11, "gpt": GPT_DATA, "dos": "c", "package": "dosfstools"},
    "xfs":   {"label": "XFS", "desc": "Linux. Good with very large files.",
              "tool": "mkfs.xfs", "args": ["-f", "-q"], "lopt": "-L", "max": 12, "gpt": GPT_LINUX, "dos": "83", "package": "xfsprogs"},
    "btrfs": {"label": "Btrfs", "desc": "Linux. Snapshots and checksums.",
              "tool": "mkfs.btrfs", "args": ["-f", "-q"], "lopt": "-L", "max": 255, "gpt": GPT_LINUX, "dos": "83", "package": "btrfs-progs"},
    "swap":  {"label": "Swap", "desc": "Extra memory on disk, not a place for files.",
              "tool": "mkswap", "args": [], "lopt": "-L", "max": 15, "gpt": GPT_SWAP, "dos": "82", "package": "util-linux"},
}
GROWABLE = {"ext2", "ext3", "ext4", "xfs", "btrfs"}

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_LABEL = re.compile(r"^[A-Za-z0-9 ._-]*$")
_OCTAL = re.compile(r"\\([0-7]{3})")
_BUSY = threading.Lock()


class StorageError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
#  Small helpers
# --------------------------------------------------------------------------- #
def _which(tool: str) -> str | None:
    return shutil.which(tool, path=distro.PATH)


def _run(argv: list[str], stdin: str | None = None, timeout: int = 120) -> tuple[int, str]:
    env = {**os.environ, "PATH": distro.PATH, "LC_ALL": "C"}
    try:
        r = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout, env=env)
    except FileNotFoundError:
        return 127, f"{argv[0]} is not installed"
    except subprocess.TimeoutExpired:
        return 124, f"{argv[0]} took too long and was stopped"
    return r.returncode, ((r.stdout or "") + (r.stderr or "")).strip()


def _must(argv: list[str], what: str, stdin: str | None = None, timeout: int = 120, log=None) -> str:
    rc, out = _run(argv, stdin, timeout)
    if log and out:
        for line in out.splitlines()[-12:]:
            log("  " + line)
    if rc != 0:
        tail = " ".join(out.splitlines()[-3:])[:400]
        raise StorageError(f"{what}: {tail or 'exit ' + str(rc)}")
    return out


def _unescape(text: str) -> str:
    return _OCTAL.sub(lambda m: chr(int(m.group(1), 8)), text)


def _read(path: str) -> str:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ""


def _need_root() -> None:
    if not IS_LINUX:
        raise StorageError("Disks can only be managed on Linux")
    if os.geteuid() != 0:
        raise StorageError("The panel has to run as root to change disks")


def _mountinfo() -> list[dict]:
    rows = []
    try:
        lines = Path("/proc/self/mountinfo").read_text().splitlines()
    except OSError:
        return rows
    for line in lines:
        left, sep, right = line.partition(" - ")
        f, r = left.split(), right.split()
        if not sep or len(f) < 6 or len(r) < 2:
            continue
        rows.append({"dev": f[2], "root": _unescape(f[3]), "mountpoint": _unescape(f[4]), "opts": f[5],
                     "fstype": r[0], "source": _unescape(r[1])})
    return rows


# --------------------------------------------------------------------------- #
#  lsblk
# --------------------------------------------------------------------------- #
_COLS = ["NAME,PATH,TYPE,SIZE,FSTYPE,LABEL,UUID,PARTUUID,MOUNTPOINTS,MODEL,VENDOR,SERIAL,TRAN,RM,RO,PTTYPE,PARTTYPENAME,HOTPLUG,ROTA,FSUSED,FSAVAIL",
         "NAME,TYPE,SIZE,FSTYPE,LABEL,UUID,PARTUUID,MOUNTPOINT,MODEL,VENDOR,SERIAL,TRAN,RM,RO,PTTYPE,HOTPLUG,ROTA"]  # util-linux before 2.37


def _lsblk() -> list[dict]:
    if not IS_LINUX or not _which("lsblk"):
        return []
    for cols in _COLS:
        rc, out = _run(["lsblk", "-J", "-b", "-o", cols], timeout=30)
        if rc == 0:
            try:
                return json.loads(out).get("blockdevices", [])
            except ValueError:
                return []
    return []


def _truth(v) -> bool:
    return v in (True, 1, "1", "true")


def _mps(node: dict) -> list[str]:
    mp = node.get("mountpoints")
    if mp is None:
        mp = [node.get("mountpoint")]
    return [m for m in mp if m]


def _all_mps(node: dict) -> list[str]:
    out = _mps(node)
    for c in node.get("children") or []:
        out += _all_mps(c)
    return out


def _is_system_mp(mp: str) -> bool:
    return mp in SYSTEM_MOUNTS or mp == "[SWAP]"


def _fstab_rows() -> list[dict]:
    rows = []
    try:
        lines = FSTAB.read_text().splitlines()
    except OSError:
        return rows
    for i, line in enumerate(lines):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        f = s.split()
        if len(f) >= 2:
            rows.append({"line": i, "spec": f[0], "mountpoint": _unescape(f[1]),
                         "ours": i > 0 and lines[i - 1].startswith(FSTAB_MARK)})
    return rows


def _fstab_for(part: dict, rows: list[dict]) -> dict | None:
    keys = {part["path"]}
    for k, pre in (("uuid", "UUID="), ("partuuid", "PARTUUID="), ("label", "LABEL=")):
        if part.get(k):
            keys.add(pre + part[k])
    for r in rows:
        if r["spec"] in keys:
            return r
    return None


def _show_loops() -> bool:
    return os.environ.get("AURORA_STORAGE_LOOP") == "1"


def _disk_nodes() -> list[dict]:
    out = []
    for n in _lsblk():
        t = n.get("type")
        name = n.get("name") or ""
        if t == "loop" and _show_loops() and int(n.get("size") or 0) > 0 and (n.get("children") or not _mps(n)):
            out.append(n)
        elif t == "disk" and int(n.get("size") or 0) > 0 and not re.search(r"(boot\d+|rpmb)$", name) and not name.startswith(("zram", "ram")):
            out.append(n)
    return out


def _part(node: dict, disk_system_hint: bool, fstab: list[dict]) -> dict:
    name = node["name"]
    path = node.get("path") or f"/dev/{name}"
    mps = _mps(node)
    deep = _all_mps(node)
    start = _read(f"/sys/class/block/{name}/start")
    number = _read(f"/sys/class/block/{name}/partition")
    fstype = node.get("fstype") or ""
    p = {
        "name": name, "path": path, "number": int(number) if number.isdigit() else None,
        "start": int(start) * 512 if start.isdigit() else 0, "size": int(node.get("size") or 0),
        "fstype": fstype, "label": node.get("label") or "", "uuid": node.get("uuid") or "", "partuuid": node.get("partuuid") or "",
        "parttype": node.get("parttypename") or "", "mountpoints": sorted((m for m in mps if m != "[SWAP]"), key=lambda m: (len(m), m)),
        "swap_on": "[SWAP]" in mps, "used": None, "free": None, "percent": None, "locked": None,
    }
    real = p["mountpoints"]
    if real:
        try:
            u = psutil.disk_usage(real[0])
            p.update(used=u.used, free=u.free, percent=u.percent)
        except OSError:
            pass
    if any(_is_system_mp(m) for m in deep):
        p["locked"] = "system"
    elif node.get("children") or fstype in MEMBER_FS:
        p["locked"] = "member"
    elif disk_system_hint and p["parttype"] in RESERVED_TYPES:
        p["locked"] = "reserved"
    row = _fstab_for(p, fstab)
    p["at_start"] = "panel" if row and row["ours"] else "manual" if row else ""
    p["growable"] = fstype in GROWABLE
    return p


def _gaps(size: int, pttype: str, parts: list[dict]) -> list[dict]:
    """Unused stretches of a disk, aligned to 1 MiB. Logical partitions live inside the extended one, which counts as used."""
    if pttype not in ("gpt", "dos"):
        return []
    first = MIB
    last = (size - MIB) // MIB * MIB if pttype == "gpt" else min(size, 2 ** 41) // MIB * MIB
    taken = sorted((p["start"], p["start"] + p["size"]) for p in parts
                   if p["size"] and not (pttype == "dos" and (p["number"] or 0) > 4))
    gaps, cur = [], first
    for a, b in taken:
        if a - cur >= MIN_GAP:
            gaps.append((cur, a))
        cur = max(cur, -(-b // MIB) * MIB)
    if last - cur >= MIN_GAP:
        gaps.append((cur, last))
    out = []
    for a, b in gaps:
        a = -(-a // MIB) * MIB
        b = b // MIB * MIB
        if b - a >= MIN_GAP:
            out.append({"start": a, "size": b - a})
    return out


def _disk(node: dict, fstab: list[dict]) -> dict:
    name = node["name"]
    path = node.get("path") or f"/dev/{name}"
    size = int(node.get("size") or 0)
    kids = [c for c in node.get("children") or [] if c.get("type") == "part"]
    system = any(_is_system_mp(m) for m in _all_mps(node))
    parts = sorted((_part(c, system, fstab) for c in kids), key=lambda p: p["start"])
    pttype = node.get("pttype") or ""
    whole = None
    if not kids and (node.get("fstype") or _mps(node)):  # a filesystem straight on the disk, no partition table
        whole = _part(node, system, fstab)
        whole["whole"] = True
    removable = _truth(node.get("rm")) or _truth(node.get("hotplug")) or node.get("tran") == "usb"
    model = (node.get("model") or "").strip() or (node.get("vendor") or "").strip()  # the vendor of a USB drive is its adapter chip
    if node.get("type") == "loop":
        model = "Disk image"
    return {
        "name": name, "path": path, "size": size, "model": model or "Disk", "serial": node.get("serial") or "",
        "bus": node.get("tran") or ("nvme" if name.startswith("nvme") else "mmc" if name.startswith("mmc") else ""),
        "removable": removable, "rotational": _truth(node.get("rota")), "readonly": _truth(node.get("ro")),
        "pttype": pttype, "system": system, "partitions": parts, "whole": whole,
        "free": [] if whole else _gaps(size, pttype, parts),
        "blank": not kids and not whole and not pttype,
        "primary_full": pttype == "dos" and sum(1 for p in parts if (p["number"] or 0) <= 4) >= 4,
    }


def overview() -> dict:
    """Every drive, its partitions and its free space, and which tools this system has for the actions."""
    fstab = _fstab_rows()
    disks = [_disk(n, fstab) for n in _disk_nodes()]
    disks.sort(key=lambda d: (not d["system"], d["removable"], d["name"]))
    return {
        "available": IS_LINUX and bool(_which("lsblk")),
        "can_manage": IS_LINUX and os.geteuid() == 0 and bool(_which("sfdisk")) and bool(_which("wipefs")),
        "disks": disks,
        "filesystems": [{"id": k, "label": v["label"], "desc": v["desc"], "max_label": v["max"],
                         "available": bool(_which(v["tool"])), "package": v["package"]} for k, v in FILESYSTEMS.items()],
        "smart": bool(_which("smartctl")),
    }


# --------------------------------------------------------------------------- #
#  Mounts, as tiles
# --------------------------------------------------------------------------- #
def mounts() -> list[dict]:
    """The places with files on them: the system disk, extra and removable drives, network shares, linked folders."""
    info: dict[str, dict] = {}
    for m in _mountinfo():
        info[m["mountpoint"]] = m
    by_path: dict[str, tuple[dict, dict]] = {}

    def walk(node: dict, top: dict) -> None:
        by_path[node.get("path") or f"/dev/{node.get('name')}"] = (node, top)
        for c in node.get("children") or []:
            walk(c, top)
    for n in _lsblk():
        walk(n, n)

    found: list[tuple[str, str, str]] = []
    try:
        found = [(p.device, p.mountpoint, p.fstype) for p in psutil.disk_partitions(all=False)]
    except OSError:
        pass
    have = {mp for _d, mp, _f in found}
    for mp, m in info.items():
        if m["fstype"] in NETWORK_FS and mp not in have:
            found.append((m["source"], mp, m["fstype"]))

    out, seen = [], {}
    for device, mp, fstype in found:
        if fstype in HIDDEN_FS or mp.startswith(HIDDEN_PREFIX):
            continue
        try:
            u = psutil.disk_usage(mp)
        except OSError:
            continue
        if not u.total:
            continue
        m = info.get(mp) or {}
        node, top = by_path.get(device, ({}, {}))
        linked = bool(m) and m.get("root") not in ("/", "", None) and fstype not in ("btrfs", "zfs") and fstype not in NETWORK_FS
        label = (node.get("label") or "").strip()
        model = (top.get("model") or "").strip()
        removable = _truth(top.get("rm")) or _truth(top.get("hotplug")) or top.get("tran") == "usb"
        if linked:
            kind, name = "linked", Path(mp).name or mp
        elif mp == "/":
            kind, name = "system", "System disk"
        elif mp.startswith("/boot") or mp == "/efi":
            kind, name = "boot", "Boot files"
        elif fstype in NETWORK_FS:
            kind, name = "network", label or Path(mp).name or device
        else:
            kind, name = ("removable" if removable else "drive"), label or model or Path(mp).name or device
        entry = {
            "device": device, "mountpoint": mp, "fstype": fstype, "total": u.total, "used": u.used, "free": u.free, "percent": u.percent,
            "name": name, "kind": kind, "label": label, "model": model, "removable": removable,
            "readonly": "ro" in (m.get("opts") or "").split(","),
            # A second view of a device already listed (a linked folder): its space is not extra space.
            "duplicate": device in seen,
            "linked_from": "",
        }
        if linked:
            base = seen.get(device)
            entry["linked_from"] = ((base.rstrip("/") if base else "") + m["root"]) if base is not None else m["root"]
        elif device not in seen:
            seen[device] = mp
        out.append(entry)
    order = {"system": 0, "drive": 1, "removable": 1, "network": 2, "linked": 3, "boot": 4}
    out.sort(key=lambda e: (order.get(e["kind"], 5), e["mountpoint"]))
    return out


# --------------------------------------------------------------------------- #
#  Finding a device, and the guards every change goes through
# --------------------------------------------------------------------------- #
def _find(device: str) -> tuple[dict, dict | None]:
    """(disk, partition or None) for /dev/sda2, sda2, /dev/sda. The partition is the disk's 'whole' volume when it has no table."""
    name = (device or "").strip().removeprefix("/dev/")
    if not _NAME.match(name):
        raise StorageError("That is not a device name")
    fstab = _fstab_rows()
    for n in _disk_nodes():
        d = _disk(n, fstab)
        if d["name"] == name:
            return d, None
        for p in d["partitions"]:
            if p["name"] == name:
                return d, p
    raise StorageError(f"No drive or partition called {name}")


def _volume(device: str) -> tuple[dict, dict]:
    """A thing with a filesystem on it: a partition, or a whole disk formatted without a partition table."""
    d, p = _find(device)
    if p is None:
        if d["whole"]:
            return d, d["whole"]
        raise StorageError(f"{d['name']} is a whole drive, pick one of its partitions")
    return d, p


def _guard(part: dict, doing: str) -> None:
    why = {"system": "the running system lives on it", "member": "it belongs to LVM, RAID or an encrypted volume, manage it from the terminal",
           "reserved": "the system disk needs it to start"}.get(part.get("locked") or "")
    if why:
        raise StorageError(f"Can't {doing} {part['name']}: {why}")
    if part.get("swap_on"):
        raise StorageError(f"Can't {doing} {part['name']}: it is swap space in use")


def _confirm(typed: str, name: str) -> None:
    if (typed or "").strip().removeprefix("/dev/") != name:
        raise StorageError(f"Type {name} to confirm")


def _take() -> None:
    if not _BUSY.acquire(blocking=False):
        raise StorageError("Another disk operation is running, wait for it to finish")


def _refresh(path: str) -> None:
    """Have udev look at a device again and wait for it, so lsblk shows the new filesystem or name straight away."""
    rc, _ = _run(["udevadm", "trigger", "--settle", path], timeout=30)
    if rc != 0:
        _run(["udevadm", "trigger", path], timeout=30)
    _run(["udevadm", "settle", "--timeout=10"], timeout=20)


def _settle(disk_path: str) -> None:
    rc, _ = _run(["blockdev", "--rereadpt", disk_path], timeout=30)
    if rc != 0:  # partitions in use: update just what changed
        _run(["partx", "-u", disk_path], timeout=30)
    _run(["udevadm", "settle", "--timeout=10"], timeout=20)


def _umount_all(part: dict, log=None) -> None:
    for mp in sorted(part["mountpoints"], key=len, reverse=True):
        if log:
            log(f"• Unmounting {mp}")
        rc, out = _run(["umount", mp])
        if rc != 0:
            raise StorageError(f"{mp} is in use. Close the files, terminals and programs that are open there, then try again."
                               if "busy" in out else f"umount {mp}: {out[-300:]}")


def _clean_label(label: str, fstype: str) -> str:
    label = (label or "").strip()
    if not _LABEL.match(label):
        raise StorageError("A name may only use letters, digits, spaces, dot, dash and underscore")
    spec = FILESYSTEMS.get(fstype)
    limit = spec["max"] if spec else 16
    if len(label) > limit:
        raise StorageError(f"A name on {spec['label'] if spec else fstype} can be {limit} characters at most")
    return label.upper() if fstype == "vfat" else label


def _fs(fstype: str) -> dict:
    spec = FILESYSTEMS.get(fstype)
    if not spec:
        raise StorageError("Unknown filesystem")
    if not _which(spec["tool"]):
        raise StorageError(f"{spec['label']} needs the {spec['package']} package, install it from Packages first")
    return spec


def _mkfs(path: str, fstype: str, label: str, log) -> None:
    spec = _fs(fstype)
    argv = [spec["tool"], *spec["args"]]
    if label:
        lopt = spec["lopt"]
        if fstype == "exfat" and "exfatprogs" not in _run(["mkfs.exfat", "-V"])[1]:
            lopt = "-n"  # the older exfat-utils
        argv += [lopt, label]
    log(f"• Creating {spec['label']} on {path}")
    _run(["wipefs", "-a", path])
    _must([*argv, path], f"Could not format {path}", timeout=3600, log=log)
    _refresh(path)


# --------------------------------------------------------------------------- #
#  /etc/fstab: mount at start
# --------------------------------------------------------------------------- #
def _fstab_escape(text: str) -> str:
    return text.replace("\\", "\\134").replace(" ", "\\040").replace("\t", "\\011")


def _fstab_write(lines: list[str]) -> None:
    if FSTAB.exists() and not FSTAB_BACKUP.exists():
        shutil.copy2(FSTAB, FSTAB_BACKUP)
    tmp = FSTAB.with_name(FSTAB.name + ".aurora-new")
    tmp.write_text("\n".join(lines).rstrip("\n") + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, FSTAB)
    _run(["systemctl", "daemon-reload"], timeout=60)


def _fstab_drop(part: dict) -> bool:
    """Remove the line this panel wrote for a partition. Hand-written lines are never touched."""
    row = _fstab_for(part, [r for r in _fstab_rows() if r["ours"]])
    if not row:
        return False
    lines = FSTAB.read_text().splitlines()
    del lines[row["line"] - 1:row["line"] + 1]
    _fstab_write(lines)
    return True


def _fstab_add(part: dict, mountpoint: str) -> None:
    if not part.get("uuid"):
        raise StorageError("This filesystem has no UUID, it can't be mounted at start")
    live = next((m for m in _mountinfo() if m["mountpoint"] == mountpoint), None)
    # What the kernel calls it now is what works at start too, except a FUSE helper (ntfs-3g shows as "fuseblk"),
    # which fstab knows by the filesystem's own name.
    fstype = live["fstype"] if live and not live["fstype"].startswith("fuse") else (part["fstype"] or "auto")
    opts = ["defaults", "nofail", "x-systemd.device-timeout=15s"]  # nofail: a missing drive must never stop the server starting
    if live:
        opts += [o for o in live["opts"].split(",") if o in ("ro", "noatime")]
        if fstype in ("vfat", "exfat", "ntfs", "ntfs3"):
            opts += _owner_opts()
    try:
        lines = FSTAB.read_text().splitlines()
    except OSError:
        lines = []
    lines += [f"{FSTAB_MARK} {part['path']}", f"UUID={part['uuid']}  {_fstab_escape(mountpoint)}  {fstype}  {','.join(dict.fromkeys(opts))}  0  0"]
    _fstab_write(lines)


def _owner() -> tuple[int, int] | None:
    try:
        from . import files
        u = files.default_user()
        return (u.pw_uid, u.pw_gid) if u else None
    except Exception:  # noqa: BLE001, no such account: files stay root's
        return None


def _owner_opts() -> list[str]:
    o = _owner()
    return [f"uid={o[0]}", f"gid={o[1]}", "umask=022"] if o else []


# --------------------------------------------------------------------------- #
#  Mount, unmount, eject
# --------------------------------------------------------------------------- #
def default_mountpoint(part: dict) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", part.get("label") or "").strip("-.") or part["name"]
    mp, n = f"/mnt/{base}", 2
    while os.path.ismount(mp) or (os.path.isdir(mp) and os.listdir(mp)):
        mp, n = f"/mnt/{base}-{n}", n + 1
    return mp


def mount(device: str, mountpoint: str = "", at_start: bool = False) -> dict:
    _need_root()
    _d, p = _volume(device)
    _guard(p, "mount")
    if p["mountpoints"]:
        raise StorageError(f"{p['name']} is already mounted at {p['mountpoints'][0]}")
    if not p["fstype"] or p["fstype"] == "swap":
        raise StorageError(f"{p['name']} has no filesystem to mount, format it first")
    mp = (mountpoint or "").strip() or default_mountpoint(p)
    if not mp.startswith("/") or ".." in mp.split("/") or "\n" in mp:
        raise StorageError("The folder to mount on must be a full path, like /mnt/data")
    mp = posixpath.normpath(mp)
    if mp in MOUNT_REFUSED:
        raise StorageError(f"{mp} is a system folder, pick a folder inside it, like /mnt/data")
    if os.path.ismount(mp):
        raise StorageError(f"Something is already mounted at {mp}")
    if os.path.exists(mp) and (not os.path.isdir(mp) or os.listdir(mp)):
        raise StorageError(f"{mp} is not an empty folder. Its files would be hidden while the drive is mounted there.")
    _take()
    try:
        made = not os.path.exists(mp)
        os.makedirs(mp, exist_ok=True)
        opts = _owner_opts() if p["fstype"] in ("vfat", "exfat", "ntfs") else []
        base = ["mount", *(["-o", ",".join(opts)] if opts else [])]
        rc, out = _run([*base, p["path"], mp], timeout=90)
        if rc != 0 and p["fstype"] == "ntfs":
            rc, out = _run([*base, "-t", "ntfs3", p["path"], mp], timeout=90)
        if rc != 0:
            if made:
                try:
                    os.rmdir(mp)
                except OSError:
                    pass
            raise StorageError(f"Could not mount {p['name']}: {out[-300:]}")
        # A freshly made Linux filesystem belongs to root: hand the empty drive to the server's own user.
        own = _owner()
        if own and p["fstype"] in GROWABLE and set(os.listdir(mp)) <= {"lost+found"} and os.stat(mp).st_uid == 0:
            os.chown(mp, own[0], own[1])
        if at_start and p["at_start"] != "manual":
            _fstab_drop(p)
            _fstab_add(p, mp)
        return {"ok": True, "mountpoint": mp}
    finally:
        _BUSY.release()


def unmount(device: str) -> dict:
    _need_root()
    _d, p = _volume(device)
    _guard(p, "unmount")
    if not p["mountpoints"]:
        raise StorageError(f"{p['name']} is not mounted")
    _take()
    try:
        _umount_all(p)
        return {"ok": True}
    finally:
        _BUSY.release()


def set_at_start(device: str, on: bool) -> dict:
    """Mount this partition by itself every time the server starts, or stop doing so."""
    _need_root()
    _d, p = _volume(device)
    _guard(p, "change")
    if p["at_start"] == "manual":
        raise StorageError(f"{p['name']} has a line written by hand in /etc/fstab. Change it there.")
    _take()
    try:
        _fstab_drop(p)
        if on:
            if not p["mountpoints"]:
                raise StorageError("Mount it first, so the panel knows where it goes")
            _fstab_add(p, p["mountpoints"][0])
        return {"ok": True}
    finally:
        _BUSY.release()


def eject(device: str) -> dict:
    """Unmount everything on a removable drive and flush it, so it is safe to unplug. The drive stays listed
    (unmounted) until it is pulled out: powering it down would make it vanish with no way back but replugging."""
    _need_root()
    d, _p = _find(device)
    if d["system"]:
        raise StorageError("The system disk can't be ejected")
    if not d["removable"]:
        raise StorageError(f"{d['name']} is not a removable drive")
    _take()
    try:
        for p in d["partitions"] + ([d["whole"]] if d["whole"] else []):
            _guard(p, "eject")
            _umount_all(p)
        _run(["sync"], timeout=120)
        _run(["blockdev", "--flushbufs", d["path"]], timeout=60)
        return {"ok": True}
    finally:
        _BUSY.release()


USB_HUBS = Path("/sys/bus/usb/drivers/hub")


def _busy_sysfs() -> list[str]:
    """Where in /sys the drives with something mounted (or swap) on them live."""
    out = []
    for n in _disk_nodes():
        if _all_mps(n):
            try:
                out.append(str(Path(f"/sys/block/{n['name']}").resolve()))
            except OSError:
                pass
    return out


def rescan() -> dict:
    """Look for drives again: ones that were powered down (by the desktop's eject, or an older panel) or that
    the system missed. Asks every disk controller to scan, and wakes USB hubs that have an empty port, but only
    external hubs with no drive in use behind them, so nothing that is mounted is ever disconnected."""
    _need_root()
    _take()
    try:
        before = {n["name"] for n in _disk_nodes()}
        for scan in Path("/sys/class/scsi_host").glob("host*/scan"):
            try:
                scan.write_text("- - -")
            except OSError:
                pass
        busy = _busy_sysfs()
        woke = 0
        hubs = sorted(USB_HUBS.iterdir()) if USB_HUBS.is_dir() else []
        for link in hubs:
            name = link.name
            if not link.is_symlink() or "-0:" in name:   # a root hub is the controller itself: keyboards and network sit there
                continue
            iface = link.resolve()
            dev = str(iface.parent)
            if any(b.startswith(dev + "/") for b in busy):
                continue
            states = [_read(str(port / "state")) for port in iface.glob("*-port*")]
            if states and "not attached" not in states:
                continue
            try:
                (USB_HUBS / "unbind").write_text(name)
                time.sleep(1)
                (USB_HUBS / "bind").write_text(name)
                woke += 1
            except OSError:
                pass
        found: set[str] = set()
        for _ in range(12 if woke else 3):
            time.sleep(1)
            found = {n["name"] for n in _disk_nodes()} - before
            if found:
                time.sleep(2)   # a second drive on the same hub shows up a moment later
                found = {n["name"] for n in _disk_nodes()} - before
                break
        _run(["udevadm", "settle", "--timeout=10"], timeout=20)
        return {"ok": True, "found": sorted(found)}
    finally:
        _BUSY.release()


# --------------------------------------------------------------------------- #
#  Label, format, erase, partitions
# --------------------------------------------------------------------------- #
_LABEL_TOOLS = {
    "ext2": ["e2label"], "ext3": ["e2label"], "ext4": ["e2label"], "xfs": ["xfs_admin", "-L"], "vfat": ["fatlabel"],
    "exfat": ["exfatlabel"], "ntfs": ["ntfslabel"], "swap": ["swaplabel", "-L"], "btrfs": ["btrfs", "filesystem", "label"],
}
_LABEL_OFFLINE = {"xfs", "ntfs", "vfat", "exfat"}


def set_label(device: str, label: str) -> dict:
    _need_root()
    _d, p = _volume(device)
    _guard(p, "rename")
    tool = _LABEL_TOOLS.get(p["fstype"])
    if not tool:
        raise StorageError("This filesystem can't be renamed here")
    if not _which(tool[0]):
        raise StorageError(f"Renaming needs {tool[0]}, which is not installed")
    label = _clean_label(label, p["fstype"])
    if p["fstype"] in _LABEL_OFFLINE and p["mountpoints"]:
        raise StorageError("Unmount it first, this filesystem can only be renamed while it is not in use")
    _take()
    try:
        if tool[0] == "xfs_admin":
            _must([*tool, label or "--", p["path"]], "Could not rename")
        elif tool[0] == "swaplabel":
            _must([*tool, label, p["path"]], "Could not rename")
        else:
            _must([*tool, p["path"], label], "Could not rename")
        _refresh(p["path"])
        return {"ok": True}
    finally:
        _BUSY.release()


def _job(title: str, fn, device: str) -> jobs.Job:
    """Run fn(log) as a background job holding the one-at-a-time lock (already taken by the caller)."""
    def wrapped(log):
        try:
            return fn(log)
        finally:
            _BUSY.release()
    try:
        return jobs.launch_fn(title, wrapped, meta={"kind": "storage", "device": device})
    except Exception:
        _BUSY.release()
        raise


def format_volume(device: str, fstype: str, label: str = "", confirm: str = "") -> jobs.Job:
    _need_root()
    d, p = _volume(device)
    _guard(p, "format")
    if d["readonly"]:
        raise StorageError(f"{d['name']} is read-only")
    _fs(fstype)
    label = _clean_label(label, fstype)
    _confirm(confirm, p["name"])
    _take()

    def fn(log):
        log.progress(None, "Unmounting")
        _umount_all(p, log)
        _fstab_drop(p)
        log.progress(None, f"Formatting as {FILESYSTEMS[fstype]['label']}")
        _mkfs(p["path"], fstype, label, log)
        if p.get("number") and d["pttype"] in ("gpt", "dos"):
            _run(["sfdisk", "--no-reread", "--part-type", d["path"], str(p["number"]), FILESYSTEMS[fstype][d["pttype"]]], timeout=60)
            _settle(d["path"])
        log(f"✓ {p['name']} is ready")
        return {"device": p["path"]}
    return _job(f"Format {p['name']}", fn, p["name"])


def erase_disk(device: str, table: str = "gpt", fstype: str = "", label: str = "", confirm: str = "") -> jobs.Job:
    """Wipe a whole drive: a new empty partition table, and with fstype one partition over all of it."""
    _need_root()
    d, _p = _find(device)
    if d["system"]:
        raise StorageError("The system disk can't be erased, the server is running from it")
    if d["readonly"]:
        raise StorageError(f"{d['name']} is read-only")
    if table not in ("gpt", "dos"):
        raise StorageError("The partition table is gpt or dos")
    if table == "dos" and d["size"] > 2 ** 41:
        raise StorageError("A drive over 2 TB needs a GPT partition table")
    vols = d["partitions"] + ([d["whole"]] if d["whole"] else [])
    for v in vols:
        _guard(v, "erase")
    if fstype:
        _fs(fstype)
        label = _clean_label(label, fstype)
    _confirm(confirm, d["name"])
    _take()

    def fn(log):
        log.progress(5, "Unmounting")
        for v in vols:
            _umount_all(v, log)
            _fstab_drop(v)
        log.progress(15, "Wiping the old layout")
        for v in d["partitions"]:
            _run(["wipefs", "-a", v["path"]])
        _must(["wipefs", "-a", d["path"]], "Could not wipe the drive", log=log)
        script = f"label: {table}\n"
        if fstype:
            script += f"type={FILESYSTEMS[fstype][table]}\n"
        log(f"• Writing a new {table.upper()} partition table")
        _must(["sfdisk", "--wipe", "always", "--wipe-partitions", "always", d["path"]], "Could not write the partition table", stdin=script, log=log)
        _settle(d["path"])
        if fstype:
            fresh, _ = _find(d["name"])
            if not fresh["partitions"]:
                raise StorageError("The new partition did not appear")
            log.progress(40, f"Formatting as {FILESYSTEMS[fstype]['label']}")
            _mkfs(fresh["partitions"][0]["path"], fstype, label, log)
        log(f"✓ {d['name']} is ready")
        return {"device": d["path"]}
    return _job(f"Erase {d['name']}", fn, d["name"])


def create_partition(device: str, start: int, size: int, fstype: str = "", label: str = "") -> jobs.Job:
    """A new partition inside a stretch of free space. start and size are bytes, taken from overview()'s free list."""
    _need_root()
    d, _p = _find(device)
    if d["readonly"]:
        raise StorageError(f"{d['name']} is read-only")
    if d["whole"]:
        raise StorageError(f"{d['name']} is formatted as one volume without partitions. Erase it to split it up.")
    if d["blank"] and d["system"]:
        raise StorageError("Can't write a partition table here")
    if d["primary_full"]:
        raise StorageError("This drive already has its four partitions, the most its old style (MBR) table holds")
    if fstype:
        _fs(fstype)
        label = _clean_label(label, fstype)
    table = d["pttype"] or "gpt"
    free = d["free"] if not d["blank"] else _gaps(d["size"], "gpt", [])
    start = -(-int(start) // MIB) * MIB
    size = int(size) // MIB * MIB
    if size < 8 * MIB:
        raise StorageError("A partition needs at least 8 MB")
    if not any(g["start"] <= start and start + size <= g["start"] + g["size"] for g in free):
        raise StorageError("That space is not free any more, reload the page")
    sector = int(_read(f"/sys/block/{d['name']}/queue/logical_block_size") or 512)
    ptype = FILESYSTEMS[fstype][table] if fstype else (GPT_LINUX if table == "gpt" else "83")
    _take()

    def fn(log):
        before = {p["name"] for p in d["partitions"]}
        if d["blank"]:
            log("• Writing a new GPT partition table")
            _must(["sfdisk", "--wipe", "always", d["path"]], "Could not write the partition table", stdin="label: gpt\n", log=log)
        log.progress(20, "Creating the partition")
        _must(["sfdisk", "--append", "--no-reread", "--wipe-partitions", "always", d["path"]], "Could not create the partition",
              stdin=f"start={start // sector}, size={size // sector}, type={ptype}\n", log=log)
        _settle(d["path"])
        fresh, _ = _find(d["name"])
        new = [p for p in fresh["partitions"] if p["name"] not in before]
        if not new:
            raise StorageError("The new partition did not appear, look at the drive again")
        if fstype:
            log.progress(50, f"Formatting as {FILESYSTEMS[fstype]['label']}")
            _mkfs(new[0]["path"], fstype, label, log)
        log(f"✓ {new[0]['name']} is ready")
        return {"device": new[0]["path"]}
    return _job(f"New partition on {d['name']}", fn, d["name"])


def delete_partition(device: str, confirm: str = "") -> dict:
    _need_root()
    d, p = _find(device)
    if p is None or not p.get("number"):
        raise StorageError("Pick a partition to delete")
    _guard(p, "delete")
    if d["readonly"]:
        raise StorageError(f"{d['name']} is read-only")
    _confirm(confirm, p["name"])
    _take()
    try:
        _umount_all(p)
        _fstab_drop(p)
        _run(["wipefs", "-a", p["path"]])
        _must(["sfdisk", "--no-reread", "--delete", d["path"], str(p["number"])], "Could not delete the partition")
        _run(["partx", "-d", "--nr", str(p["number"]), d["path"]], timeout=30)
        _settle(d["path"])
        return {"ok": True}
    finally:
        _BUSY.release()


def grow(device: str) -> dict:
    """Stretch a partition over the free space right behind it, and its filesystem with it. Nothing is erased."""
    _need_root()
    d, p = _find(device)
    if p is None or not p.get("number"):
        raise StorageError("Pick a partition to grow")
    if p["locked"] in ("member", "reserved") or p["swap_on"]:
        _guard(p, "grow")
    if p["fstype"] and p["fstype"] not in GROWABLE:
        raise StorageError(f"A {p['fstype']} filesystem can't be grown here")
    if p["fstype"] in ("xfs", "btrfs") and not p["mountpoints"]:
        raise StorageError("Mount it first, this filesystem grows while it is in use")
    end = p["start"] + p["size"]
    gap = next((g for g in d["free"] if 0 <= g["start"] - end < 2 * MIB), None)
    if not gap:
        raise StorageError("There is no free space right behind this partition")
    _take()
    try:
        _must(["sfdisk", "--no-reread", "-N", str(p["number"]), d["path"]], "Could not grow the partition", stdin=", +\n")
        _settle(d["path"])
        _run(["partx", "-u", "--nr", str(p["number"]), d["path"]], timeout=30)
        fs = p["fstype"]
        if fs in ("ext2", "ext3", "ext4"):
            if not p["mountpoints"]:
                _run(["e2fsck", "-f", "-p", p["path"]], timeout=3600)
            _must(["resize2fs", p["path"]], "The partition grew, the filesystem did not", timeout=3600)
        elif fs == "xfs":
            _must(["xfs_growfs", p["mountpoints"][0]], "The partition grew, the filesystem did not", timeout=600)
        elif fs == "btrfs":
            _must(["btrfs", "filesystem", "resize", "max", p["mountpoints"][0]], "The partition grew, the filesystem did not", timeout=600)
        return {"ok": True, "added": gap["size"]}
    finally:
        _BUSY.release()


_CHECKS = {  # fstype -> (look only, repair)
    "ext2": (["e2fsck", "-f", "-n"], ["e2fsck", "-f", "-y"]), "ext3": (["e2fsck", "-f", "-n"], ["e2fsck", "-f", "-y"]),
    "ext4": (["e2fsck", "-f", "-n"], ["e2fsck", "-f", "-y"]), "vfat": (["fsck.vfat", "-n"], ["fsck.vfat", "-a"]),
    "exfat": (["fsck.exfat", "-n"], ["fsck.exfat", "-y"]), "xfs": (["xfs_repair", "-n"], ["xfs_repair"]),
    "ntfs": (["ntfsfix", "-n"], ["ntfsfix"]), "btrfs": (["btrfs", "check", "--readonly"], None),
}


def check(device: str, repair: bool = False) -> jobs.Job:
    """Look a filesystem over for damage, and with repair fix what can be fixed. It has to be unmounted."""
    _need_root()
    _d, p = _volume(device)
    _guard(p, "check")
    pair = _CHECKS.get(p["fstype"])
    if not pair:
        raise StorageError("This filesystem can't be checked here")
    argv = pair[1] if repair else pair[0]
    if argv is None:
        raise StorageError(f"{p['fstype']} repairs are not done here, the check only looks")
    if not _which(argv[0]):
        raise StorageError(f"Checking needs {argv[0]}, which is not installed")
    if p["mountpoints"]:
        raise StorageError("Unmount it first, a filesystem in use can't be checked reliably")
    _take()

    def fn(log):
        log.progress(None, "Repairing" if repair else "Checking")
        log("• " + " ".join([*argv, p["path"]]))
        rc, out = _run([*argv, p["path"]], timeout=6 * 3600)
        for line in out.splitlines()[-200:]:
            log(line)
        # e2fsck: 0 clean, 1 errors corrected, 4+ errors left. The others: 0 is clean.
        clean = rc == 0 or (argv[0] == "e2fsck" and repair and rc in (1, 2))
        if not clean:
            raise StorageError("Problems were found" + ("" if repair else ". Run a repair to fix them."))
        log("✓ No problems found" if not repair else "✓ Repaired")
        return {"clean": True}
    return _job(f"{'Repair' if repair else 'Check'} {p['name']}", fn, p["name"])


def health(device: str) -> dict:
    """What the drive says about itself (SMART). Needs smartmontools; a sleeping drive is left asleep."""
    d, _p = _find(device)
    if not _which("smartctl"):
        return {"available": False}
    rc, out = _run(["smartctl", "-j", "-H", "-A", "-n", "standby", d["path"]], timeout=40)
    try:
        j = json.loads(out)
    except ValueError:
        return {"available": True, "known": False}
    st = j.get("smart_status") or {}
    if "passed" not in st:
        return {"available": True, "known": False, "asleep": rc == 2 and "STANDBY" in out.upper()}
    return {"available": True, "known": True, "passed": bool(st["passed"]),
            "temperature": (j.get("temperature") or {}).get("current"),
            "hours": (j.get("power_on_time") or {}).get("hours")}
