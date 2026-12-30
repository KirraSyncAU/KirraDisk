#!/usr/bin/env python3
"""KirraDisk — standalone disk, ZFS and Btrfs manager for Linux.

Single-file Python standard-library web app extracted from KirraNAS OS.
Runs on Debian/Ubuntu, Fedora/RHEL and Arch. Port 8769, PAM host login.
Concept, idea and project management — Rasel Mahmud (KirraSyncAU).
Developed by Ashi and Arizrah, AI development assistants, as a team.
"""
import argparse, ctypes, grp, hashlib, hmac, html, json, os, platform, pwd, re
import secrets, shlex, shutil, socket, ssl, subprocess, sys, threading, time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

VERSION = "0.2.0"
ROOT = Path(__file__).resolve().parent
CONFIG_PATH = Path(os.environ.get("KIRRADISK_CONFIG", ROOT / "config.json"))
AUDIT_PATH = Path(os.environ.get("KIRRADISK_AUDIT", ROOT / "audit.log"))
DEMO = False
SESSIONS = {}
FAILURES = {}
LOCK = threading.Lock()

DISK_RE = re.compile(r"^(?:sd[a-z]+|hd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+|mmcblk\d+)$")
PART_RE = re.compile(r"^(?:sd[a-z]+\d+|hd[a-z]+\d+|vd[a-z]+\d+|xvd[a-z]+\d+|nvme\d+n\d+p\d+|mmcblk\d+p\d+)$")
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
ZFS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9][A-Za-z0-9_.-]*)*$")
ZFS_SNAP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9][A-Za-z0-9_.-]*)*@[A-Za-z0-9][A-Za-z0-9_.:-]*$")
PATH_RE = re.compile(r"^/(?:srv|mnt|home|media)(?:/[A-Za-z0-9_.-]+)*$")
SIZE_RE = re.compile(r"^\d+(?:\.\d+)?[KMGT]?$")

def fmt_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if n < 1024 or unit == "PB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024

def load_json(path, default):
    try:
        return json.loads(Path(path).read_text())
    except Exception:
        return default

def save_json(path, data):
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    tmp.replace(path)

def config():
    if DEMO:
        return {"admin": {"username": "demo"}, "pools": []}
    return load_json(CONFIG_PATH, {"pools": []})

def audit(action, detail=""):
    line = f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {action} {detail}\n"
    if DEMO:
        return
    try:
        with open(AUDIT_PATH, "a") as f:
            f.write(line)
    except OSError:
        pass

def run(argv, timeout=60, inp=None):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, input=inp)
        return r.returncode, (r.stdout or ""), (r.stderr or "")
    except FileNotFoundError:
        return 127, "", f"{argv[0]} is not installed"
    except subprocess.TimeoutExpired:
        return 124, "", f"{argv[0]} timed out"

PKG_HINT = {"zpool": "zfsutils-linux (Debian/Ubuntu) / zfs (Fedora/Arch)",
            "zfs": "zfsutils-linux (Debian/Ubuntu) / zfs (Fedora/Arch)",
            "mkfs.btrfs": "btrfs-progs", "btrfs": "btrfs-progs",
            "sgdisk": "gdisk", "smartctl": "smartmontools", "ddrescue": "gddrescue",
            "partclone.ext4": "partclone", "zstd": "zstd", "nvme": "nvme-cli",
            "mkfs.ntfs": "ntfs-3g", "mkfs.xfs": "xfsprogs"}

def run_steps(steps, action, detail):
    """Run argv steps (never shell). Demo simulates and shows commands."""
    if DEMO:
        return {"ok": True, "message": "DEMO simulated: " + " && ".join(
            " ".join(shlex.quote(a) for a in s) for s in steps)}
    if os.geteuid() != 0:
        return {"ok": False, "error": "KirraDisk service is not running as root — disk changes need root."}
    audit(action, detail)
    out = []
    for step in steps:
        rc, so, se = run(step, timeout=1800)
        if rc == 127:
            return {"ok": False, "error": f"'{step[0]}' is not installed. Install {PKG_HINT.get(step[0], step[0])} first."}
        out.append((so + se).strip())
        if rc != 0:
            return {"ok": False, "message": ("\n".join(x for x in out if x))[:3000]}
    run(["partprobe"], timeout=30)
    return {"ok": True, "message": ("\n".join(x for x in out if x) or "Done")[:3000]}

# ---------------------------------------------------------------- auth (PAM)
def pam_authenticate(username, password, service="kirradisk"):
    try:
        libpam = ctypes.CDLL("libpam.so.0")
        libc = ctypes.CDLL("libc.so.6")
        libc.calloc.restype = ctypes.c_void_p
        libc.strdup.restype = ctypes.c_void_p
    except OSError:
        return None
    class PamMessage(ctypes.Structure):
        _fields_ = [("msg_style", ctypes.c_int), ("msg", ctypes.c_char_p)]
    class PamResponse(ctypes.Structure):
        _fields_ = [("resp", ctypes.c_char_p), ("resp_retcode", ctypes.c_int)]
    conv_type = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int,
        ctypes.POINTER(ctypes.POINTER(PamMessage)),
        ctypes.POINTER(ctypes.POINTER(PamResponse)), ctypes.c_void_p)
    def _conv(num_msg, msg, resp, _appdata):
        raw = libc.calloc(num_msg, ctypes.sizeof(PamResponse))
        if not raw:
            return 19
        responses = ctypes.cast(raw, ctypes.POINTER(PamResponse))
        for i in range(num_msg):
            text = password.encode() if msg[i].contents.msg_style == 1 else b""
            responses[i].resp = ctypes.cast(libc.strdup(text), ctypes.c_char_p)
            responses[i].resp_retcode = 0
        resp[0] = responses
        return 0
    class PamConv(ctypes.Structure):
        _fields_ = [("conv", conv_type), ("appdata_ptr", ctypes.c_void_p)]
    conv = PamConv(conv_type(_conv), None)
    handle = ctypes.c_void_p()
    if libpam.pam_start(service.encode(), username.encode(),
                        ctypes.byref(conv), ctypes.byref(handle)) != 0:
        return None
    try:
        if libpam.pam_authenticate(handle, 0) != 0:
            return False
        return libpam.pam_acct_mgmt(handle, 0) == 0
    finally:
        libpam.pam_end(handle, 0)

def host_role(username):
    if username == "root":
        return "admin"
    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        return None
    groups = {g.gr_name for g in grp.getgrall() if username in g.gr_mem}
    try:
        groups.add(grp.getgrgid(pw.pw_gid).gr_name)
    except KeyError:
        pass
    return "admin" if groups & {"sudo", "wheel", "admin"} else "user"

def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()
    return {"salt": salt, "hash": digest}

def check_pw(pw, rec):
    try:
        return hmac.compare_digest(hash_pw(pw, rec["salt"])["hash"], rec["hash"])
    except Exception:
        return False

def authenticate(username, password):
    """Return (role, source) or (None, None). Demo: demo/demo admin."""
    if DEMO:
        return ("admin", "demo") if (username, password) == ("demo", "demo") else (None, None)
    role = host_role(username)
    if role:
        result = pam_authenticate(username, password)
        if result:
            return role, "host"
        if result is False:
            return None, None
    rec = config().get("admin")
    if rec and username == rec.get("username") and rec.get("hash") and check_pw(password, rec):
        return "admin", "portal"
    return None, None

# ---------------------------------------------------------- first-run setup
# Rasel 25 Dec 2026: app setup wizard after installation / from the
# login screen — create your own KirraDisk admin, or use a Linux
# account. Unauthenticated creation only on a fresh install (no admin,
# no pools, setup not done); existing installs sign in first.
def setup_state(cfg=None):
    cfg = config() if cfg is None else cfg
    has_admin = bool((cfg.get("admin") or {}).get("hash"))
    fresh = not has_admin and not cfg.get("pools") and not cfg.get("setup_done")
    return {"needs_setup": not has_admin and not cfg.get("setup_done"),
            "fresh": fresh}
def create_own_admin(username, password, confirm):
    username=(username or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{2,32}",username):
        return {"ok":False,"error":"Username: 2-32 letters, numbers, . _ or -"}
    if len(password or "")<8:
        return {"ok":False,"error":"Password must be at least 8 characters."}
    if password!=confirm:
        return {"ok":False,"error":"Passwords do not match — type the same password twice."}
    cfg=config(); cfg["admin"]={"username":username, **hash_pw(password)}
    cfg["setup_done"]=True
    save_json(CONFIG_PATH,cfg)
    try: os.chmod(CONFIG_PATH,0o600)
    except OSError: pass
    audit("setup.admin_created",username)
    return {"ok":True,"username":username}
def mark_setup_done():
    cfg=config()
    if not cfg.get("setup_done"):
        cfg["setup_done"]=True; save_json(CONFIG_PATH,cfg)

# ---------------------------------------------------------------- discovery
DEMO_DISKS = [
    {"name": "sda", "size": "512 GB", "size_bytes": 512110190592, "model": "Samsung SSD 980",
     "serial": "S64DEMO1", "type": "disk", "fstype": "", "mountpoint": "", "in_use": "system disk",
     "smart": {"health": "PASSED", "temp_c": 36, "power_on_hours": 5210}},
    {"name": "sdb", "size": "4.0 TB", "size_bytes": 4000787030016, "model": "WD Red Plus",
     "serial": "WD-DEMO2", "type": "disk", "fstype": "zfs_member", "mountpoint": "", "in_use": "zfs pool tank",
     "smart": {"health": "PASSED", "temp_c": 34, "power_on_hours": 12340}},
    {"name": "sdc", "size": "4.0 TB", "size_bytes": 4000787030016, "model": "WD Red Plus",
     "serial": "WD-DEMO3", "type": "disk", "fstype": "zfs_member", "mountpoint": "", "in_use": "zfs pool tank",
     "smart": {"health": "PASSED", "temp_c": 35, "power_on_hours": 12338}},
    {"name": "sdd", "size": "2.0 TB", "size_bytes": 2000398934016, "model": "Seagate IronWolf",
     "serial": "ZA-DEMO4", "type": "disk", "fstype": "", "mountpoint": "", "in_use": "",
     "smart": {"health": "PASSED", "temp_c": 33, "power_on_hours": 4100}},
]

def _mounts():
    out = {}
    try:
        for line in Path("/proc/mounts").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0].startswith("/dev/"):
                out[parts[0][5:]] = (parts[1], parts[2])
    except OSError:
        pass
    return out

def detect_disks():
    if DEMO:
        return [dict(d) for d in DEMO_DISKS]
    rc, so, _ = run(["lsblk", "-J", "-b", "-o",
                     "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS,LABEL,MODEL,SERIAL"], timeout=20)
    try:
        devices = json.loads(so)["blockdevices"]
    except Exception:
        return []
    mounts = _mounts()
    root_dev = ""
    for dev, (mp, _fs) in mounts.items():
        if mp == "/":
            root_dev = re.sub(r"(p?\d+)$", "", dev)
    disks = []
    for d in devices:
        if d.get("type") != "disk":
            continue
        name = d.get("name", "")
        in_use = ""
        if name == root_dev:
            in_use = "system disk"
        elif d.get("fstype") in ("zfs_member", "btrfs", "linux_raid_member", "LVM2_member"):
            in_use = d["fstype"].replace("_member", "") + " member"
        elif any((c.get("mountpoints") or [None])[0] for c in d.get("children") or []):
            in_use = "mounted partitions"
        disks.append({"name": name, "size": fmt_bytes(d.get("size") or 0),
                      "size_bytes": d.get("size") or 0, "model": (d.get("model") or "").strip(),
                      "serial": (d.get("serial") or "").strip(), "type": "disk",
                      "fstype": d.get("fstype") or "", "mountpoint": "", "in_use": in_use,
                      "smart": {}})
    return disks

def disk_detail(name):
    if not DISK_RE.match(name or ""):
        return {"ok": False, "error": "invalid disk name"}
    if DEMO:
        base = next((dict(d) for d in DEMO_DISKS if d["name"] == name), {"name": name})
        base["partitions"] = [
            {"name": name + "1", "size": "512 MB", "fstype": "vfat", "mountpoint": "/boot/efi", "label": "EFI"},
            {"name": name + "2", "size": "100 GB", "fstype": "ext4", "mountpoint": "", "label": "data"}]
        return base
    rc, so, _ = run(["lsblk", "-J", "-b", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS,LABEL",
                     "/dev/" + name], timeout=20)
    try:
        dev = json.loads(so)["blockdevices"][0]
    except Exception:
        return {"ok": False, "error": f"disk /dev/{name} not found"}
    parts = [{"name": c.get("name"), "size": fmt_bytes(c.get("size") or 0),
              "fstype": c.get("fstype") or "", "label": c.get("label") or "",
              "mountpoint": next((m for m in (c.get("mountpoints") or []) if m), "")}
             for c in dev.get("children") or []]
    smart = {}
    if shutil.which("smartctl"):
        _rc, so, _se = run(["smartctl", "-H", "-A", "-j", "/dev/" + name], timeout=30)
        try:
            sj = json.loads(so)
            smart = {"health": "PASSED" if sj.get("smart_status", {}).get("passed") else "check",
                     "temp_c": sj.get("temperature", {}).get("current"),
                     "power_on_hours": sj.get("power_on_time", {}).get("hours"),
                     "model": sj.get("model_name"), "serial": sj.get("serial_number")}
        except Exception:
            smart = {}
    return {"name": name, "size": fmt_bytes(dev.get("size") or 0),
            "fstype": dev.get("fstype") or "", "partitions": parts, "smart": smart}

def is_system_disk(name):
    return any(d["name"] == name and d.get("in_use") == "system disk" for d in detect_disks())

def list_pools():
    if DEMO:
        return [{"name": "tank", "fs": "zfs", "mountpoint": "/srv/tank", "mounted": True,
                 "disks": ["sdb", "sdc"], "health": "ONLINE", "capacity": "18%"},
                {"name": "photos", "fs": "btrfs", "mountpoint": "/srv/photos", "mounted": True,
                 "disks": ["sdd"], "health": "OK", "capacity": "42%"}]
    pools = []
    if shutil.which("zpool"):
        _rc, so, _ = run(["zpool", "list", "-H", "-o", "name,health,capacity"], timeout=20)
        for line in so.splitlines():
            f = line.split()
            if len(f) >= 3:
                pools.append({"name": f[0], "fs": "zfs", "health": f[1], "capacity": f[2],
                              "mountpoint": "/" + f[0], "mounted": True, "disks": []})
    for dev, (mp, fs) in _mounts().items():
        if fs == "btrfs" and mp.startswith(("/srv/", "/mnt/", "/media/")):
            pools.append({"name": Path(mp).name, "fs": "btrfs", "health": "OK", "capacity": "",
                          "mountpoint": mp, "mounted": True, "disks": [re.sub(r"(p?\d+)$", "", dev)]})
    seen, out = set(), []
    for p in pools:
        if (p["fs"], p["name"]) not in seen:
            seen.add((p["fs"], p["name"])); out.append(p)
    return out

def overview():
    disks = detect_disks()
    return {"version": VERSION, "demo": DEMO, "hostname": socket.gethostname(),
            "distro": distro_name(), "arch": platform.machine(),
            "root": os.geteuid() == 0, "disks": disks, "pools": list_pools(),
            "tools": {t: (True if DEMO else bool(shutil.which(t))) for t in
                      ("zpool", "zfs", "btrfs", "sgdisk", "smartctl", "lsblk",
                       "ddrescue", "partclone.ext4", "zstd", "nvme")}}

def distro_name():
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.system()

# ---------------------------------------------------------------- disk actions
def disk_action(form):
    action, disk, part = form.get("action", ""), form.get("disk", "").strip(), form.get("partition", "").strip()
    if disk and not DISK_RE.match(disk):
        return {"ok": False, "error": "invalid disk name"}
    if part and not PART_RE.match(part):
        return {"ok": False, "error": "invalid partition name"}
    if disk and is_system_disk(disk) and action in ("wipe", "partition-create", "partition-delete", "format"):
        return {"ok": False, "error": f"/dev/{disk} is the system disk — refusing."}
    if action == "partition-create":
        try:
            size_gb = float(form.get("size_gb") or 0)
        except ValueError:
            return {"ok": False, "error": "size must be a number of GB"}
        end = f"+{size_gb}G" if size_gb > 0 else "0"
        return run_steps([["sgdisk", "-n", f"0:0:{end}", "/dev/" + disk]], "disk.partition.create", disk)
    if action == "partition-delete":
        m = re.search(r"(\d+)$", part)
        if not m or form.get("confirm", "").strip() != part:
            return {"ok": False, "error": f"Type {part} to confirm deleting the partition"}
        return run_steps([["sgdisk", "-d", m.group(1), "/dev/" + disk]], "disk.partition.delete", part)
    if action == "format":
        target, fs, label = part or disk, form.get("fs", "ext4").strip().lower(), form.get("label", "").strip()
        if form.get("confirm", "").strip() != target:
            return {"ok": False, "error": f"Type {target} to confirm formatting (all data lost)"}
        if label and not NAME_RE.match(label):
            return {"ok": False, "error": "label: letter first, then letters/digits/-/_"}
        cmds = {"ext4": ["mkfs.ext4", "-F"] + (["-L", label] if label else []),
                "btrfs": ["mkfs.btrfs", "-f"] + (["-L", label] if label else []),
                "xfs": ["mkfs.xfs", "-f"] + (["-L", label] if label else []),
                "ntfs": ["mkfs.ntfs", "-f"] + (["-L", label] if label else []),
                "vfat": ["mkfs.vfat"] + (["-n", label.upper()[:11]] if label else [])}
        if fs not in cmds:
            return {"ok": False, "error": "filesystem must be ext4, btrfs, xfs, ntfs or vfat"}
        return run_steps([cmds[fs] + ["/dev/" + target]], "disk.format", f"{target} {fs}")
    if action == "wipe":
        if form.get("confirm", "").strip() != disk:
            return {"ok": False, "error": f"Type {disk} to confirm wiping the whole disk"}
        return run_steps([["wipefs", "-a", "/dev/" + disk],
                          ["sgdisk", "--zap-all", "/dev/" + disk]], "disk.wipe", disk)
    if action in ("mount", "unmount"):
        target = part or disk
        mount = form.get("mountpoint", "").strip() or ("/mnt/" + target)
        if action == "mount" and not PATH_RE.match(mount):
            return {"ok": False, "error": "mountpoint must be under /srv, /mnt, /home or /media"}
        steps = ([["mkdir", "-p", mount], ["mount", "/dev/" + target, mount]]
                 if action == "mount" else [["umount", "/dev/" + target]])
        return run_steps(steps, f"disk.{action}", target)
    if action == "check":
        return run_steps([["fsck", "-n", "/dev/" + (part or disk)]], "disk.check", part or disk)
    if action == "smart-test":
        kind = form.get("kind", "short")
        if kind not in ("short", "long"):
            return {"ok": False, "error": "kind must be short or long"}
        return run_steps([["smartctl", "-t", kind, "/dev/" + disk]], "disk.smart-test", disk)
    return {"ok": False, "error": "unknown disk action"}

# ---------------------------------------------------------------- pool wizard
def pool_plan(form):
    """Validate pool wizard input; return (plan, error). Pure — unit tested."""
    name = form.get("name", "").strip()
    fs = form.get("fs", "btrfs").strip().lower()
    layout = form.get("layout", "single").strip().lower()
    disks = [d.strip() for d in form.get("disks", "").replace(",", " ").split() if d.strip()]
    if not NAME_RE.match(name):
        return None, "pool name: letter first, then letters/digits/-/_"
    if fs not in ("btrfs", "zfs", "ext4"):
        return None, "filesystem must be btrfs, zfs or ext4"
    if layout not in ("single", "mirror", "raidz1", "raid5", "raid10"):
        return None, "layout must be single, mirror, raidz1/raid5 or raid10"
    if not disks or any(not DISK_RE.match(d) for d in disks):
        return None, "select valid disks"
    need = {"single": 1, "mirror": 2, "raidz1": 3, "raid5": 3, "raid10": 4}[layout]
    if len(disks) < need:
        return None, f"{layout} needs at least {need} disks"
    if fs == "ext4" and (len(disks) != 1 or layout != "single"):
        return None, "ext4 pool = single disk"
    if fs == "zfs" and layout == "raid5":
        layout = "raidz1"
    if fs == "btrfs" and layout == "raidz1":
        layout = "raid5"
    return {"name": name, "fs": fs, "layout": layout, "disks": disks,
            "mountpoint": f"/srv/{name}", "encrypt": form.get("encrypt") == "1"}, None

def pool_commands(plan):
    devs = ["/dev/" + d for d in plan["disks"]]
    if plan["fs"] == "zfs":
        layout = {"single": [], "mirror": ["mirror"], "raidz1": ["raidz1"],
                  "raid10": ["mirror"]}[plan["layout"]]
        if plan["layout"] == "raid10":
            layout = []
            for i in range(0, len(devs) - 1, 2):
                layout += ["mirror", devs[i], devs[i + 1]]
            devs = []
        cmd = ["zpool", "create", "-f", "-o", "ashift=12",
               "-O", "compression=lz4", "-O", "atime=off",
               "-m", plan["mountpoint"]]
        if plan["encrypt"]:
            cmd += ["-O", "encryption=aes-256-gcm", "-O", "keyformat=passphrase",
                    "-O", "keylocation=prompt"]
        return [cmd + [plan["name"]] + layout + devs]
    if plan["fs"] == "btrfs":
        profile = {"single": "single", "mirror": "raid1", "raid5": "raid5",
                   "raid10": "raid10"}[plan["layout"]]
        return [["mkfs.btrfs", "-f", "-L", plan["name"], "-d", profile, "-m", profile] + devs,
                ["mkdir", "-p", plan["mountpoint"]],
                ["mount", "-o", "compress=zstd:3,noatime", devs[0], plan["mountpoint"]]]
    return [["mkfs.ext4", "-F", "-L", plan["name"], devs[0]],
            ["mkdir", "-p", plan["mountpoint"]],
            ["mount", devs[0], plan["mountpoint"]]]

def create_pool(form):
    plan, err = pool_plan(form)
    if err:
        return {"ok": False, "error": err}
    if form.get("confirm", "").strip() != plan["name"]:
        return {"ok": False, "error": f"Type pool name '{plan['name']}' to confirm — selected disks will be formatted"}
    for d in plan["disks"]:
        if is_system_disk(d):
            return {"ok": False, "error": f"/dev/{d} is the system disk — refusing."}
    result = run_steps(pool_commands(plan), "pool.create", plan["name"])
    if result.get("ok"):
        result["message"] = f"Pool {plan['name']} created at {plan['mountpoint']}. " + result.get("message", "")
    return result

def pool_action(form):
    action, name = form.get("action", ""), form.get("pool", "").strip()
    if not NAME_RE.match(name):
        return {"ok": False, "error": "invalid pool name"}
    pool = next((p for p in list_pools() if p["name"] == name), None)
    if action == "destroy":
        if form.get("confirm", "").strip() != name:
            return {"ok": False, "error": f"Type pool name '{name}' to confirm destroying it"}
        steps = []
        if pool and pool.get("mounted") and pool["fs"] != "zfs":
            steps.append(["umount", pool["mountpoint"]])
        if pool and pool["fs"] == "zfs":
            steps.append(["zpool", "destroy", "-f", name])
        for d in (pool or {}).get("disks") or []:
            if DISK_RE.match(d):
                steps.append(["wipefs", "-a", "/dev/" + d])
        return run_steps(steps or [["true"]], "pool.destroy", name)
    if action in ("mount", "unmount"):
        if pool and pool["fs"] == "zfs":
            cmd = ["zfs", "mount", name] if action == "mount" else ["zfs", "unmount", name]
        else:
            mp = (pool or {}).get("mountpoint", f"/srv/{name}")
            cmd = ["mount", mp] if action == "mount" else ["umount", mp]
        return run_steps([cmd], f"pool.{action}", name)
    if action == "scrub":
        if pool and pool["fs"] == "zfs":
            return run_steps([["zpool", "scrub", name]], "pool.scrub", name)
        mp = (pool or {}).get("mountpoint", f"/srv/{name}")
        return run_steps([["btrfs", "scrub", "start", mp]], "pool.scrub", name)
    return {"ok": False, "error": "unknown pool action"}

def schedule_cron(tag, schedule, command):
    """Install/remove a tagged root crontab line. schedule: off|hourly|daily|weekly|monthly."""
    times = {"hourly": "7 * * * *", "daily": "17 3 * * *",
             "weekly": "23 3 * * 0", "monthly": "29 3 1 * *"}
    if schedule not in list(times) + ["off"]:
        return {"ok": False, "error": "schedule must be off, hourly, daily, weekly or monthly"}
    if DEMO:
        return {"ok": True, "message": f"DEMO simulated crontab {tag}: {schedule} {command}"}
    if os.geteuid() != 0:
        return {"ok": False, "error": "KirraDisk service is not running as root."}
    _rc, current, _ = run(["crontab", "-l"], timeout=20)
    lines = [l for l in current.splitlines() if f"# kirradisk:{tag}" not in l]
    if schedule != "off":
        lines.append(f"{times[schedule]} {command} # kirradisk:{tag}")
    rc, _so, se = run(["crontab", "-"], timeout=20, inp="\n".join(lines) + "\n")
    audit("schedule", f"{tag} {schedule}")
    return {"ok": rc == 0, "message": f"{tag} schedule: {schedule}" if rc == 0 else se}

# ---------------------------------------------------------------- ZFS manager
def zfs_overview():
    if DEMO:
        return {"pools": [{"name": "tank", "health": "ONLINE", "capacity": "18%",
                           "fragmentation": "3%", "errors": "No known data errors",
                           "last_scrub": "scrub repaired 0B in 00:42:10"}],
                "datasets": [{"name": "tank", "used": "720G", "avail": "3.2T", "compression": "lz4"},
                             {"name": "tank/photos", "used": "410G", "avail": "3.2T", "compression": "zstd"}],
                "snapshots": [{"name": "tank/photos@daily-2026-12-24", "used": "1.2G"}]}
    pools, datasets, snapshots = [], [], []
    if shutil.which("zpool"):
        _rc, so, _ = run(["zpool", "list", "-H", "-o", "name,health,capacity,fragmentation"], timeout=20)
        for line in so.splitlines():
            f = line.split()
            if len(f) >= 4:
                _r, status, _e = run(["zpool", "status", f[0]], timeout=20)
                scrub = next((l.strip() for l in status.splitlines() if "scan:" in l), "")
                errors = next((l.strip() for l in status.splitlines() if l.strip().startswith("errors:")), "")
                pools.append({"name": f[0], "health": f[1], "capacity": f[2],
                              "fragmentation": f[3], "last_scrub": scrub, "errors": errors})
    if shutil.which("zfs"):
        _rc, so, _ = run(["zfs", "list", "-H", "-o", "name,used,avail,compression"], timeout=20)
        for line in so.splitlines():
            f = line.split()
            if len(f) >= 4:
                datasets.append({"name": f[0], "used": f[1], "avail": f[2], "compression": f[3]})
        _rc, so, _ = run(["zfs", "list", "-H", "-t", "snapshot", "-o", "name,used"], timeout=20)
        for line in so.splitlines():
            f = line.split()
            if len(f) >= 2:
                snapshots.append({"name": f[0], "used": f[1]})
    return {"pools": pools, "datasets": datasets, "snapshots": snapshots}

def zfs_action(form):
    action = form.get("action", "")
    dataset, snap = form.get("dataset", "").strip(), form.get("snapshot", "").strip()
    if action == "dataset-create":
        if not ZFS_RE.match(dataset) or "/" not in dataset:
            return {"ok": False, "error": "dataset must look like pool/name"}
        return run_steps([["zfs", "create", dataset]], "zfs.dataset.create", dataset)
    if action == "dataset-props":
        if not ZFS_RE.match(dataset):
            return {"ok": False, "error": "invalid dataset"}
        steps = []
        for prop, allowed in (("compression", ("off", "lz4", "zstd", "gzip")),
                              ("atime", ("on", "off")),
                              ("recordsize", ("4K", "16K", "64K", "128K", "1M"))):
            val = form.get(prop, "").strip()
            if val:
                if val not in allowed:
                    return {"ok": False, "error": f"{prop} must be one of {', '.join(allowed)}"}
                steps.append(["zfs", "set", f"{prop}={val}", dataset])
        quota = form.get("quota", "").strip()
        if quota:
            if not SIZE_RE.match(quota) and quota != "none":
                return {"ok": False, "error": "quota like 500G, 2T or none"}
            steps.append(["zfs", "set", f"quota={quota}", dataset])
        return run_steps(steps or [["true"]], "zfs.dataset.props", dataset)
    if action == "snapshot-create":
        label = form.get("label", "").strip() or time.strftime("manual-%Y-%m-%d-%H%M")
        if not ZFS_RE.match(dataset) or not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$", label):
            return {"ok": False, "error": "invalid dataset or snapshot label"}
        return run_steps([["zfs", "snapshot", f"{dataset}@{label}"]], "zfs.snapshot.create", dataset)
    if action == "snapshot-clone":
        target = form.get("target", "").strip()
        if not ZFS_SNAP_RE.match(snap) or not ZFS_RE.match(target):
            return {"ok": False, "error": "invalid snapshot or clone target"}
        return run_steps([["zfs", "clone", snap, target]], "zfs.snapshot.clone", snap)
    if action in ("snapshot-rollback", "snapshot-destroy"):
        if not ZFS_SNAP_RE.match(snap):
            return {"ok": False, "error": "invalid snapshot"}
        if form.get("confirm", "").strip() != snap:
            return {"ok": False, "error": f"Type {snap} to confirm"}
        cmd = ["zfs", "rollback", "-r", snap] if action.endswith("rollback") else ["zfs", "destroy", snap]
        return run_steps([cmd], f"zfs.{action}", snap)
    if action == "scrub-schedule":
        pool = form.get("pool", "").strip()
        if not NAME_RE.match(pool):
            return {"ok": False, "error": "invalid pool"}
        return schedule_cron(f"zfs-scrub-{pool}", form.get("schedule", "off"), f"zpool scrub {pool}")
    if action == "snapshot-schedule":
        if not ZFS_RE.match(dataset):
            return {"ok": False, "error": "invalid dataset"}
        keep = form.get("keep", "7").strip()
        if not keep.isdigit() or not (1 <= int(keep) <= 365):
            return {"ok": False, "error": "keep must be 1-365"}
        sched = form.get("schedule", "off")
        cmd = (f"zfs snapshot {dataset}@auto-$(date +%Y%m%d-%H%M); "
               f"zfs list -H -t snapshot -o name -s creation {dataset} | grep '@auto-' | "
               f"head -n -{keep} | xargs -r -n1 zfs destroy")
        return schedule_cron("zfs-snap-" + dataset.replace("/", "-"), sched, cmd)
    return {"ok": False, "error": "unknown ZFS action"}

# ---------------------------------------------------------------- Btrfs manager
def _btrfs_mounts():
    if DEMO:
        return [{"name": "photos", "mountpoint": "/srv/photos", "device": "/dev/sdd"}]
    return [{"name": Path(mp).name, "mountpoint": mp, "device": "/dev/" + dev}
            for dev, (mp, fs) in _mounts().items() if fs == "btrfs"]

def btrfs_overview():
    if DEMO:
        return {"pools": [{"name": "photos", "mountpoint": "/srv/photos", "usage": "840G / 2.0T (42%)",
                           "compression": "zstd:3", "scrub": "finished, 0 errors", "balance": "none"}],
                "subvolumes": [{"path": "family", "pool": "photos"}, {"path": "documents", "pool": "photos"}],
                "snapshots": [{"path": ".kirra-snapshots/family-daily-2026-12-24", "pool": "photos"}]}
    pools, subvolumes, snapshots = [], [], []
    for m in _btrfs_mounts():
        mp = m["mountpoint"]
        _rc, usage, _ = run(["btrfs", "filesystem", "usage", "-h", mp], timeout=30)
        _rc, scrub, _ = run(["btrfs", "scrub", "status", mp], timeout=30)
        _rc, balance, _ = run(["btrfs", "balance", "status", mp], timeout=30)
        pools.append({**m, "usage": usage.strip()[:500], "scrub": scrub.strip()[:300],
                      "balance": balance.strip()[:300], "compression": ""})
        _rc, so, _ = run(["btrfs", "subvolume", "list", mp], timeout=30)
        for line in so.splitlines():
            path = line.split("path ", 1)[-1].strip() if "path " in line else ""
            if not path or path == "<FS_TREE>":
                continue
            entry = {"path": path, "pool": m["name"]}
            (snapshots if ".kirra-snapshots" in path else subvolumes).append(entry)
    return {"pools": pools, "subvolumes": subvolumes, "snapshots": snapshots}

def _btrfs_pool_path(form):
    pool = form.get("pool", "").strip()
    match = next((m for m in _btrfs_mounts() if m["name"] == pool), None)
    if match:
        return match["mountpoint"]
    return f"/srv/{pool}" if NAME_RE.match(pool) else ""

def _safe_rel(path):
    return bool(path) and not path.startswith("/") and ".." not in path.split("/") \
        and re.match(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$", path)

def btrfs_action(form):
    action = form.get("action", "")
    base, rel = _btrfs_pool_path(form), form.get("path", "").strip()
    if not base:
        return {"ok": False, "error": "invalid btrfs pool"}
    if action == "subvolume-create":
        if not _safe_rel(rel):
            return {"ok": False, "error": "invalid subvolume path"}
        return run_steps([["btrfs", "subvolume", "create", f"{base}/{rel}"]],
                         "btrfs.subvolume.create", rel)
    if action == "subvolume-delete":
        if not _safe_rel(rel) or form.get("confirm", "").strip() != rel:
            return {"ok": False, "error": f"Type {rel} to confirm deleting the subvolume"}
        return run_steps([["btrfs", "subvolume", "delete", f"{base}/{rel}"]],
                         "btrfs.subvolume.delete", rel)
    if action == "snapshot-create":
        if not _safe_rel(rel):
            return {"ok": False, "error": "invalid subvolume path"}
        label = form.get("label", "").strip() or time.strftime("manual-%Y-%m-%d-%H%M")
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$", label):
            return {"ok": False, "error": "invalid snapshot label"}
        dest = f"{base}/.kirra-snapshots/{Path(rel).name}-{label}"
        return run_steps([["mkdir", "-p", f"{base}/.kirra-snapshots"],
                          ["btrfs", "subvolume", "snapshot", "-r", f"{base}/{rel}", dest]],
                         "btrfs.snapshot.create", dest)
    if action == "snapshot-rollback":
        target = form.get("target", "").strip()
        if not _safe_rel(rel) or not _safe_rel(target) or form.get("confirm", "").strip() != target:
            return {"ok": False, "error": f"Type {target} to confirm rollback"}
        stamp = time.strftime("%Y%m%d-%H%M")
        return run_steps([["mv", f"{base}/{target}", f"{base}/{target}.pre-rollback-{stamp}"],
                          ["btrfs", "subvolume", "snapshot", f"{base}/{rel}", f"{base}/{target}"]],
                         "btrfs.snapshot.rollback", target)
    if action == "snapshot-delete":
        if not _safe_rel(rel) or form.get("confirm", "").strip() != rel:
            return {"ok": False, "error": f"Type {rel} to confirm deleting the snapshot"}
        return run_steps([["btrfs", "subvolume", "delete", f"{base}/{rel}"]],
                         "btrfs.snapshot.delete", rel)
    if action == "props":
        if not _safe_rel(rel):
            return {"ok": False, "error": "invalid subvolume path"}
        steps, comp = [], form.get("compression", "").strip()
        if comp:
            if comp not in ("none", "lzo", "zlib") and not re.match(r"^zstd:(?:[1-9]|1[0-5])$", comp):
                return {"ok": False, "error": "compression: none, lzo, zlib or zstd:1-15"}
            steps.append(["btrfs", "property", "set", f"{base}/{rel}", "compression", comp])
            steps.append(["btrfs", "filesystem", "defragment", "-r", "-c" + comp.split(":")[0],
                          f"{base}/{rel}"])
        quota = form.get("quota", "").strip()
        if quota:
            if not SIZE_RE.match(quota):
                return {"ok": False, "error": "quota like 500G or 2T"}
            steps += [["btrfs", "quota", "enable", base],
                      ["btrfs", "qgroup", "limit", quota, f"{base}/{rel}"]]
        return run_steps(steps or [["true"]], "btrfs.props", rel)
    if action in ("scrub-schedule", "balance-schedule"):
        kind = action.split("-")[0]
        cmd = f"btrfs {kind} start {base}" if kind == "scrub" else f"btrfs balance start {base}"
        return schedule_cron(f"btrfs-{kind}-{Path(base).name}", form.get("schedule", "off"), cmd)
    if action == "replicate":
        dest = form.get("dest", "").strip()
        if not _safe_rel(rel) or not PATH_RE.match(dest):
            return {"ok": False, "error": "snapshot path and destination under /srv, /mnt, /home or /media required"}
        if DEMO:
            return {"ok": True, "message": f"DEMO simulated: btrfs send {base}/{rel} | btrfs receive {dest}"}
        if os.geteuid() != 0:
            return {"ok": False, "error": "KirraDisk service is not running as root."}
        audit("btrfs.replicate", f"{rel} -> {dest}")
        send = subprocess.Popen(["btrfs", "send", f"{base}/{rel}"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        recv = subprocess.run(["btrfs", "receive", dest], stdin=send.stdout,
                              capture_output=True, text=True, timeout=3600)
        send.wait(timeout=60)
        ok = recv.returncode == 0 and send.returncode == 0
        return {"ok": ok, "message": (recv.stdout + recv.stderr).strip()[:2000] or "Replication done"}
    if action in ("device-add", "device-remove", "device-replace"):
        disk, old = form.get("disk", "").strip(), form.get("old_disk", "").strip()
        if not DISK_RE.match(disk) or is_system_disk(disk):
            return {"ok": False, "error": "valid non-system disk required"}
        if form.get("confirm", "").strip() != disk:
            return {"ok": False, "error": f"Type {disk} to confirm (disk will be formatted/changed)"}
        if action == "device-add":
            steps = [["btrfs", "device", "add", "-f", "/dev/" + disk, base],
                     ["btrfs", "balance", "start", base]]
        elif action == "device-remove":
            steps = [["btrfs", "device", "remove", "/dev/" + disk, base]]
        else:
            if not DISK_RE.match(old):
                return {"ok": False, "error": "old disk required for replace"}
            steps = [["btrfs", "replace", "start", "-f", "/dev/" + old, "/dev/" + disk, base]]
        return run_steps(steps, f"btrfs.{action}", disk)
    return {"ok": False, "error": "unknown Btrfs action"}

# ---------------------------------------------------------------- Phase 1: health + imaging
# Rasel approved 25 Dec 2026: health dashboard/history/alerts, read-only
# surface scan sector map, image capture/restore/clone (ddrescue/partclone
# when present, built-in streaming copy otherwise), verify, browse/extract.
# Safety: read-only by default; restore/clone refuse system disk and need
# typed ERASE confirmation; source != destination; jobs show progress.
import gzip as _gzip
HISTORY_PATH = Path(os.environ.get("KIRRADISK_HISTORY", ROOT / "health-history.json"))
JOBS = {}
IMAGE_RE = re.compile(r"^/(?:srv|mnt|home|media)(?:/[A-Za-z0-9_.-]+)+$")
IMG_EXTS = (".img", ".raw", ".dd", ".iso", ".partclone", ".img.gz", ".img.zst", ".raw.gz", ".raw.zst")
SMART_WATCH = {5: "Reallocated sectors", 187: "Reported uncorrectable errors",
               188: "Command timeouts", 197: "Current pending sectors",
               198: "Offline uncorrectable sectors", 199: "CRC errors (cable/interface)"}

def smart_parse(sj):
    """Parse smartctl -j output into verdict + reasons + attribute table. Pure."""
    sj = sj or {}
    attrs, reasons, level = [], [], 0  # 0 good 1 caution 2 bad
    for a in (sj.get("ata_smart_attributes") or {}).get("table", []):
        raw = (a.get("raw") or {}).get("value", 0)
        row = {"id": a.get("id"), "name": a.get("name"), "value": a.get("value"),
               "worst": a.get("worst"), "thresh": a.get("thresh"), "raw": raw,
               "watch": a.get("id") in SMART_WATCH}
        attrs.append(row)
        if a.get("id") in SMART_WATCH and isinstance(raw, int) and raw > 0:
            reasons.append(f"{SMART_WATCH[a['id']]}: {raw}")
            level = max(level, 2 if a["id"] in (5, 187, 198) and raw >= 10 else 1)
        if a.get("thresh") and a.get("value") is not None and a["value"] <= a["thresh"]:
            reasons.append(f"Attribute {a.get('name')} at/below threshold")
            level = 2
    nvme = sj.get("nvme_smart_health_information_log") or {}
    if nvme:
        if (nvme.get("critical_warning") or 0) != 0:
            reasons.append(f"NVMe critical warning: {nvme['critical_warning']}"); level = 2
        if (nvme.get("percentage_used") or 0) >= 90:
            reasons.append(f"NVMe life used {nvme['percentage_used']}%"); level = max(level, 1)
        if (nvme.get("media_errors") or 0) > 0:
            reasons.append(f"NVMe media errors: {nvme['media_errors']}"); level = max(level, 1)
        if nvme.get("available_spare") is not None and nvme.get("available_spare_threshold") is not None \
           and nvme["available_spare"] <= nvme["available_spare_threshold"]:
            reasons.append("NVMe available spare at/below threshold"); level = 2
    passed = (sj.get("smart_status") or {}).get("passed")
    if passed is False:
        reasons.append("SMART overall health FAILED — back up now and replace"); level = 2
    temp = (sj.get("temperature") or {}).get("current")
    if temp and temp >= 60:
        reasons.append(f"Temperature {temp}°C — check cooling"); level = max(level, 1)
    verdict = "Bad" if level == 2 else "Caution" if level == 1 else \
              "Good" if (attrs or nvme or passed) else "Unknown"
    if verdict == "Good" and not reasons:
        reasons = ["No SMART problems found"]
    if verdict == "Unknown":
        reasons = ["No SMART data — tool missing or disk does not report SMART"]
    return {"verdict": verdict, "reasons": reasons, "attributes": attrs,
            "temp_c": temp, "power_on_hours": (sj.get("power_on_time") or {}).get("hours"),
            "power_cycles": sj.get("power_cycle_count"),
            "model": sj.get("model_name"), "serial": sj.get("serial_number"),
            "firmware": sj.get("firmware_version"),
            "capacity_bytes": (sj.get("user_capacity") or {}).get("bytes"),
            "interface": (sj.get("interface_speed") or {}).get("current", {}).get("string")
                         if isinstance(sj.get("interface_speed"), dict) else None,
            "rotation_rpm": sj.get("rotation_rate"),
            "nvme": {k: nvme.get(k) for k in
                     ("percentage_used", "available_spare", "media_errors",
                      "data_units_read", "data_units_written", "unsafe_shutdowns",
                      "critical_warning")} if nvme else {}}

DEMO_SMART = {
    "sda": {"smart_status": {"passed": True}, "temperature": {"current": 36},
            "power_on_time": {"hours": 5210}, "model_name": "Samsung SSD 980",
            "serial_number": "S64DEMO1", "firmware_version": "1B4Q",
            "nvme_smart_health_information_log": {"percentage_used": 12,
            "available_spare": 100, "available_spare_threshold": 10,
            "media_errors": 0, "critical_warning": 0, "unsafe_shutdowns": 3}},
    "sdd": {"smart_status": {"passed": True}, "temperature": {"current": 41},
            "power_on_time": {"hours": 4100}, "model_name": "Seagate IronWolf",
            "serial_number": "ZA-DEMO4", "ata_smart_attributes": {"table": [
            {"id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "worst": 100, "thresh": 36, "raw": {"value": 0}},
            {"id": 9, "name": "Power_On_Hours", "value": 98, "worst": 98, "thresh": 0, "raw": {"value": 4100}},
            {"id": 197, "name": "Current_Pending_Sector", "value": 100, "worst": 100, "thresh": 0, "raw": {"value": 8}},
            {"id": 199, "name": "UDMA_CRC_Error_Count", "value": 200, "worst": 200, "thresh": 0, "raw": {"value": 0}}]}},
}

def health_report(name, record=True):
    if not DISK_RE.match(name or ""):
        return {"ok": False, "error": "invalid disk name"}
    if DEMO:
        sj = DEMO_SMART.get(name, {"smart_status": {"passed": True},
             "temperature": {"current": 34}, "power_on_time": {"hours": 12340},
             "ata_smart_attributes": {"table": [
             {"id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "worst": 100, "thresh": 5, "raw": {"value": 0}},
             {"id": 197, "name": "Current_Pending_Sector", "value": 100, "worst": 100, "thresh": 0, "raw": {"value": 0}}]}})
    elif shutil.which("smartctl"):
        _rc, so, _se = run(["smartctl", "-a", "-j", "/dev/" + name], timeout=45)
        try:
            sj = json.loads(so)
        except Exception:
            sj = {}
    else:
        sj = {}
    rep = smart_parse(sj)
    rep.update(ok=True, disk=name, ts=int(time.time()))
    base = next((d for d in detect_disks() if d["name"] == name), {})
    rep["model"] = rep.get("model") or base.get("model")
    rep["serial"] = rep.get("serial") or base.get("serial")
    rep["size"] = base.get("size")
    rep["history"], rep["alerts"] = [], []
    if DEMO:
        rep["history"] = [{"ts": rep["ts"] - 86400 * i, "temp_c": (rep["temp_c"] or 35) - i % 3,
                           "verdict": rep["verdict"]} for i in range(6, -1, -1)]
        if rep["verdict"] != "Good":
            rep["alerts"] = [f"/dev/{name}: " + "; ".join(rep["reasons"])]
    elif record:
        hist = load_json(HISTORY_PATH, {})
        rows = hist.get(name, [])
        prev = rows[-1] if rows else None
        rows.append({"ts": rep["ts"], "temp_c": rep["temp_c"], "verdict": rep["verdict"],
                     "hours": rep["power_on_hours"]})
        hist[name] = rows[-200:]
        try:
            save_json(HISTORY_PATH, hist)
        except OSError:
            pass
        rep["history"] = hist[name]
        if prev and prev.get("verdict") != rep["verdict"] and rep["verdict"] != "Good":
            rep["alerts"] = [f"/dev/{name} health changed {prev.get('verdict')} → {rep['verdict']}: "
                             + "; ".join(rep["reasons"])]
    return rep

def health_all():
    return {"ok": True, "disks": [health_report(d["name"]) for d in detect_disks()]}

# ---- background jobs with progress (scan / capture / restore / clone / verify)
def _job_update(job, **kw):
    with LOCK:
        job.update(kw)

def start_job(kind, title, fn):
    jid = secrets.token_hex(6)
    job = {"id": jid, "kind": kind, "title": title, "state": "running",
           "pct": 0, "done_bytes": 0, "total_bytes": 0, "speed": "",
           "message": "", "started": int(time.time()), "cancel": False,
           "buckets": [], "result": None}
    with LOCK:
        JOBS[jid] = job
    def _run():
        try:
            result = fn(job)
            _job_update(job, state="cancelled" if job["cancel"] else "done",
                        pct=100 if not job["cancel"] else job["pct"], result=result,
                        message=(result or {}).get("message", "Done"))
        except Exception as e:  # never die silently
            _job_update(job, state="failed", message=f"{type(e).__name__}: {e}")
    if DEMO:
        _run()  # demo jobs simulate instantly
    else:
        threading.Thread(target=_run, daemon=True).start()
    return {"ok": True, "job": jid,
            "message": f"{title} started — progress in the Imaging tab."}

def jobs_list():
    with LOCK:
        return {"ok": True, "jobs": [{k: v for k, v in j.items() if k != "cancel"}
                                     for j in sorted(JOBS.values(),
                                                     key=lambda x: -x["started"])[:20]]}

def _stream_copy(job, src_path, dst_path, total, compress="none", decompress=False):
    """Stream src->dst with progress + sha256 of the uncompressed stream."""
    h, done, t0 = hashlib.sha256(), 0, time.time()
    if DEMO:
        _job_update(job, pct=100, done_bytes=total, total_bytes=total)
        return {"sha256": "demo" + "0" * 60, "bytes": total}
    src = open(src_path, "rb", buffering=0)
    raw_dst = open(dst_path, "wb", buffering=0) if isinstance(dst_path, (str, Path)) else dst_path
    dst = raw_dst
    if compress == "gzip" and not decompress:
        dst = _gzip.GzipFile(fileobj=raw_dst, mode="wb", compresslevel=6)
    proc = None
    if compress == "zstd" and not decompress:
        proc = subprocess.Popen(["zstd", "-q", "-c"], stdin=subprocess.PIPE, stdout=raw_dst)
        dst = proc.stdin
    if decompress and str(src_path).endswith(".gz"):
        src = _gzip.GzipFile(fileobj=src, mode="rb")
    if decompress and str(src_path).endswith(".zst"):
        proc = subprocess.Popen(["zstd", "-q", "-d", "-c", str(src_path)],
                                stdout=subprocess.PIPE)
        src = proc.stdout
    try:
        while True:
            if job["cancel"]:
                break
            chunk = src.read(4 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk); dst.write(chunk); done += len(chunk)
            elapsed = max(time.time() - t0, 0.1)
            _job_update(job, done_bytes=done, total_bytes=total or done,
                        pct=int(done * 100 / total) if total else 0,
                        speed=fmt_bytes(done / elapsed) + "/s")
        if hasattr(dst, "flush"):
            dst.flush()
    finally:
        try:
            if dst is not raw_dst and hasattr(dst, "close"):
                dst.close()
        except Exception:
            pass
        if proc:
            proc.wait(timeout=120)
        try:
            src.close()
        except Exception:
            pass
        if isinstance(dst_path, (str, Path)):
            raw_dst.close()
    return {"sha256": h.hexdigest(), "bytes": done}

def _dev_size(name):
    base = next((d for d in detect_disks() if d["name"] == name), None)
    if base and base.get("size_bytes"):
        return int(base["size_bytes"])
    try:
        return os.path.getsize("/dev/" + name)
    except OSError:
        return 0

def surface_scan_action(form):
    disk = form.get("disk", "").strip()
    if not DISK_RE.match(disk):
        return {"ok": False, "error": "invalid disk name"}
    def fn(job):
        total = _dev_size(disk) or (2 * 1024**3 if DEMO else 0)
        buckets = [0] * 100  # 0 unread 1 ok 2 slow 3 error
        errors, slow = [], []
        if DEMO:
            buckets = [1] * 100
            if disk == "sdd":
                buckets[62] = 2; buckets[63] = 3
                errors, slow = ["demo unreadable area at 63%"], ["demo slow area at 62%"]
            _job_update(job, buckets=buckets, pct=100, done_bytes=total, total_bytes=total)
        else:
            chunk = 4 * 1024 * 1024
            with open("/dev/" + disk, "rb", buffering=0) as f:
                pos = 0
                while pos < total and not job["cancel"]:
                    t0 = time.time()
                    try:
                        data = f.read(chunk)
                    except OSError as e:
                        data = b""
                        b = min(99, int(pos * 100 / total)) if total else 0
                        buckets[b] = 3; errors.append(f"{fmt_bytes(pos)}: {e}")
                        f.seek(pos + chunk)
                    if not data and not errors:
                        break
                    dt = time.time() - t0
                    b = min(99, int(pos * 100 / total)) if total else 0
                    if buckets[b] == 0:
                        buckets[b] = 2 if dt > 2 else 1
                        if dt > 2:
                            slow.append(f"{fmt_bytes(pos)} took {dt:.1f}s")
                    pos += chunk
                    _job_update(job, buckets=list(buckets), done_bytes=min(pos, total),
                                total_bytes=total,
                                pct=int(min(pos, total) * 100 / total) if total else 0)
        audit("disk.surface-scan", disk)
        return {"message": f"Surface scan /dev/{disk}: "
                f"{'no errors' if not errors else str(len(errors)) + ' error area(s)'}"
                f"{', ' + str(len(slow)) + ' slow area(s)' if slow else ''}. "
                "Read-only scan — software cannot repair physical sectors; "
                "image the disk first, then replace it if errors grow.",
                "errors": errors[:50], "slow": slow[:50]}
    return start_job("scan", f"Surface scan /dev/{disk}", fn)

def image_plan(form):
    """Validate capture input; return (plan, error). Pure — unit tested."""
    src = form.get("source", "").strip()
    dest = form.get("dest", "").strip()
    mode = form.get("mode", "raw").strip()
    comp = form.get("compression", "none").strip()
    if not (DISK_RE.match(src) or PART_RE.match(src)):
        return None, "source must be a disk or partition name (e.g. sdd or sdd1)"
    if mode not in ("raw", "rescue", "used"):
        return None, "mode must be raw, rescue or used"
    if comp not in ("none", "gzip", "zstd"):
        return None, "compression must be none, gzip or zstd"
    if not IMAGE_RE.match(dest) or ".." in dest:
        return None, "destination image path must be under /srv, /mnt, /home or /media (network mounts included)"
    if not dest.lower().endswith(IMG_EXTS):
        return None, "image filename should end .img / .raw / .img.gz / .img.zst"
    if comp == "gzip" and not dest.endswith(".gz"):
        dest += ".gz"
    if comp == "zstd" and not dest.endswith(".zst"):
        dest += ".zst"
    return {"source": src, "dest": dest, "mode": mode, "compression": comp}, None

def capture_action(form):
    plan, err = image_plan(form)
    if err:
        return {"ok": False, "error": err}
    src, dest = plan["source"], plan["dest"]
    def fn(job):
        total = _dev_size(re.sub(r"(p?\d+)$", "", src)) if DISK_RE.match(src) else 0
        meta = {"source": "/dev/" + src, "mode": plan["mode"],
                "compression": plan["compression"], "created": int(time.time()),
                "tool": "KirraDisk " + VERSION}
        if not DEMO:
            Path(dest).parent.mkdir(parents=True, exist_ok=True)
            if Path(dest).exists() and form.get("overwrite") != "1":
                raise RuntimeError(f"{dest} already exists — tick overwrite or pick another name")
        if plan["mode"] == "rescue" and not DEMO and shutil.which("ddrescue"):
            mapfile = dest + ".mapfile"
            rc, so, se = run(["ddrescue", "-f", "/dev/" + src, dest, mapfile], timeout=86400)
            if rc != 0:
                raise RuntimeError("ddrescue: " + (se or so)[:500])
            meta["engine"] = "ddrescue (resumable, mapfile kept)"
            result = {"bytes": Path(dest).stat().st_size}
        elif plan["mode"] == "used" and not DEMO and shutil.which("partclone.ext4"):
            rc, so, se = run(["partclone.ext4", "-c", "-s", "/dev/" + src, "-o", dest],
                             timeout=86400)
            if rc != 0:
                raise RuntimeError("partclone: " + (se or so)[:500] +
                                   " (used-block mode needs a supported filesystem partition)")
            meta["engine"] = "partclone used-block"
            result = {"bytes": Path(dest).stat().st_size}
        else:
            meta["engine"] = "built-in streaming copy" + \
                (" (install gddrescue/partclone for rescue/used-block modes)"
                 if plan["mode"] != "raw" and not DEMO else "")
            result = _stream_copy(job, "/dev/" + src, dest, total, plan["compression"])
            meta["sha256"] = result["sha256"]
        meta["bytes"] = result["bytes"]
        if not DEMO:
            save_json(dest + ".json", meta)
            if meta.get("sha256"):
                Path(dest + ".sha256").write_text(
                    f"{meta['sha256']}  {Path(dest).name}\n")
        audit("image.capture", f"{src} -> {dest} {plan['mode']}")
        return {"message": f"Image captured: {dest} ({fmt_bytes(result['bytes'])}, "
                f"{meta['engine']}). Metadata + checksum saved beside it.",
                "meta": meta}
    return start_job("capture", f"Capture /dev/{src} → {dest}", fn)

def _dest_disk_check(disk, confirm):
    if not DISK_RE.match(disk or ""):
        return "invalid destination disk"
    if is_system_disk(disk):
        return f"/dev/{disk} is the system disk — refusing. Boot rescue media to clone a system disk."
    base = next((d for d in detect_disks() if d["name"] == disk), {})
    if base.get("in_use") and "member" in base["in_use"]:
        return f"/dev/{disk} is a {base['in_use']} — export/remove it from its pool first."
    want = {f"ERASE /dev/{disk}", f"ERASE {disk}"}
    if base.get("serial"):
        want.add(base["serial"])
    if (confirm or "").strip() not in want:
        return f"Type ERASE /dev/{disk} (or the disk serial) to confirm — everything on it will be overwritten"
    return None

def restore_action(form):
    image, disk = form.get("image", "").strip(), form.get("disk", "").strip()
    if not IMAGE_RE.match(image) or ".." in image:
        return {"ok": False, "error": "image path must be under /srv, /mnt, /home or /media"}
    err = _dest_disk_check(disk, form.get("confirm", ""))
    if err:
        return {"ok": False, "error": err}
    if not DEMO and not Path(image).exists():
        return {"ok": False, "error": f"image {image} not found"}
    def fn(job):
        total = Path(image).stat().st_size if not DEMO else 2 * 1024**3
        if not DEMO and total > _dev_size(disk) and not image.endswith((".gz", ".zst")):
            raise RuntimeError("image is larger than the destination disk")
        result = _stream_copy(job, image, "/dev/" + disk, total,
                              decompress=image.endswith((".gz", ".zst")))
        if not DEMO:
            run(["sync"], timeout=120); run(["partprobe", "/dev/" + disk], timeout=30)
        audit("image.restore", f"{image} -> {disk}")
        return {"message": f"Restored {image} → /dev/{disk} ({fmt_bytes(result['bytes'])}). "
                "Check boot settings/fstab UUIDs before first boot if this was a system disk."}
    return start_job("restore", f"Restore {image} → /dev/{disk}", fn)

def clone_action(form):
    src, dst = form.get("source", "").strip(), form.get("disk", "").strip()
    if not DISK_RE.match(src or ""):
        return {"ok": False, "error": "invalid source disk"}
    if src == dst:
        return {"ok": False, "error": "source and destination are the same disk"}
    err = _dest_disk_check(dst, form.get("confirm", ""))
    if err:
        return {"ok": False, "error": err}
    def fn(job):
        total = _dev_size(src)
        if not DEMO and total > _dev_size(dst):
            raise RuntimeError("destination disk is smaller than the source — "
                               "capture a used-block image instead")
        result = _stream_copy(job, "/dev/" + src, "/dev/" + dst, total)
        if not DEMO:
            run(["sync"], timeout=120); run(["partprobe", "/dev/" + dst], timeout=30)
        audit("image.clone", f"{src} -> {dst}")
        return {"message": f"Cloned /dev/{src} → /dev/{dst} ({fmt_bytes(result['bytes'])})."}
    return start_job("clone", f"Clone /dev/{src} → /dev/{dst}", fn)

def image_catalogue():
    if DEMO:
        return {"ok": True, "images": [
            {"path": "/srv/tank/images/sdd-2026-12-25.img", "size": "2.0 TB",
             "meta": {"source": "/dev/sdd", "mode": "rescue", "engine": "ddrescue"}}]}
    images = []
    for root in ("/srv", "/mnt", "/home", "/media"):
        base = Path(root)
        if not base.exists():
            continue
        for p in list(base.glob("*/*")) + list(base.glob("*")):
            try:
                if p.is_file() and p.name.lower().endswith(IMG_EXTS):
                    images.append({"path": str(p), "size": fmt_bytes(p.stat().st_size),
                                   "meta": load_json(str(p) + ".json", {})})
            except OSError:
                continue
    return {"ok": True, "images": sorted(images, key=lambda x: x["path"])[:100]}

def image_partitions(image):
    if not IMAGE_RE.match(image or "") or ".." in image:
        return {"ok": False, "error": "image path must be under /srv, /mnt, /home or /media"}
    if DEMO:
        return {"ok": True, "partitions": [
            {"node": "p1", "start": 2048, "size": 1048576, "type": "EFI System"},
            {"node": "p2", "start": 1050624, "size": 419430400, "type": "Linux filesystem"}]}
    rc, so, se = run(["sfdisk", "-J", image], timeout=60)
    try:
        table = json.loads(so)["partitiontable"]
        return {"ok": True, "label": table.get("label"),
                "partitions": table.get("partitions", [])}
    except Exception:
        return {"ok": False, "error": "could not read partition table: " + (se or so)[:300]}

def verify_action(form):
    image = form.get("image", "").strip()
    if not IMAGE_RE.match(image) or ".." in image:
        return {"ok": False, "error": "image path must be under /srv, /mnt, /home or /media"}
    def fn(job):
        total = Path(image).stat().st_size if not DEMO else 1024**3
        result = _stream_copy(job, image, _NullSink(), total,
                              decompress=image.endswith((".gz", ".zst")))
        meta = load_json(image + ".json", {}) if not DEMO else {}
        want = meta.get("sha256")
        verdict = "no stored checksum to compare" if not want else \
                  "✅ checksum matches" if want == result["sha256"] else "❌ CHECKSUM MISMATCH"
        return {"message": f"Verify {image}: sha256 {result['sha256'][:16]}… — {verdict}"}
    return start_job("verify", f"Verify {image}", fn)

class _NullSink:
    def write(self, data):
        return len(data)
    def flush(self):
        pass

def extract_action(form):
    """Mount image partition read-only (loop) and copy one file/folder out."""
    image = form.get("image", "").strip()
    rel = form.get("path", "").strip().lstrip("/")
    dest = form.get("dest", "").strip()
    try:
        offset = int(form.get("offset") or 0)
    except ValueError:
        return {"ok": False, "error": "offset must be bytes (start sector × 512)"}
    if not IMAGE_RE.match(image) or ".." in image or not IMAGE_RE.match(dest):
        return {"ok": False, "error": "image and destination must be under /srv, /mnt, /home or /media"}
    if not rel or ".." in rel.split("/"):
        return {"ok": False, "error": "file path inside the image required (no ..)"}
    if DEMO:
        return {"ok": True, "message": f"DEMO simulated: mount -o loop,ro,offset={offset} "
                f"{image} then copy {rel} → {dest}"}
    if os.geteuid() != 0:
        return {"ok": False, "error": "KirraDisk service is not running as root."}
    mnt = Path("/run/kirradisk-extract")
    mnt.mkdir(parents=True, exist_ok=True)
    rc, so, se = run(["mount", "-o", f"loop,ro,noexec,nosuid,nodev,offset={offset}",
                      image, str(mnt)], timeout=60)
    if rc != 0:
        return {"ok": False, "error": "mount failed: " + (se or so)[:400]}
    try:
        src = mnt / rel
        if not src.exists():
            return {"ok": False, "error": f"{rel} not found in image"}
        Path(dest).mkdir(parents=True, exist_ok=True)
        target = Path(dest) / Path(rel).name
        if src.is_dir():
            shutil.copytree(src, target, dirs_exist_ok=True)
        else:
            shutil.copy2(src, target)
        audit("image.extract", f"{image}:{rel} -> {dest}")
        return {"ok": True, "message": f"Extracted {rel} → {target} (image mounted read-only)"}
    finally:
        run(["umount", str(mnt)], timeout=60)

def imaging_action(form):
    action = form.get("action", "")
    if action == "scan":
        return surface_scan_action(form)
    if action == "capture":
        return capture_action(form)
    if action == "restore":
        return restore_action(form)
    if action == "clone":
        return clone_action(form)
    if action == "verify":
        return verify_action(form)
    if action == "extract":
        return extract_action(form)
    if action == "partitions":
        return image_partitions(form.get("image", "").strip())
    if action == "cancel":
        with LOCK:
            job = JOBS.get(form.get("job", ""))
            if job:
                job["cancel"] = True
        return {"ok": bool(job), "message": "Cancel requested" if job else "job not found"}
    return {"ok": False, "error": "unknown imaging action"}


HELP_TOPICS = [
    ("getting-started", "Getting started", "Open https://<server>:8769 — a fresh install lands on the setup wizard (/setup): create your own KirraDisk admin account, or sign in with your Linux username/password (root/sudo/wheel = admin). Existing install? Sign in first, then open /setup to create a KirraDisk account. Test with spare disks first — pool creation and formatting erase selected disks, always with typed confirmation. KirraDisk never formats anything by itself."),
    ("disks", "Disk Manager & SMART", "Pick a disk to see model, serial, partitions and SMART health/temperature/power-on hours. Create/delete partitions, format ext4/btrfs/xfs/ntfs/vfat, mount/unmount, fsck check, run SMART short/long tests, or wipe a whole disk (type its name). The system disk is protected."),
    ("pools", "Pool wizard", "Select free disks, filesystem (btrfs/ZFS/ext4) and protection: Single, Mirror (2+), RAIDZ1/RAID5 (3+), RAID10 (4+). Btrfs pools mount with zstd:3 compression; ZFS with lz4, atime off, optional AES-256-GCM encryption. Type the pool name to confirm — disks are formatted."),
    ("zfs", "ZFS Manager", "Pool health/errors/fragmentation/last scrub, scrub scheduling, datasets with compression/quota/recordsize/atime, snapshots with schedule + keep-count retention, clone, rollback/destroy with typed confirmation. Snapshots live on the same pool — keep an off-site backup too."),
    ("btrfs", "Btrfs Manager", "Subvolumes, readonly snapshots in .kirra-snapshots with schedule/retention/rollback (previous kept as .pre-rollback), per-subvolume compression + defrag, quotas, scrub/balance scheduling, device add/remove/replace, send/receive replication to another pool or NAS mount."),
    ("health", "Disk Health", "Health tab: Good/Caution/Bad verdict with plain-English reasons, full SMART table (reallocated/pending/uncorrectable highlighted), NVMe life/spare/media errors, temperature and power-on hours, history and change alerts. Caution/Bad = back up now, plan replacement. A read-only surface scan maps slow/unreadable areas; software cannot repair physical sectors — image first."),
    ("imaging", "Imaging, clone & restore", "Imaging tab: capture a disk/partition image (raw, rescue via ddrescue for failing disks, used-block via partclone), optional gzip/zstd compression, checksum + metadata saved beside the image, destinations on local pools or mounted SMB/NFS shares. Restore/clone refuse the system disk and pool members and need typed ERASE /dev/<disk>. Browse an image's partitions, verify its checksum, extract files read-only. Golden rule: image first, recover from the image, never write back to the source."),
    ("troubleshooting", "Troubleshooting", "Disk missing: check cables/power, refresh, read journal logs. SMART warning: back up now and replace. Tool missing: install the named package for your distro (see README). Login fails: PAM account must exist; 5 failures = 5-minute lockout. Certificate warning is expected with the self-signed LAN certificate."),
]

# ---------------------------------------------------------------- web UI
CSS = """*{box-sizing:border-box}body{margin:0;font-family:system-ui,Segoe UI,Roboto,sans-serif;
background:#14102b;color:#f2efff}header{display:flex;gap:14px;align-items:center;padding:14px 20px;
background:linear-gradient(90deg,#1d1545,#5b3df0)}header h1{font-size:22px;margin:0}
header .sub{opacity:.85;font-size:13px}nav{display:flex;gap:8px;padding:12px 20px;flex-wrap:wrap}
nav button,.btn{background:#2a2160;color:#fff;border:1px solid #5546b8;border-radius:10px;
padding:9px 14px;cursor:pointer;font-size:14px}nav button.active,.btn.primary{background:#f5c542;
color:#241a00;border-color:#f5c542;font-weight:700}main{padding:0 20px 40px;max-width:1180px;margin:auto}
.card{background:#1e1847;border:1px solid #3a2f7d;border-radius:14px;padding:16px;margin:14px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid #342a6e}
input,select{background:#120d2e;color:#fff;border:1px solid #5546b8;border-radius:8px;padding:9px;margin:4px}
label{font-size:13px;opacity:.9}.ok{color:#7dff9a}.bad{color:#ff8a8a}.muted{opacity:.75}
pre{white-space:pre-wrap;background:#0d0920;padding:12px;border-radius:10px;overflow:auto}
.bar{height:14px;background:#120d2e;border-radius:7px;overflow:hidden}.bar i{display:block;height:100%;background:#f5c542}.verdict-Good{color:#7dff9a}.verdict-Caution{color:#ffd166}.verdict-Bad{color:#ff8a8a}.verdict-Unknown{color:#bbb}.sectormap{display:grid;grid-template-columns:repeat(20,1fr);gap:2px}.sectormap i{height:14px;border-radius:3px;background:#342a6e}.sectormap i.s1{background:#2e9e5b}.sectormap i.s2{background:#ffd166}.sectormap i.s3{background:#e5484d}.login{max-width:400px;margin:8vh auto}.login input{width:100%}.eye{float:right;margin-top:-42px;
position:relative;background:none;border:none;color:#fff;cursor:pointer}"""

LOGIN_HTML = """<!doctype html><html><head><meta charset=utf-8><meta name=viewport
content="width=device-width,initial-scale=1"><title>KirraDisk sign in</title><style>%s</style></head>
<body><div class="card login"><h1>💽 KirraDisk</h1>
<p class=muted>Disk, ZFS &amp; Btrfs manager for Linux.<br>
Open source · No limitations · No subscription.</p>
<form method=post action=/login>
<label>Linux username</label><input name=username autocomplete=username required>
<label>Password</label><input id=pw type=password name=password autocomplete=current-password required>
<button class=eye type=button onclick="pw.type=pw.type=='password'?'text':'password'">👁</button>
<p><button class="btn primary" style="width:100%%">Sign in</button></p></form>
<p class=muted>%s</p></div></body></html>"""

SETUP_HTML = """<!doctype html><html><head><meta charset=utf-8><meta name=viewport
content="width=device-width,initial-scale=1"><title>KirraDisk setup wizard</title><style>%s</style></head>
<body><div class="card login"><h1>💽 KirraDisk setup wizard</h1>
<p class=muted>First time here? Choose how you will sign in.<br>
Open source · No limitations · No subscription.</p>
<p class=bad>%s</p>
<div class=card><h3>👤 Create my KirraDisk admin account</h3>
<p class=muted>Your own KirraDisk username/password — no Linux account needed.</p>
<form method=post action=/setup>
<label>Username</label><input name=username autocomplete=username required>
<label>Password (8+ characters)</label><input type=password name=password autocomplete=new-password required>
<label>Repeat password</label><input type=password name=confirm autocomplete=new-password required>
<p><button class="btn primary" style="width:100%%">Create admin &amp; open KirraDisk</button></p></form></div>
<div class=card><h3>🐧 Use my Linux account</h3>
<p class=muted>Root/sudo/wheel Linux users are admins. <a href=/login>Go to login →</a></p></div>
</div></body></html>"""

APP_HTML = """<!doctype html><html><head><meta charset=utf-8><meta name=viewport
content="width=device-width,initial-scale=1"><title>KirraDisk</title><style>%s</style></head><body>
<header><div style="font-size:34px">💽</div><div><h1>KirraDisk</h1>
<div class=sub>One place for disks, pools, ZFS &amp; Btrfs — Essential Eight aligned</div></div>
<button class=btn id=verChip style="margin-left:auto;padding:4px 10px;font-size:12px" title="Help → About" onclick="openAbout()">KirraDisk</button><div id=who></div><form method=post action=/logout>
<button class=btn>Sign out</button></form></header>
<nav id=tabs></nav><main><div id=msg></div><section id=view>Loading…</section></main>
<footer style="text-align:center;padding:14px"><button class=btn id=footVer style="padding:4px 10px;font-size:12px" title="Help → About" onclick="openAbout()">KirraDisk · KirraSyncAU</button></footer>
<script>
const TABS=[['dashboard','🏠 Dashboard'],['disks','💽 Disk Manager'],['wizard','🧙 Pool Wizard'],
['health','❤️ Disk Health'],['imaging','📸 Imaging & Clone'],
['zfs','🗄️ ZFS Manager'],['btrfs','🌿 Btrfs Manager'],['help','❓ Help']];
let tab='dashboard', DATA=null;
const $=s=>document.querySelector(s), esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function openAbout(){tab='help';render()}
function copySysInfo(btn){const t=['App: KirraDisk','Version: '+(DATA?DATA.version:''),'Build: '+(DATA?DATA.version:''),'Browser: '+navigator.userAgent,'Language: '+navigator.language,'Platform: '+(navigator.platform||'')].join('\n');(navigator.clipboard?navigator.clipboard.writeText(t):Promise.reject()).then(()=>{if(btn)btn.textContent='✓ Copied — no passwords or tokens'}).catch(()=>{const p=document.createElement('pre');p.textContent=t;if(btn)btn.after(p)})}
function aboutCard(v){return `<div class=card id=about><h3>⭐ About KirraDisk</h3><p>Version <b>${esc(v)}</b> · Build ${esc(v)} · Open source, no limitations, no subscription.</p><p>Concept, idea and project management — <b>Rasel Mahmud</b> (founder). Developers: <b>Ashi and Arizrah</b> on his team.</p><p>🌐 Repository: <a href="https://github.com/KirraSyncAU/KirraDisk" target=_blank rel=noopener>github.com/KirraSyncAU/KirraDisk</a> · Organisation: <a href="https://github.com/KirraSyncAU" target=_blank rel=noopener>github.com/KirraSyncAU</a><br>⬇️ <a href="https://github.com/KirraSyncAU/KirraDisk/releases" target=_blank rel=noopener>Releases / updates</a> · 📜 <a href="https://github.com/KirraSyncAU/KirraDisk/blob/main/CHANGELOG.md" target=_blank rel=noopener>Changelog</a> · 🐛 <a href="https://github.com/KirraSyncAU/KirraDisk/issues" target=_blank rel=noopener>Report an issue</a></p><p>MIT licence. Copyright contact: KirraSyncAU@gmail.com.</p><p><button class=btn onclick=copySysInfo(this)>📋 Copy system info</button> <span class=muted>For issue reports — version + browser only, no passwords or tokens.</span></p></div>`}
function msg(t,ok){$('#msg').innerHTML=t?`<div class="card ${ok?'ok':'bad'}"><pre>${esc(t)}</pre></div>`:''}
async function api(path,body){const r=await fetch(path,body?{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(body)}:{});
 const d=await r.json(); if(body) msg(d.message||d.error||'',d.ok); return d}
async function load(){DATA=await api('/api/overview');$('#verChip').textContent='KirraDisk '+DATA.version;$('#footVer').textContent='KirraDisk '+DATA.version+' · KirraSyncAU';$('#who').textContent=DATA.user+' ('+DATA.role+') · '+DATA.hostname;
 $('#tabs').innerHTML=TABS.map(([id,label])=>`<button class="${tab==id?'active':''}" onclick="tab='${id}';render()">${label}</button>`).join('');render()}
function diskCards(){return DATA.disks.map(d=>`<div class=card><h3>/dev/${esc(d.name)} ${d.in_use?'🔒':'🟢'}</h3>
<p>${esc(d.model)}<br>${esc(d.size)} · ${esc(d.fstype||'unformatted')}<br>
<span class=muted>${esc(d.serial)} ${esc(d.in_use)}</span></p>
<button class=btn onclick="detail('${d.name}')">Partitions &amp; SMART</button></div>`).join('')}
async function detail(name){const d=await api('/api/disk/'+name);
 $('#view').innerHTML=`<div class=card><h2>/dev/${esc(name)} — ${esc(d.size||'')}</h2>
<p>SMART: <b>${esc(d.smart?.health||'unknown')}</b> · ${esc(d.smart?.temp_c??'—')}°C ·
${esc(d.smart?.power_on_hours??'—')} power-on hours</p>
<table><tr><th>Partition</th><th>Size</th><th>Filesystem</th><th>Label</th><th>Mount</th></tr>
${(d.partitions||[]).map(p=>`<tr><td>${esc(p.name)}</td><td>${esc(p.size)}</td><td>${esc(p.fstype)}</td>
<td>${esc(p.label)}</td><td>${esc(p.mountpoint)}</td></tr>`).join('')}</table></div>
<div class=card><h3>Actions (admin)</h3>
<form onsubmit="return act(this,'disk')"><input type=hidden name=disk value="${name}">
<select name=action><option>partition-create</option><option>partition-delete</option><option>format</option>
<option>mount</option><option>unmount</option><option>check</option><option>smart-test</option><option>wipe</option></select>
<input name=partition placeholder="partition e.g. ${name}2"><input name=size_gb placeholder="size GB (0=all)">
<select name=fs><option>ext4</option><option>btrfs</option><option>xfs</option><option>ntfs</option><option>vfat</option></select>
<input name=label placeholder=label><input name=mountpoint placeholder="/mnt/data">
<input name=confirm placeholder="type disk/partition to confirm">
<button class="btn primary">Run</button></form>
<p class=muted>Format/wipe/delete need typed confirmation. System disk is protected.</p></div>`}
async function act(form,kind){await api('/api/'+kind,Object.fromEntries(new FormData(form)));await load();return false}
function render(){$('#tabs').innerHTML=TABS.map(([id,label])=>`<button class="${tab==id?'active':''}" onclick="tab='${id}';render()">${label}</button>`).join('');
 if(tab=='dashboard'){$('#view').innerHTML=`<div class=grid>
 <div class=card><h3>System</h3><p>${esc(DATA.distro)}<br>${esc(DATA.arch)} · KirraDisk ${esc(DATA.version)}
 ${DATA.demo?'<br><b>DEMO mode — nothing is changed</b>':''}<br>Root service: ${DATA.root?'✅':'❌'}</p></div>
 <div class=card><h3>Tools</h3>${Object.entries(DATA.tools).map(([k,v])=>`${v?'✅':'❌'} ${k}<br>`).join('')}</div>
 <div class=card><h3>Pools</h3>${DATA.pools.map(p=>`${esc(p.name)} (${esc(p.fs)}) ${esc(p.health)} ${esc(p.capacity)}<br>`).join('')||'No pools yet — use Pool Wizard'}</div></div>
 <h2>Disks</h2><div class=grid>${diskCards()}</div>`}
 if(tab=='disks'){$('#view').innerHTML=`<h2>💽 Disk Manager</h2><div class=grid>${diskCards()}</div>`}
 if(tab=='wizard'){$('#view').innerHTML=`<div class=card><h2>🧙 Create storage pool</h2>
 <form onsubmit="return act(this,'pool-create')">
 <label>Pool name</label><input name=name placeholder=tank required>
 <label>Filesystem</label><select name=fs><option>btrfs</option><option>zfs</option><option>ext4</option></select>
 <label>Protection</label><select name=layout><option>single</option><option>mirror</option>
 <option>raidz1</option><option>raid5</option><option>raid10</option></select>
 <p>${DATA.disks.map(d=>`<label><input type=checkbox name=diskbox value="${d.name}" ${d.in_use?'disabled':''}>
 /dev/${d.name} ${esc(d.size)} ${esc(d.in_use)}</label><br>`).join('')}</p>
 <label><input type=checkbox name=encrypt value=1> ZFS encryption (passphrase prompt)</label>
 <p><input name=disks id=disks placeholder="selected disks" readonly>
 <input name=confirm placeholder="type pool name to confirm formatting">
 <button class="btn primary" onclick="disks.value=[...document.querySelectorAll('[name=diskbox]:checked')].map(x=>x.value).join(' ')">Create pool</button></p>
 </form><p class=muted>Mirror 2+ disks · RAIDZ1/RAID5 3+ · RAID10 4+. Selected disks are formatted.</p></div>
 <div class=card><h3>Existing pools</h3>${DATA.pools.map(p=>`<p><b>${esc(p.name)}</b> ${esc(p.fs)} ${esc(p.mountpoint)}
 <form style="display:inline" onsubmit="return act(this,'pool')"><input type=hidden name=pool value="${esc(p.name)}">
 <select name=action><option>scrub</option><option>mount</option><option>unmount</option><option>destroy</option></select>
 <input name=confirm placeholder="type name for destroy"><button class=btn>Run</button></form></p>`).join('')}</div>`}
 if(tab=='zfs'){api('/api/zfs').then(z=>{$('#view').innerHTML=`<h2>🗄️ ZFS Manager</h2>
 ${z.pools.map(p=>`<div class=card><h3>${esc(p.name)} ${p.health=='ONLINE'?'🟢':'🔴'} ${esc(p.health)}</h3>
 <p>Capacity ${esc(p.capacity)} · fragmentation ${esc(p.fragmentation)}<br>${esc(p.last_scrub)}<br>${esc(p.errors)}</p>
 <form onsubmit="return act(this,'zfs')"><input type=hidden name=action value=scrub-schedule>
 <input type=hidden name=pool value="${esc(p.name)}"><select name=schedule><option>off</option>
 <option>weekly</option><option>monthly</option></select><button class=btn>Scrub schedule</button></form></div>`).join('')}
 <div class=card><h3>Datasets</h3><table><tr><th>Name</th><th>Used</th><th>Avail</th><th>Compression</th></tr>
 ${z.datasets.map(d=>`<tr><td>${esc(d.name)}</td><td>${esc(d.used)}</td><td>${esc(d.avail)}</td><td>${esc(d.compression)}</td></tr>`).join('')}</table>
 <form onsubmit="return act(this,'zfs')"><select name=action><option>dataset-create</option><option>dataset-props</option>
 <option>snapshot-create</option><option>snapshot-schedule</option></select>
 <input name=dataset placeholder="tank/photos"><input name=label placeholder="snapshot label">
 <select name=compression><option value="">compression…</option><option>lz4</option><option>zstd</option><option>gzip</option><option>off</option></select>
 <input name=quota placeholder="quota 500G"><select name=recordsize><option value="">recordsize…</option><option>128K</option><option>1M</option></select>
 <select name=schedule><option>daily</option><option>hourly</option><option>weekly</option><option>off</option></select>
 <input name=keep placeholder="keep 7" size=6><button class="btn primary">Run</button></form></div>
 <div class=card><h3>Snapshots</h3>${z.snapshots.map(s=>`<p>${esc(s.name)} (${esc(s.used)})</p>`).join('')||'None'}
 <form onsubmit="return act(this,'zfs')"><select name=action><option>snapshot-clone</option>
 <option>snapshot-rollback</option><option>snapshot-destroy</option></select>
 <input name=snapshot placeholder="tank/photos@label" size=32><input name=target placeholder="clone target">
 <input name=confirm placeholder="type snapshot to confirm"><button class=btn>Run</button></form></div>`})}
 if(tab=='btrfs'){api('/api/btrfs').then(b=>{$('#view').innerHTML=`<h2>🌿 Btrfs Manager</h2>
 ${b.pools.map(p=>`<div class=card><h3>${esc(p.name)} — ${esc(p.mountpoint)}</h3>
 <pre>${esc(p.usage)}\\nScrub: ${esc(p.scrub)}\\nBalance: ${esc(p.balance)}</pre></div>`).join('')}
 <div class=card><h3>Subvolumes &amp; snapshots</h3>
 ${b.subvolumes.map(s=>`<p>📁 ${esc(s.pool)}/${esc(s.path)}</p>`).join('')}
 ${b.snapshots.map(s=>`<p>📸 ${esc(s.pool)}/${esc(s.path)}</p>`).join('')}
 <form onsubmit="return act(this,'btrfs')"><select name=action><option>subvolume-create</option>
 <option>snapshot-create</option><option>props</option><option>subvolume-delete</option>
 <option>snapshot-delete</option><option>snapshot-rollback</option><option>replicate</option>
 <option>scrub-schedule</option><option>balance-schedule</option></select>
 <input name=pool placeholder=pool><input name=path placeholder="subvolume/snapshot path">
 <input name=target placeholder="rollback target"><input name=dest placeholder="/mnt/backup">
 <select name=compression><option value="">compression…</option><option>zstd:3</option><option>zstd:9</option>
 <option>lzo</option><option>none</option></select><input name=quota placeholder="quota 500G">
 <select name=schedule><option>weekly</option><option>daily</option><option>monthly</option><option>off</option></select>
 <input name=confirm placeholder="type path to confirm"><button class="btn primary">Run</button></form></div>`})}

 if(tab=='health'){api('/api/health').then(h=>{$('#view').innerHTML='<h2>❤️ Disk Health</h2>'+
  h.disks.map(d=>`<div class=card><h3>/dev/${esc(d.disk)} — <span class="verdict-${esc(d.verdict)}">${esc(d.verdict)}</span></h3>
  <p>${esc(d.model||'')} ${esc(d.size||'')} · ${esc(d.temp_c??'—')}°C · ${esc(d.power_on_hours??'—')} power-on hours
  ${d.nvme&&d.nvme.percentage_used!=null?'· NVMe life used '+esc(d.nvme.percentage_used)+'%%':''}</p>
  <p>${d.reasons.map(esc).join('<br>')}</p>
  ${d.alerts&&d.alerts.length?`<p class=bad>⚠️ ${d.alerts.map(esc).join('<br>')}</p>`:''}
  ${d.attributes&&d.attributes.length?`<table><tr><th>ID</th><th>Attribute</th><th>Value</th><th>Worst</th><th>Thresh</th><th>Raw</th></tr>
  ${d.attributes.map(a=>`<tr${a.watch&&a.raw>0?' class=bad':''}><td>${a.id}</td><td>${esc(a.name)}</td><td>${a.value}</td><td>${a.worst}</td><td>${a.thresh}</td><td>${a.raw}</td></tr>`).join('')}</table>`:''}
  <p class=muted>History: ${(d.history||[]).map(x=>esc(x.verdict)+' '+(x.temp_c??'—')+'°C').join(' · ')}</p>
  <form onsubmit="return act(this,'imaging')"><input type=hidden name=action value=scan>
  <input type=hidden name=disk value="${esc(d.disk)}">
  <button class=btn>🔍 Read-only surface scan</button></form></div>`).join('')})}
 if(tab=='imaging'){Promise.all([api('/api/images'),api('/api/jobs')]).then(([im,jb])=>{
  $('#view').innerHTML=`<h2>📸 Imaging, Clone &amp; Restore</h2>
  <div class=card><h3>Jobs</h3>${jb.jobs.map(j=>`<p><b>${esc(j.title)}</b> — ${esc(j.state)} ${j.pct}%% ${esc(j.speed||'')}
  <span class=bar><i style="width:${j.pct}%%"></i></span>${esc(j.message||'')}
  ${j.buckets&&j.buckets.length?`<span class=sectormap>${j.buckets.map(b=>`<i class="s${b}"></i>`).join('')}</span>`:''}
  ${j.state=='running'?`<form style="display:inline" onsubmit="return act(this,'imaging')">
  <input type=hidden name=action value=cancel><input type=hidden name=job value="${j.id}">
  <button class=btn>Cancel</button></form>`:''}</p>`).join('')||'No jobs yet'}
  <button class=btn onclick="render()">↻ Refresh progress</button></div>
  <div class=card><h3>Capture image</h3><form onsubmit="return act(this,'imaging')">
  <input type=hidden name=action value=capture>
  <label>Source</label><select name=source>${DATA.disks.map(d=>`<option>${d.name}</option>`).join('')}</select>
  <label>Mode</label><select name=mode><option>raw</option><option>rescue</option><option>used</option></select>
  <label>Compression</label><select name=compression><option>none</option><option>zstd</option><option>gzip</option></select>
  <input name=dest size=42 placeholder="/srv/tank/images/sdd.img" required>
  <label><input type=checkbox name=overwrite value=1> overwrite</label>
  <button class="btn primary">Capture</button></form>
  <p class=muted>Rescue = ddrescue for failing disks (resumable). Used = partclone used-block (partition).
  Destination may be a pool or mounted SMB/NFS share. Checksum + metadata saved beside the image.</p></div>
  <div class=card><h3>Image catalogue</h3>${im.images.map(i=>`<p>📦 ${esc(i.path)} (${esc(i.size)})
  ${i.meta&&i.meta.source?'· from '+esc(i.meta.source):''}</p>`).join('')||'No images found under /srv /mnt /home /media'}
  <form onsubmit="return act(this,'imaging')"><select name=action><option>verify</option>
  <option>partitions</option><option>extract</option></select>
  <input name=image size=42 placeholder="/srv/tank/images/sdd.img">
  <input name=path placeholder="file inside image"><input name=offset placeholder="offset bytes" size=12>
  <input name=dest placeholder="/mnt/recovered"><button class=btn>Run</button></form>
  <p class=muted>Extract mounts the image read-only. Offset = partition start sector × 512 (see partitions).</p></div>
  <div class=card><h3>Restore image → disk</h3><form onsubmit="return act(this,'imaging')">
  <input type=hidden name=action value=restore>
  <input name=image size=42 placeholder="/srv/tank/images/sdd.img">
  <label>Destination</label><select name=disk>${DATA.disks.map(d=>`<option>${d.name}</option>`).join('')}</select>
  <input name=confirm placeholder="type ERASE /dev/sdX"><button class="btn primary">Restore</button></form></div>
  <div class=card><h3>Clone disk → disk</h3><form onsubmit="return act(this,'imaging')">
  <input type=hidden name=action value=clone>
  <label>Source</label><select name=source>${DATA.disks.map(d=>`<option>${d.name}</option>`).join('')}</select>
  <label>Destination</label><select name=disk>${DATA.disks.map(d=>`<option>${d.name}</option>`).join('')}</select>
  <input name=confirm placeholder="type ERASE /dev/sdX"><button class="btn primary">Clone</button></form>
  <p class=muted>System disk and pool members are refused as destinations.</p></div>`})}
 if(tab=='help'){api('/api/help').then(h=>{$('#view').innerHTML='<h2>❓ Help</h2>'+aboutCard(h.version)+
  h.topics.map(t=>`<div class=card><h3>${esc(t.title)}</h3><p>${esc(t.body)}</p></div>`).join('')})}
}
load();
</script></body></html>"""

def ensure_tls():
    """Self-signed CA+leaf via openssl when available; returns (cert,key) or None."""
    cert, key = ROOT / "cert.pem", ROOT / "key.pem"
    if cert.exists() and key.exists():
        return cert, key
    if DEMO or not shutil.which("openssl"):
        return None
    host = socket.gethostname()
    rc, _so, _se = run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(key), "-out", str(cert), "-days", "825",
                        "-subj", f"/CN={host}",
                        "-addext", f"subjectAltName=DNS:{host},DNS:localhost,IP:127.0.0.1"],
                       timeout=60)
    if rc == 0:
        os.chmod(key, 0o600)
        return cert, key
    return None

class Handler(BaseHTTPRequestHandler):
    server_version = "KirraDisk/" + VERSION
    def log_message(self, *args):
        pass
    def _send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)
    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj), "application/json")
    def _session(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        token = cookie["kirradisk"].value if "kirradisk" in cookie else ""
        with LOCK:
            sess = SESSIONS.get(token)
            if sess and sess["expires"] < time.time():
                SESSIONS.pop(token, None); sess = None
        return token, sess
    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode(errors="replace") if length else ""
        return {k: v[0] for k, v in parse_qs(raw).items()}
    def do_GET(self):
        path = urlparse(self.path).path
        _token, sess = self._session()
        if path == "/login":
            if not DEMO and setup_state()["fresh"]:
                return self._send(302, "", headers={"Location": "/setup", "Content-Length": "0"})
            note = "Demo login: demo / demo" if DEMO else \
                "Sign in with your Linux account or your KirraDisk account."
            if not DEMO and setup_state()["needs_setup"]:
                note += " Want your own KirraDisk account? Sign in first, then open /setup."
            return self._send(200, LOGIN_HTML % (CSS, html.escape(note)))
        if path == "/setup":
            st = setup_state()
            if DEMO or (not st["needs_setup"] and not sess):
                return self._send(302, "", headers={"Location": "/login", "Content-Length": "0"})
            if not st["fresh"] and not sess:
                return self._send(401, LOGIN_HTML % (CSS, html.escape(
                    "This KirraDisk already has settings. Sign in with your "
                    "Linux account first, then open /setup to create a "
                    "KirraDisk account.")))
            return self._send(200, SETUP_HTML % (CSS, ""))
        if not sess:
            return self._send(302, "", headers={"Location": "/login", "Content-Length": "0"})
        if path == "/":
            return self._send(200, APP_HTML % CSS)
        if path == "/api/overview":
            data = overview(); data.update(user=sess["user"], role=sess["role"])
            return self._json(data)
        if path.startswith("/api/disk/"):
            return self._json(disk_detail(path.rsplit("/", 1)[-1]))
        if path == "/api/health":
            return self._json(health_all())
        if path.startswith("/api/health/"):
            return self._json(health_report(path.rsplit("/", 1)[-1]))
        if path == "/api/jobs":
            return self._json(jobs_list())
        if path == "/api/images":
            return self._json(image_catalogue())
        if path == "/api/zfs":
            return self._json(zfs_overview())
        if path == "/api/btrfs":
            return self._json(btrfs_overview())
        if path == "/api/help":
            return self._json({"version": VERSION, "topics": [{"id": i, "title": t, "body": b}
                                          for i, t, b in HELP_TOPICS]})
        return self._json({"ok": False, "error": "not found"}, 404)
    def do_POST(self):
        path = urlparse(self.path).path
        form = self._form()
        if path == "/setup":
            st = setup_state(); _t, sess0 = self._session()
            if DEMO or (not st["needs_setup"] and not sess0):
                return self._send(409, LOGIN_HTML % (CSS, "Setup is already done — please sign in."))
            if not st["fresh"] and not sess0:
                return self._send(401, LOGIN_HTML % (CSS, html.escape(
                    "Sign in with your Linux account first, then open /setup.")))
            r = create_own_admin(form.get("username",""), form.get("password",""),
                                 form.get("confirm",""))
            if not r["ok"]:
                return self._send(400, SETUP_HTML % (CSS, html.escape(r["error"])))
            token = secrets.token_urlsafe(24)
            with LOCK:
                SESSIONS[token] = {"user": r["username"], "role": "admin",
                                   "expires": time.time() + 12 * 3600}
            return self._send(302, "", headers={
                "Location": "/", "Content-Length": "0",
                "Set-Cookie": f"kirradisk={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200"})
        if path == "/login":
            user, pw = form.get("username", "").strip(), form.get("password", "")
            key = (user, self.client_address[0])
            with LOCK:
                fails = [t for t in FAILURES.get(key, []) if t > time.time() - 300]
                FAILURES[key] = fails
            if len(fails) >= 5:
                return self._send(429, LOGIN_HTML % (CSS, "Too many failed logins — wait 5 minutes."))
            role, _source = authenticate(user, pw)
            if not role:
                with LOCK:
                    FAILURES.setdefault(key, []).append(time.time())
                audit("login.fail", user)
                return self._send(401, LOGIN_HTML % (CSS, "Login failed."))
            token = secrets.token_urlsafe(32)
            with LOCK:
                SESSIONS[token] = {"user": user, "role": role, "expires": time.time() + 12 * 3600}
                FAILURES.pop(key, None)
            audit("login.ok", user)
            if not DEMO: mark_setup_done()
            return self._send(302, "", headers={
                "Location": "/", "Content-Length": "0",
                "Set-Cookie": f"kirradisk={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200"})
        _token, sess = self._session()
        if path == "/logout":
            with LOCK:
                SESSIONS.pop(_token, None)
            return self._send(302, "", headers={"Location": "/login", "Content-Length": "0",
                "Set-Cookie": "kirradisk=; Path=/; HttpOnly; Max-Age=0"})
        if not sess:
            return self._json({"ok": False, "error": "sign in first"}, 401)
        if sess["role"] != "admin":
            return self._json({"ok": False, "error": "admin only — disk changes need root/sudo/wheel account"}, 403)
        routes = {"/api/disk": disk_action, "/api/pool-create": create_pool,
                  "/api/pool": pool_action, "/api/zfs": zfs_action, "/api/btrfs": btrfs_action,
                  "/api/imaging": imaging_action}
        if path in routes:
            return self._json(routes[path](form))
        return self._json({"ok": False, "error": "not found"}, 404)

def main(argv=None):
    global DEMO
    parser = argparse.ArgumentParser(description="KirraDisk — disk/ZFS/Btrfs manager for Linux")
    parser.add_argument("--port", type=int, default=8769)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--demo", action="store_true", help="demo data, login demo/demo, no changes")
    parser.add_argument("--set-admin", metavar="USER",
                        help="set portal fallback admin password (prompted via stdin)")
    args = parser.parse_args(argv)
    DEMO = args.demo
    if args.set_admin:
        import getpass
        pw = getpass.getpass("Portal admin password: ")
        cfg = config(); cfg["admin"] = {"username": args.set_admin, **hash_pw(pw)}
        save_json(CONFIG_PATH, cfg); os.chmod(CONFIG_PATH, 0o600)
        print(f"Portal admin {args.set_admin} saved to {CONFIG_PATH}")
        return 0
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    tls = ensure_tls()
    scheme = "http"
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(tls[0]), str(tls[1]))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    print(f"KirraDisk {VERSION} on {scheme}://{args.host}:{args.port}/"
          + (" (DEMO demo/demo)" if DEMO else ""))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0

if __name__ == "__main__":
    sys.exit(main())
