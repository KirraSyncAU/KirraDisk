# KirraDisk — disk, ZFS & Btrfs manager for Linux

**One place for disks, pools, ZFS and Btrfs on any Linux server — no limitations, no subscription.**

KirraDisk is the standalone disk-management app from [KirraNAS OS](https://github.com/KirraSyncAU/KirraNAS),
for people who already run Debian/Ubuntu, Fedora/RHEL or Arch and want a friendly,
safe web UI for storage — without replacing their OS.

## ⭐ Agent Actions (planned)

Coming to KirraDisk, following KirraWatch: a visible **Agent Actions** log in
the portal menu reporting every imaging, clone and wipe job in plain English,
with expandable technical detail. Jobs will auto-create a Case and auto-close
it only after checksum verification, with an **Action Needed** list for
anything waiting on you. *Planned — not yet built.*

Kirra family standard: bottom floating minimised menu dock — ☰ Menu, ↑ Top,
⚠ Action Needed count in the dock and at the top of the menu, logo click to
top/overview, and resolved/closed items clear from Action Needed.

![KirraDisk dashboard](docs/screenshot-dashboard.svg)
![KirraDisk ZFS Manager](docs/screenshot-zfs.svg)

## First-run setup wizard

Open KirraDisk after installing: a fresh install lands on the **setup
wizard** (`/setup`, linked from the login screen) — create your own
KirraDisk admin account, or sign in with a Linux account
(root/sudo/wheel = admin). Existing install? Sign in first, then open
`/setup` to create a KirraDisk account.

## Features

- **Disk Manager** — model/serial/size, partitions (create/delete), format
  ext4/btrfs/xfs/ntfs/vfat, mount/unmount, fsck, **SMART health, temperature,
  power-on hours**, SMART short/long tests, whole-disk wipe. System disk protected.
- **Pool Wizard** — guided btrfs / ZFS / ext4 pool creation: Single, Mirror,
  RAIDZ1/RAID5, RAID10. Compression on by default (btrfs zstd:3, ZFS lz4),
  optional ZFS AES-256-GCM encryption. Typed confirmation before formatting.
- **ZFS Manager** — pool health/errors/fragmentation/last scrub, scrub
  scheduling, datasets (compression/quota/recordsize/atime), snapshots with
  schedule + keep-count retention, clone, rollback, destroy.
- **Btrfs Manager** — subvolumes, readonly snapshots with schedule/retention/
  rollback, per-subvolume compression + defrag, quotas, scrub/balance
  scheduling, device add/remove/replace, send/receive replication.
- **Disk Health (Phase 1)** — Good/Caution/Bad verdict with plain-English
  reasons, full SMART attribute table, NVMe life/spare/media errors,
  temperature, power-on hours, history and change alerts, plus a read-only
  **surface scan** with visual sector map (slow/unreadable areas). Software
  cannot repair physical sectors — image first, replace if errors grow.
- **Imaging & Clone (Phase 1)** — capture disk/partition images (raw,
  **ddrescue** rescue mode for failing disks, **partclone** used-block),
  gzip/zstd compression, SHA-256 checksum + metadata, catalogue, verify,
  partition browse, read-only extract, restore and disk-to-disk clone.
  Destinations: local pools or mounted SMB/NFS shares. Restore/clone refuse
  the system disk and pool members; typed `ERASE /dev/<disk>` required.
  Long jobs run in the background with progress, speed and cancel.
- **Help built in** — searchable how-to + troubleshooting in the portal.
- **Security** — PAM host login (your Linux account), only root/sudo/wheel may
  make changes, login lockout, 12-hour sessions, audit log, HTTPS self-signed
  on LAN, no shell injection (argv-only commands, allowlist validation).
- **Single file, stdlib only** — `app.py`, Python 3.9+, no pip packages.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/KirraSyncAU/KirraDisk/main/install.sh | sudo bash
```

Then open `https://<server-ip>:8769/` and sign in with your Linux
username/password. Accept the self-signed certificate warning once.

The installer detects your distro family and installs tools
(smartmontools, gdisk, btrfs-progs, ZFS where available):

| Distro | ZFS note |
|---|---|
| Debian/Ubuntu | `zfsutils-linux` (enable contrib on Debian if needed) |
| Fedora/RHEL | OpenZFS repo required — installer prints the link |
| Arch | archzfs repo required — installer prints the link |

Uninstall: `sudo bash install.sh --uninstall` (keeps `/opt/kirradisk` data).

## Try the demo (no install, nothing changed)

```bash
python3 app.py --demo --port 8769
# open http://127.0.0.1:8769/  login demo / demo
```

## Safety

- Test with spare/throwaway disks first.
- Formatting, wiping, destroying and rollback always need you to **type the
  disk/pool/snapshot name** to confirm.
- The system disk cannot be wiped, partitioned or formatted from KirraDisk.
- Snapshots live on the same pool — keep an off-site backup
  ([KirraBackup & Sync](https://github.com/KirraSyncAU/kirrabackup)).

## KirraDisk or KirraNAS?

KirraDisk = storage management for your existing Linux.
[KirraNAS OS](https://github.com/KirraSyncAU/KirraNAS) = the full NAS operating
system (shares, apps, SSO, backup, remote access) with KirraDisk built in.

## About KirraSyncAU

KirraSyncAU builds open, secure, subscription-free software. KirraDisk is led
by founder Rasel Mahmud — concept, product vision and project management —
with development executed by Ashi and Arizrah as part of the KirraSyncAU team.

MIT licensed. Upstream tools (OpenZFS, Btrfs, smartmontools) credited, never forked.

## ⬇ Agent download

**No KirraDisk agent exists in this repo yet — there is nothing to
download, and no placeholder binary is offered.** KirraDisk today
is the installed Linux app (disk/ZFS/Btrfs, health, imaging/clone);
it runs on the machine whose disks it manages.

When a KirraDisk/deployment agent ships (e.g. a Windows OEM/deploy
agent or a remote imaging agent), it will follow the Kirra agent
download standard (see KirraNAS `docs/agent-download-standard.md`):
an **Integrations → Agent download** section beside the token
panel listing the Windows EXE / MSI / BuildKit with version,
SHA-256 computed from the real built file, and install steps; no
binary committed to GitHub, downloadable from the portal only when
the real file is placed in `agent-downloads/`, otherwise
BuildKit/source + GitHub releases links. Windows media/drivers are
never redistributed.

## Copyright

Copyright and takedown notices: see [COPYRIGHT.md](COPYRIGHT.md) — contact **KirraSyncAU@gmail.com**.
