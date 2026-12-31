# KirraDisk — disk, ZFS & Btrfs manager for Linux

**One place for disks, pools, ZFS and Btrfs on any Linux server — no limitations, no subscription.**

KirraDisk is the standalone disk-management app from [KirraNAS OS](https://github.com/KirraSyncAU/KirraNAS),
for people who already run Debian/Ubuntu, Fedora/RHEL or Arch and want a friendly,
safe web UI for storage — without replacing their OS.


<!-- kirra-e8-security -->
## 🛡 Security first — Essential Eight aligned

![Security first](https://img.shields.io/badge/Security-first-6d28d9) ![Essential Eight aligned](https://img.shields.io/badge/Essential%20Eight-aligned-0f766e) ![Password recovery](https://img.shields.io/badge/Password-recovery%20added-16a34a) ![No backdoor](https://img.shields.io/badge/No-backdoor%20%2F%20no%20default%20password-b91c1c)

**KirraDisk is built security-first, following the Australian Cyber Security Centre (ACSC) Essential Eight.** Security is not an add-on: it is part of the KirraSyncAU Build SOP applied to every project — secure sign-in, least-privilege access, patching, backups, audit logging, and plain-English guidance for normal users. *(Essential Eight aligned/followed — this is a design and build standard, not a formal ACSC certification.)*

- **Secure sign-in by default** — password show/hide (👁) on every password field, live password-strength meter, confirm-password on setup/reset, and an Essential Eight recommendation card on the login and setup screens.
- **Password recovery added** — one-use recovery codes shown once at setup in an in-app modal (copy / download / print, with a “saved securely” tick before you continue), TOTP two-factor authentication with backup codes, KirraNAS SSO admin reset where connected, and local console/SSH or timed one-use USB/share reset-file recovery for the owner. **No backdoor and no default/master password.**
- **Account protection** — failed-login lockout, sessions cleared on reset, and every recovery attempt audit-logged in the Log Viewer / Agent Actions journal.
- **Essential Eight in practice** — application control and patching guidance, restricted admin privileges, multi-factor authentication, regular backups with restore testing, and hardening defaults are built into setup, Pre-Install/Post-Install and Help guidance across KirraSyncAU apps.

![KirraDisk secure sign-in — password eye, strength meter, Essential Eight card and password recovery](docs/screenshots/login-essential-eight.svg)

📖 Full guide: [docs/ACCOUNT-RECOVERY.md](docs/ACCOUNT-RECOVERY.md) — recovery codes, 2FA, SSO/console reset, and what to do if you are locked out.
<!-- /kirra-e8-security -->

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
