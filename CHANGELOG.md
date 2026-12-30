# Changelog

## Agent download audit — 30 December 2026 (Rasel)
- Audited for the Kirra agent download standard: no agent exists in this repo yet, so no download is offered and no placeholder binary is created. README + `docs/AGENT-DOWNLOAD.md` now state that plainly and specify the Integrations → Agent download section (EXE/MSI/BuildKit, version, real SHA-256, steps) to add when an agent ships.

## Unreleased
- Help → ⭐ About (Kirra standard, no separate About tab): version/build, repository + organisation, releases/updates, changelog, issue link, credit, MIT, KirraSyncAU@gmail.com, Copy system info (no secrets). Small version in header/footer, click → About.

## 0.2.0 — 25 Dec 2026 (Phase 1: health + imaging)
- Disk Health tab: Good/Caution/Bad verdict with reasons, full SMART table,
  NVMe life/spare/media errors, temperature/hours, history + change alerts.
- Read-only surface scan with visual sector map, slow/error areas, progress.
- Imaging & Clone tab: capture disk/partition image (raw / ddrescue rescue /
  partclone used-block), gzip/zstd compression, SHA-256 + metadata sidecars,
  image catalogue, verify, partition browse, read-only file extract,
  restore and clone with system-disk/pool-member refusal + typed ERASE.
- Background jobs with progress bar, speed and cancel. Installer adds
  gddrescue, partclone, zstd, nvme-cli.

## 0.1.1 — 25 Dec 2026
- First-run setup wizard (/setup, from login screen): create your own KirraDisk admin account or use a Linux account. Existing installs sign in first before creating an account.

## 0.1.0 — first standalone release
- Extracted from KirraNAS OS: Disk Manager/SMART/partitions, Pool Wizard,
  ZFS Manager, Btrfs Manager, in-portal Help.
- Single-file Python stdlib app, port 8769, PAM host login, admin gating,
  login lockout, audit log, HTTPS self-signed.
- Installer for Debian/Ubuntu, Fedora/RHEL, Arch (+ ZFS repo guidance),
  systemd service, demo mode (demo/demo).
