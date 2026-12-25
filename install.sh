#!/usr/bin/env bash
# KirraDisk installer — Debian/Ubuntu, Fedora/RHEL, Arch.
# Usage: curl -fsSL https://raw.githubusercontent.com/KirraSyncAU/KirraDisk/main/install.sh | sudo bash
#        sudo bash install.sh [--uninstall] [--port 8769]
set -euo pipefail
PORT=8769; UNINSTALL=0
while [ $# -gt 0 ]; do case "$1" in
  --uninstall) UNINSTALL=1; shift;;
  --port) PORT="$2"; shift 2;;
  *) echo "unknown option $1" >&2; exit 2;; esac; done
[ "$(id -u)" = 0 ] || { echo "Run as root: sudo bash install.sh" >&2; exit 1; }

if [ "$UNINSTALL" = 1 ]; then
  systemctl disable --now kirradisk 2>/dev/null || true
  rm -f /etc/systemd/system/kirradisk.service /etc/pam.d/kirradisk
  systemctl daemon-reload
  echo "KirraDisk service removed. Data kept in /opt/kirradisk (delete manually if wanted)."
  exit 0
fi

# --- packages per distro family ---
. /etc/os-release 2>/dev/null || true
case " ${ID:-} ${ID_LIKE:-} " in
  *" debian "*|*" ubuntu "*)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq python3 openssl util-linux smartmontools gdisk parted \
      btrfs-progs xfsprogs dosfstools ntfs-3g gddrescue partclone zstd nvme-cli libpam0g curl ca-certificates || true
    apt-get install -y -qq zfsutils-linux || echo "NOTE: ZFS not installed (enable contrib / install zfsutils-linux manually)"
    ;;
  *" fedora "*|*" rhel "*|*" centos "*)
    dnf install -y python3 openssl util-linux smartmontools gdisk parted \
      btrfs-progs xfsprogs dosfstools ntfs-3g ddrescue partclone zstd nvme-cli pam curl ca-certificates || true
    dnf install -y zfs || echo "NOTE: ZFS needs OpenZFS repo: https://openzfs.github.io/openzfs-docs/Getting%20Started/Fedora/index.html"
    ;;
  *" arch "*)
    pacman -Sy --noconfirm python openssl util-linux smartmontools gptfdisk parted \
      btrfs-progs xfsprogs dosfstools ntfs-3g ddrescue partclone zstd nvme-cli pam curl ca-certificates || true
    pacman -S --noconfirm zfs-utils || echo "NOTE: ZFS on Arch needs archzfs repo: https://github.com/archzfs/archzfs"
    ;;
  *) echo "Unknown distro '${ID:-?}' — install manually: python3 openssl smartmontools gdisk btrfs-progs zfs" ;;
esac

# --- files ---
mkdir -p /opt/kirradisk
SRC="$(cd "$(dirname "$0")" && pwd)"
if [ -f "$SRC/app.py" ]; then
  cp "$SRC/app.py" /opt/kirradisk/app.py
  [ -d "$SRC/docs" ] && cp -r "$SRC/docs" /opt/kirradisk/ || true
else
  curl -fsSL https://raw.githubusercontent.com/KirraSyncAU/KirraDisk/main/app.py -o /opt/kirradisk/app.py
fi
chmod 755 /opt/kirradisk/app.py

# PAM service (falls back to system auth stack)
cat > /etc/pam.d/kirradisk <<'PAM'
#%PAM-1.0
@include common-auth
@include common-account
PAM
# Fedora/RHEL/Arch use system-auth instead of common-*
if [ ! -f /etc/pam.d/common-auth ] && [ -f /etc/pam.d/system-auth ]; then
  cat > /etc/pam.d/kirradisk <<'PAM'
#%PAM-1.0
auth       include      system-auth
account    include      system-auth
PAM
fi

cat > /etc/systemd/system/kirradisk.service <<UNIT
[Unit]
Description=KirraDisk — disk, ZFS and Btrfs manager
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/kirradisk/app.py --port $PORT
WorkingDirectory=/opt/kirradisk
Restart=on-failure
RestartSec=3
# Runs as root: disk/pool operations require it. Login is PAM host accounts;
# only root/sudo/wheel users may make changes.

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now kirradisk
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
echo "KirraDisk installed. Open https://${IP:-<server-ip>}:$PORT/"
echo "Sign in with your Linux username/password (root/sudo/wheel = admin)."
echo "Accept the self-signed certificate warning once on your LAN."
echo "Demo without install: python3 app.py --demo --port 8769  (demo/demo)"
