#!/usr/bin/env bash
# Run as root INSIDE VM 107 (netwatch). Expects this repo's network_watcher/
# directory to be present on the VM (e.g. rsynced to /root/network_watcher).
#
# Installs the capture stack (softflowd, nfcapd), the Python flow importer,
# and the FastAPI web dashboard, all as native systemd services.
#
# Idempotent: safe to re-run after code updates (use deploy.sh for routine
# app-code updates instead — this script is for initial provisioning).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="/opt/netwatch"
DATA_DIR="/var/lib/netwatch"
CACHE_DIR="/var/cache/nfdump"

echo "→ Installing packages ..."
apt-get update
apt-get install -y --no-install-recommends softflowd nfdump python3-venv python3-pip sqlite3 iproute2

echo "→ Creating netwatch system user ..."
id -u netwatch &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin netwatch

echo "→ Creating directories ..."
mkdir -p "${APP_DIR}/webapp" "${APP_DIR}/importer" "${DATA_DIR}" "${CACHE_DIR}"
chown -R netwatch:netwatch "${APP_DIR}" "${DATA_DIR}" "${CACHE_DIR}"

echo "→ Setting up enx6c1ff76157a7 (mirror NIC) promiscuous mode ..."
# This image uses netplan/systemd-networkd, not ifupdown — bring enx6c1ff76157a7 up
# (no addresses) via a .network file, then set promiscuous via a oneshot unit.
cp "${REPO_DIR}/vm/network/20-enx6c1ff76157a7.network" /etc/systemd/network/20-enx6c1ff76157a7.network
networkctl reload
networkctl reconfigure enx6c1ff76157a7
cp "${REPO_DIR}/vm/systemd/netwatch-promisc.service" /etc/systemd/system/
systemctl enable --now netwatch-promisc.service

echo "→ Configuring softflowd (mirror instance via package generator) ..."
cp "${REPO_DIR}/vm/systemd/softflowd-mirror.conf" /etc/softflowd/mirror.conf
systemctl daemon-reload
systemctl enable --now softflowd@mirror.service

echo "→ Configuring nfcapd (default instance via package generator) ..."
# The nfdump package already runs nfdump@default.service listening on :2055 —
# reconfigure it (rotation/compression/date-subdirs) instead of running our own.
cp "${REPO_DIR}/vm/systemd/nfdump-default.conf" /etc/nfdump/default.conf
systemctl daemon-reload
systemctl restart nfdump@default.service

echo "→ Setting up Python venv ..."
python3 -m venv "${APP_DIR}/venv"
"${APP_DIR}/venv/bin/pip" install --upgrade pip -q
"${APP_DIR}/venv/bin/pip" install -q -r "${REPO_DIR}/vm/webapp/requirements.txt"

echo "→ Deploying app code ..."
cp -r "${REPO_DIR}/vm/webapp/"* "${APP_DIR}/webapp/"
cp -r "${REPO_DIR}/vm/importer/"* "${APP_DIR}/importer/"
chown -R netwatch:netwatch "${APP_DIR}"

echo "→ Installing importer + web systemd units ..."
cp "${REPO_DIR}/vm/systemd/netwatch-importer.service" /etc/systemd/system/
cp "${REPO_DIR}/vm/systemd/netwatch-importer.timer" /etc/systemd/system/
cp "${REPO_DIR}/vm/systemd/netwatch-web.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now netwatch-importer.timer
systemctl enable --now netwatch-web.service

echo "→ Installing FritzBox WAN poller ..."
cp "${REPO_DIR}/vm/systemd/netwatch-fritzpoller.service" /etc/systemd/system/
cp "${REPO_DIR}/vm/systemd/netwatch-fritzpoller.timer" /etc/systemd/system/
mkdir -p /etc/netwatch
if [ ! -f /etc/netwatch/fritz.env ]; then
    echo "NETWATCH_FRITZ_PASSWORD=" > /etc/netwatch/fritz.env
    echo "  ⚠ /etc/netwatch/fritz.env angelegt - FritzBox-Passwort eintragen,"
    echo "    danach: chown root:netwatch /etc/netwatch/fritz.env && chmod 640 /etc/netwatch/fritz.env"
fi
chown root:netwatch /etc/netwatch/fritz.env
chmod 640 /etc/netwatch/fritz.env
systemctl daemon-reload
systemctl enable --now netwatch-fritzpoller.timer

echo "✓ netwatch installed. Web GUI on port 8080."
