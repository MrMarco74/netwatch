#!/usr/bin/env bash
# Run as root INSIDE VM 107 (netwatch). Expects this repo's network_watcher/
# directory to be present on the VM (e.g. rsynced to /root/network_watcher).
#
# Installs the capture stack (softflowd, nfcapd), the Python flow importer,
# the FastAPI web dashboard, and the full feature set (DNS-sniffer/device-
# fingerprinting, background analytics, threat-intel/tranco/UT1 feeds, the
# Suricata EVE-alert parser) as native systemd services.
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

echo "→ Installing passive DNS sniffer (device fingerprinting) ..."
cp "${REPO_DIR}/vm/systemd/netwatch-dns.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now netwatch-dns.service

echo "→ Installing background analytics (SNMP-Mapping, CyberPulse-Sync, IP-Kategorisierung) ..."
cp "${REPO_DIR}/vm/systemd/netwatch-analytics.service" /etc/systemd/system/
cp "${REPO_DIR}/vm/systemd/netwatch-analytics.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now netwatch-analytics.timer

echo "→ Installing threat-intel, tranco & UT1 feed updaters ..."
cp "${REPO_DIR}/vm/systemd/netwatch-threat.service" /etc/systemd/system/
cp "${REPO_DIR}/vm/systemd/netwatch-threat.timer" /etc/systemd/system/
cp "${REPO_DIR}/vm/systemd/netwatch-tranco.service" /etc/systemd/system/
cp "${REPO_DIR}/vm/systemd/netwatch-tranco.timer" /etc/systemd/system/
cp "${REPO_DIR}/vm/systemd/netwatch-ut1.service" /etc/systemd/system/
cp "${REPO_DIR}/vm/systemd/netwatch-ut1.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now netwatch-threat.timer netwatch-tranco.timer netwatch-ut1.timer

echo "→ Installing Suricata EVE-Alert parser ..."
# Only wires up *our* consumer of eve.json. Suricata itself (package, rules,
# interface binding, eve.json output config) is a separate concern and not
# installed here -- see INSTALL.md 3.1. Safe to enable regardless: the
# parser just waits/retries (Restart=always) until eve.json shows up.
cp "${REPO_DIR}/vm/systemd/netwatch-suricata.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now netwatch-suricata.service
if ! systemctl list-unit-files suricata.service &>/dev/null; then
    echo "  ⚠ Suricata selbst ist nicht installiert -- der Parser läuft, hat aber"
    echo "    nichts zu tun bis 'apt install suricata' + eve.json-Output konfiguriert sind."
fi

echo "✓ netwatch installed. Web GUI on port 8080."
