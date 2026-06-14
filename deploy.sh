#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VM_HOST="${NETWATCH_HOST:-root@netwatch}"
APP_DIR="/opt/netwatch"

echo "→ Deploying webapp + importer to ${VM_HOST}:${APP_DIR} ..."
rsync -av --checksum "${SCRIPT_DIR}/vm/webapp/" "${VM_HOST}:${APP_DIR}/webapp/"
rsync -av --checksum "${SCRIPT_DIR}/vm/importer/" "${VM_HOST}:${APP_DIR}/importer/"

ssh "${VM_HOST}" "chown -R netwatch:netwatch ${APP_DIR}"
ssh "${VM_HOST}" "${APP_DIR}/venv/bin/pip install -q -r ${APP_DIR}/webapp/requirements.txt"

echo "→ Restarting services ..."
ssh "${VM_HOST}" "systemctl restart netwatch-web netwatch-importer.timer"
ssh "${VM_HOST}" "systemctl is-active netwatch-web"

echo "✓ Done"
