#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VM_IP="192.168.10.50"
SSH_OPTS="-J root@pve -o StrictHostKeyChecking=no"
APP_DIR="/opt/netwatch"

echo "→ Deploying webapp + importer via PVE ProxyJump to root@${VM_IP}:${APP_DIR} ..."

# We sync the webapp and importer folders directly to the VM, using pve as jump host
rsync -av -e "ssh ${SSH_OPTS}" --checksum "${SCRIPT_DIR}/vm/webapp/" "root@${VM_IP}:${APP_DIR}/webapp/"
rsync -av -e "ssh ${SSH_OPTS}" --checksum "${SCRIPT_DIR}/vm/importer/" "root@${VM_IP}:${APP_DIR}/importer/"
rsync -av -e "ssh ${SSH_OPTS}" --checksum "${SCRIPT_DIR}/vm/systemd/" "root@${VM_IP}:${APP_DIR}/systemd/"

# Fix permissions
ssh ${SSH_OPTS} root@${VM_IP} "chown -R netwatch:netwatch ${APP_DIR}"

# Install sudoers for tcpdump
echo "→ Configuring sudo for tcpdump ..."
echo "netwatch ALL=(root) NOPASSWD: /usr/bin/tcpdump" > /tmp/netwatch-tcpdump
scp -J root@pve /tmp/netwatch-tcpdump root@${VM_IP}:/etc/sudoers.d/netwatch-tcpdump
ssh ${SSH_OPTS} root@${VM_IP} "chmod 0440 /etc/sudoers.d/netwatch-tcpdump"


# Install and configure Suricata
echo "→ Installing Suricata IDS ..."
ssh ${SSH_OPTS} root@${VM_IP} "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y suricata jq"
ssh ${SSH_OPTS} root@${VM_IP} "sed -i 's/interface: eth0/interface: enx6c1ff76157a7/g' /etc/suricata/suricata.yaml"
ssh ${SSH_OPTS} root@${VM_IP} "suricata-update"
ssh ${SSH_OPTS} root@${VM_IP} "chmod a+rx /var/log/suricata && touch /var/log/suricata/eve.json && chmod a+r /var/log/suricata/eve.json"
ssh ${SSH_OPTS} root@${VM_IP} "systemctl enable --now suricata"

# Copy systemd files
echo "→ Updating systemd services ..."
ssh ${SSH_OPTS} root@${VM_IP} "cp ${APP_DIR}/webapp/../systemd/netwatch-threat.* /etc/systemd/system/ 2>/dev/null || true"
ssh ${SSH_OPTS} root@${VM_IP} "cp ${APP_DIR}/webapp/../systemd/netwatch-tranco.* /etc/systemd/system/ 2>/dev/null || true"
ssh ${SSH_OPTS} root@${VM_IP} "cp ${APP_DIR}/webapp/../systemd/netwatch-dns.service /etc/systemd/system/ 2>/dev/null || true"
ssh ${SSH_OPTS} root@${VM_IP} "cp ${APP_DIR}/webapp/../systemd/netwatch-suricata.service /etc/systemd/system/ 2>/dev/null || true"
ssh ${SSH_OPTS} root@${VM_IP} "cp ${APP_DIR}/webapp/../systemd/netwatch-analytics.* /etc/systemd/system/ 2>/dev/null || true"
ssh ${SSH_OPTS} root@${VM_IP} "cp ${APP_DIR}/webapp/../systemd/netwatch-ut1.* /etc/systemd/system/ 2>/dev/null || true"
ssh ${SSH_OPTS} root@${VM_IP} "systemctl daemon-reload"
ssh ${SSH_OPTS} root@${VM_IP} "systemctl enable --now netwatch-threat.timer netwatch-tranco.timer netwatch-dns.service netwatch-suricata.service netwatch-analytics.timer netwatch-ut1.timer"

# Install requirements
echo "→ Installing Python requirements ..."
ssh ${SSH_OPTS} root@${VM_IP} "${APP_DIR}/venv/bin/pip install -q -r ${APP_DIR}/webapp/requirements.txt"

# Restart services
echo "→ Restarting services ..."
ssh ${SSH_OPTS} root@${VM_IP} "systemctl restart netwatch-web netwatch-importer.timer netwatch-dns.service netwatch-suricata.service netwatch-analytics.timer"

# Check status
if ssh ${SSH_OPTS} root@${VM_IP} "systemctl is-active --quiet netwatch-web"; then
    echo "✓ Webapp is running correctly"
else
    echo "✗ Webapp failed to start"
    exit 1
fi

echo "✓ Deployment complete!"
