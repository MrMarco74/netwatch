with open('deploy_via_pve.sh', 'r') as f:
    content = f.read()

# Add suricata installation before copying systemd files
if 'apt-get install -y suricata' not in content:
    install_suricata = """
# Install and configure Suricata
echo "→ Installing Suricata IDS ..."
ssh ${SSH_OPTS} root@${VM_IP} "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y suricata jq"
ssh ${SSH_OPTS} root@${VM_IP} "sed -i 's/interface: eth0/interface: enx6c1ff76157a7/g' /etc/suricata/suricata.yaml"
ssh ${SSH_OPTS} root@${VM_IP} "suricata-update"
ssh ${SSH_OPTS} root@${VM_IP} "systemctl enable --now suricata"
"""
    content = content.replace('# Copy systemd files', install_suricata + '\n# Copy systemd files')

if 'netwatch-suricata' not in content:
    content = content.replace(
        'ssh ${SSH_OPTS} root@${VM_IP} "cp ${APP_DIR}/webapp/../systemd/netwatch-dns.service /etc/systemd/system/ 2>/dev/null || true"',
        'ssh ${SSH_OPTS} root@${VM_IP} "cp ${APP_DIR}/webapp/../systemd/netwatch-dns.service /etc/systemd/system/ 2>/dev/null || true"\n' +
        'ssh ${SSH_OPTS} root@${VM_IP} "cp ${APP_DIR}/webapp/../systemd/netwatch-suricata.service /etc/systemd/system/ 2>/dev/null || true"\n' +
        'ssh ${SSH_OPTS} root@${VM_IP} "cp ${APP_DIR}/webapp/../systemd/netwatch-analytics.* /etc/systemd/system/ 2>/dev/null || true"'
    )

if 'netwatch-suricata.service netwatch-analytics.timer' not in content:
    content = content.replace(
        'systemctl enable --now netwatch-threat.timer netwatch-tranco.timer netwatch-dns.service',
        'systemctl enable --now netwatch-threat.timer netwatch-tranco.timer netwatch-dns.service netwatch-suricata.service netwatch-analytics.timer'
    )
    content = content.replace(
        'systemctl restart netwatch-web netwatch-importer.timer netwatch-dns.service',
        'systemctl restart netwatch-web netwatch-importer.timer netwatch-dns.service netwatch-suricata.service netwatch-analytics.timer'
    )

with open('deploy_via_pve.sh', 'w') as f:
    f.write(content)
