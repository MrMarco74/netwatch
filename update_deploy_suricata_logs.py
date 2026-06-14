with open('deploy_via_pve.sh', 'r') as f:
    content = f.read()

# Add log permissions
if 'chmod a+rx /var/log/suricata' not in content:
    content = content.replace(
        'ssh ${SSH_OPTS} root@${VM_IP} "suricata-update"',
        'ssh ${SSH_OPTS} root@${VM_IP} "suricata-update"\nssh ${SSH_OPTS} root@${VM_IP} "chmod a+rx /var/log/suricata && touch /var/log/suricata/eve.json && chmod a+r /var/log/suricata/eve.json"'
    )

with open('deploy_via_pve.sh', 'w') as f:
    f.write(content)
