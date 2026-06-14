#!/usr/bin/env bash
# Run as root on pve. Clones VM 107 "netwatch" from the debian-13 cloud-init
# template (9000), sizes it conservatively (host has ~31GB RAM, ~25GB already
# in use by other VMs), and attaches the mirror bridge (vmbr2) as a second,
# IP-less, firewall-disabled NIC.
#
# Idempotent: skips steps whose target already exists.
set -euo pipefail

VMID=107
TEMPLATE_ID=9000
NAME="netwatch"
STORAGE="ssd-data"
NET0_MAC="BC:24:11:07:00:01"
SNIPPET_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/netwatch-userdata.yaml"
SNIPPET_DST="/var/lib/vz/snippets/netwatch-userdata.yaml"

if qm status "${VMID}" &>/dev/null; then
  echo "→ VM ${VMID} already exists, skipping clone/sizing."
else
  echo "→ Cloning template ${TEMPLATE_ID} -> VM ${VMID} (${NAME}) on ${STORAGE} ..."
  qm clone "${TEMPLATE_ID}" "${VMID}" --name "${NAME}" --full true --storage "${STORAGE}"

  echo "→ Sizing: 2 cores, 2048MB (balloon down to 1024MB) ..."
  qm set "${VMID}" --cores 2 --memory 2048 --balloon 1024

  echo "→ Resizing scsi0 by +10G (10G template -> 20G) ..."
  qm resize "${VMID}" scsi0 +10G

  echo "→ Setting net0 (management/WebGUI, vmbr0, fixed MAC for DHCP reservation) ..."
  qm set "${VMID}" --net0 "virtio=${NET0_MAC},bridge=vmbr0,firewall=1"

  echo "→ Adding net1 (mirror capture, vmbr2, no firewall) ..."
  qm set "${VMID}" --net1 "virtio,bridge=vmbr2,firewall=0"
fi

echo "→ Installing cloud-init snippet ..."
cp "${SNIPPET_SRC}" "${SNIPPET_DST}"
qm set "${VMID}" --cicustom "user=local:snippets/netwatch-userdata.yaml"

if [[ "$(qm status "${VMID}")" == "status: stopped" ]]; then
  echo "→ Starting VM ${VMID} ..."
  qm start "${VMID}"
  echo "→ Waiting for guest agent / DHCP lease ..."
  for i in $(seq 1 30); do
    sleep 2
    if qm guest cmd "${VMID}" network-get-interfaces &>/dev/null; then
      break
    fi
  done
fi

echo "→ Network interfaces reported by guest agent:"
qm guest cmd "${VMID}" network-get-interfaces 2>/dev/null \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); [print(i["name"], a.get("ip-address")) for i in d for a in i.get("ip-addresses",[]) if a.get("ip-address-type")=="ipv4"]' \
  || echo "  (guest agent not ready yet — retry: qm guest cmd ${VMID} network-get-interfaces)"

echo "✓ VM ${VMID} (${NAME}) provisioned. net0=vmbr0 (MAC ${NET0_MAC}, DHCP), net1=vmbr2 (mirror, no IP)."
