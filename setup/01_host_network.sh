#!/usr/bin/env bash
# Run as root on pve. Adds a dedicated, IP-less Linux bridge (vmbr2) for the
# 2.5G USB NIC connected to the switch's mirror/SPAN port, and sets both the
# physical NIC and the bridge to promiscuous mode so mirrored frames (which
# carry foreign MACs) are not dropped.
#
# Idempotent: safe to re-run.
set -euo pipefail

IFACE="enx6c1ff76157a7"
BRIDGE="vmbr2"
INTERFACES_FILE="/etc/network/interfaces"

if grep -q "^auto ${BRIDGE}\$" "${INTERFACES_FILE}"; then
  echo "→ ${BRIDGE} already configured in ${INTERFACES_FILE}, skipping edit."
else
  echo "→ Backing up ${INTERFACES_FILE} ..."
  cp "${INTERFACES_FILE}" "${INTERFACES_FILE}.bak.$(date +%Y%m%d%H%M%S)"

  echo "→ Appending ${BRIDGE} stanza ..."
  cat >> "${INTERFACES_FILE}" <<EOF

iface ${IFACE} inet manual
	post-up ip link set dev ${IFACE} promisc on

auto ${BRIDGE}
iface ${BRIDGE} inet manual
	bridge-ports ${IFACE}
	bridge-stp off
	bridge-fd 0
	post-up ip link set dev ${BRIDGE} promisc on
EOF
fi

echo "→ Applying with ifreload -a (only touches changed stanzas, vmbr0 untouched) ..."
ifreload -a

echo "→ Verification:"
for dev in vmbr0 vmbr1 "${BRIDGE}" "${IFACE}"; do
  ip -br link show dev "${dev}"
done
ip -d link show "${BRIDGE}" | grep -i promisc || true
bridge link show

echo "✓ Host network ready. ${BRIDGE} carries mirrored traffic from ${IFACE}, no IP assigned."
