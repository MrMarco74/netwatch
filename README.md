# network_watcher

Passives Flow-Monitoring fürs Heimnetz: erfasst nur Metadaten (Quelle/Ziel-IP+Port,
Zeitpunkt, Datenmenge) über den Mirror/SPAN-Port des Switches — **kein Full-Capture**.
Ziel: Überblick gewinnen, was im Netz läuft, als Vorstufe vor SNORT.

## Architektur

```
Switch Mirror-Port
   │ (2.5G USB NIC, enx6c1ff76157a7)
   ▼
pve: vmbr2 (IP-los, promisc) ──▶ VM 107 "netwatch" (eth1, promisc)
                                     │
                                softflowd (NetFlow v9, nur Header)
                                     │ UDP 127.0.0.1:2055
                                     ▼
                                  nfcapd (5-Min-Rotation, /var/cache/nfdump)
                                     │
                              import_flows.py (alle 5 Min, systemd timer)
                                     ▼
                              SQLite (/var/lib/netwatch/flows.db, 30 Tage Retention)
                                     │
                              FastAPI (netwatch-web.service, Port 8080)
                                     ▼
                              WebGUI: cytoscape.js Netzwerk-Graph + Flow-Tabelle
```

## VM 107 "netwatch"

- net0 = vmbr0, MAC `BC:24:11:07:00:01` (DHCP-Reservierung in FritzBox eingerichtet)
- net1 = vmbr2 (Mirror-Traffic, kein Firewall, kein IP)
- 2 Cores, 2GB RAM (Balloon auf 1GB), 20GB Disk auf `ssd-data`

## Deployment-Reihenfolge

1. **Host-Netzwerk** (auf pve als root):
   ```bash
   ./setup/01_host_network.sh
   ```
   Legt vmbr2 (IP-los, promisc) für `enx6c1ff76157a7` an, via `ifreload -a`.

2. **VM provisionieren** (auf pve als root):
   ```bash
   ./setup/02_provision_vm.sh
   ```
   Klont VM 107 aus Template 9000, sized sie, hängt vmbr2 als net1 an, startet sie.

3. **Software-Stack installieren** (Repo auf die VM kopieren, dann dort ausführen):
   ```bash
   rsync -av --exclude .git ./ root@<netwatch-ip>:/root/network_watcher/
   ssh root@<netwatch-ip> /root/network_watcher/setup/03_install_vm.sh
   ```
   Installiert softflowd, nfcapd, Python-Importer (Timer alle 5 Min) und die
   FastAPI-WebGUI (Port 8080) als systemd-Services.

4. **Routine-Updates** (Webapp/Importer-Code): laufen ausschließlich über
   LabControl — commit → push → das `netwatch.yml`-Playbook via LabControl
   ausführen (`lifecycle_action=update`, per `mcp__labcontrol__run_playbook`
   oder im LabControl-Web-UI). Siehe [`CLAUDE.md`](./CLAUDE.md). Die
   früheren `deploy.sh`/`deploy_via_pve.sh`-Skripte, die direkt per
   `rsync`/`ssh` auf die VM geschrieben haben, wurden entfernt.

## Verifikation

Siehe Plan-Dokument / Abschnitt E für die vollständige Checkliste:

1. `ip -s link show enx6c1ff76157a7` auf pve — RX-Counter steigen?
2. `bridge -s fdb show br vmbr2` auf pve — gelernte LAN-MACs sichtbar?
3. In der VM: `ip -s link show eth1`, kurz `tcpdump -i eth1 -c 10 -nn` (nur diagnostisch)
4. `systemctl status softflowd@mirror`, `ss -ulnp | grep 2055`
5. `/var/cache/nfdump/$(date +%Y/%m/%d)/nfcapd.*` nach ~5 Min vorhanden,
   `nfdump -r <file> -o csv -q | head -5` zeigt LAN-IPs
6. `sqlite3 /var/lib/netwatch/flows.db "SELECT COUNT(*) FROM flows;"`
7. `http://<netwatch-ip>:8080/` — Graph + Flow-Tabelle
8. End-to-End: bekannten Traffic erzeugen, nach 5 Min in `/api/flows` prüfen
9. Retention: nach 30 Tagen werden alte Flows + nfcapd-Dateien automatisch gelöscht

## Konfiguration

- Retention: `NETWATCH_RETENTION_DAYS` (Default 30) in `netwatch-importer.service`
- DB-Pfad: `NETWATCH_DB` (Default `/var/lib/netwatch/flows.db`)
- nfcapd-Verzeichnis: `NETWATCH_NFCAPD_DIR` (Default `/var/cache/nfdump`)
