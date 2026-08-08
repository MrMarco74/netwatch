# NetWatch — Installations-Anleitung

Passives NetFlow- und IDS-Monitoring fürs Heimnetz. Diese Anleitung deckt eine
generische Debian/Ubuntu-Installation ab (Bare-Metal oder VM) — sie setzt
**keinen** Proxmox-Host voraus. Wer wie ich auf Proxmox VE deployt, findet die
dafür passenden (Proxmox-spezifischen) Skripte in `setup/01_host_network.sh`
und `setup/02_provision_vm.sh`.

---

## Voraussetzungen

| Komponente | Minimum |
|---|---|
| OS | Debian 12+ / Ubuntu 22.04+ |
| Python | 3.10+ |
| RAM | 1 GB (2 GB empfohlen) |
| Disk | 5 GB (bei 30 Tagen Retention, mehr für längere Retention) |
| Netzwerk | Ein NIC am Mirror/SPAN-Port deines Switches |
| Rechte | root (installiert Pakete, legt System-User an, schreibt nach `/etc/systemd/system/`) |

**Wichtig:** NetWatch braucht einen echten Mirror/SPAN-Port am Switch (oder
einen Hub/TAP). Ohne gespiegelten Traffic sieht die NIC nur ihren eigenen,
lokalen Traffic — das ist kein Software-Problem, das lässt sich nicht
wegkonfigurieren.

---

## Architektur (Kurzfassung)

```text
Switch Mirror-Port
   │
   ▼
NIC im Promiscuous-Mode (kein IP, kein Firewall-Regelwerk)
   │
softflowd (NetFlow v9, nur Header) → UDP 127.0.0.1:2055
   │
nfcapd (5-Min-Rotation) → import_flows.py (Timer, alle 5 Min) → SQLite
   │
FastAPI (Port 8080) → WebGUI
```

Details dazu in der [README](README.md).

---

## 1. Mirror-NIC vorbereiten

Egal ob Bare-Metal oder VM: Das Interface, das am Mirror-Port hängt, braucht
**keine IP-Adresse**, muss aber **promiscuous** sein, damit es fremde MACs
nicht verwirft.

```bash
ip link set dev <mirror-interface> promisc on
```

Für Proxmox-Setups mit eigener Bridge übernimmt das
`setup/01_host_network.sh` (legt eine IP-lose, promiscuous Bridge an) und
`setup/02_provision_vm.sh` (klont/sized die VM, hängt die Bridge als zweites
NIC an). Beides ist auf mein Homelab zugeschnitten (feste VMID, feste
Storage-Namen) — als Vorlage gedacht, nicht 1:1 zum Copy-Pasten.

---

## 2. Basis-Stack installieren

`setup/03_install_vm.sh` ist der eigentliche, portable Installer. Er läuft
auf jeder Debian/Ubuntu-Maschine (VM oder Bare-Metal), solange Root-Rechte
vorhanden sind — Proxmox wird dafür nicht gebraucht.

```bash
git clone https://github.com/MrMarco74/netwatch.git
cd netwatch
./setup/03_install_vm.sh
```

Idempotent, also gefahrlos erneut ausführbar. Das Skript installiert und
konfiguriert den **kompletten** Stack aus dem
[Deep-Dive-Blogpost](https://security-geraffel.de) in einem Rutsch:

* **Pakete:** `softflowd`, `nfdump`, `python3-venv`, `python3-pip`, `sqlite3`, `iproute2`
* **System-User:** `netwatch` (kein Login, kein Home-Dir)
* **Verzeichnisse:** `/opt/netwatch` (App), `/var/lib/netwatch` (DB), `/var/cache/nfdump` (Flow-Dateien)
* **Promiscuous-Mode** fürs Mirror-Interface (`vm/network/*.network` + `netwatch-promisc.service`)
* **softflowd** (`softflowd@mirror.service`) und **nfcapd** (`nfdump@default.service`)
* **Python-venv** unter `/opt/netwatch/venv` mit den Dependencies aus `vm/webapp/requirements.txt`
* **`netwatch-importer.timer`** (Flow-Import alle 5 Min) und **`netwatch-web.service`** (FastAPI, Port 8080)
* **`netwatch-fritzpoller.timer`** (optional, WAN-Traffic von der FritzBox — Passwort danach manuell in `/etc/netwatch/fritz.env` eintragen)
* **`netwatch-dns.service`** (passiver DNS-Sniffer / Device-Fingerprinting, läuft als `root`)
* **`netwatch-analytics.timer`** (SNMP-Mapping, CyberPulse-Sync, IP-Kategorisierung, alle 5 Min)
* **`netwatch-threat.timer`**, **`netwatch-tranco.timer`**, **`netwatch-ut1.timer`** (tägliche Threat-Intel-/Whitelist-/Kategorie-Feeds)
* **`netwatch-suricata.service`** (EVE-Alert-Parser — wartet klaglos, falls Suricata selbst noch fehlt, siehe unten)

Details zu jedem einzelnen Feature: Abschnitt 3.

Vor der Anpassung an fremde Umgebungen: Das Skript geht aktuell von der
Interface-Bezeichnung `enx6c1ff76157a7` aus (mein USB-NIC). Wer ein anderes
Mirror-Interface nutzt, ersetzt den Namen in
`setup/03_install_vm.sh`, `vm/network/20-enx6c1ff76157a7.network` und den
`NETWATCH_INTERFACE`-Wert in `vm/systemd/netwatch-dns.service` (siehe unten).

Nach dem Lauf: Web-GUI unter `http://<host>:8080/`.

---

## 3. Feature-Details

`setup/03_install_vm.sh` installiert und aktiviert alles unten Beschriebene
automatisch (Abschnitt 2). Dieser Abschnitt erklärt, was die einzelnen Units
tun, und was bei einem davon noch **manuell** nachzuholen ist.

### 3.1 Suricata-IDS-Alerts

`netwatch-suricata.service` wird installiert und gestartet, parst
`/var/log/suricata/eve.json` per `tail -F` und schreibt Alerts in dieselbe
SQLite-DB wie die Flows. Was der Installer **nicht** mitbringt: Suricata
selbst. Das ist eigene Konfiguration (Interface-Bindung, Regelwerk,
`eve.json`-Output aktivieren) und bewusst nicht Teil von NetWatch:

```bash
apt install suricata
# eve.json-Output + Interface in /etc/suricata/suricata.yaml konfigurieren
systemctl enable --now suricata
```

Bis dahin läuft `netwatch-suricata.service` einfach im Leerlauf (`Restart=always`,
wartet auf die Datei) — kein Absturz, nur ein bisschen Geduld im Journal.

### 3.2 Passiver DNS-Sniffer & Device-Fingerprinting

`netwatch-dns.service` liest DHCP-Vendor-Class, mDNS-Services und
SSDP-Device-Types aus dem Broadcast-Traffic (Stufe 1 der
Device-Klassifizierung, siehe README/Blogpost). Läuft als `root` (braucht
Raw-Socket-Zugriff via `scapy`) auf dem in `NETWATCH_INTERFACE` konfigurierten
Mirror-Interface — bei abweichendem NIC-Namen den Wert im Unit-File
anpassen und `systemctl restart netwatch-dns.service`.

### 3.3 Background-Analytics (SNMP-Mapping, CyberPulse-Sync, IP-Kategorisierung)

`netwatch-analytics.timer` läuft alle 5 Minuten und bündelt drei Jobs (siehe
`vm/importer/analytics.py`): SNMP-Switch-Port-Mapping,
[CyberPulse](https://github.com/MrMarco74)-Sync (OS/Device-Type) und
URL/IP-Kategorisierung. SNMP und CyberPulse sind optional — ohne erreichbaren
Switch bzw. ohne CyberPulse-Instanz laufen die jeweiligen Teil-Jobs einfach
leer, ohne den Rest zu blockieren.

### 3.4 Threat-Intel-, Tranco- & UT1-Feeds

`netwatch-threat.timer`, `netwatch-tranco.timer` und `netwatch-ut1.timer`
laufen täglich (mit randomisiertem Delay, um nicht gleichzeitig loszurennen)
und ziehen sich FireHOL-Blocklisten, das Tranco-Ranking bzw. die
UT1-Kategorien von den jeweiligen Upstream-Quellen.

### 3.5 LLM-Fallback für Device-Type-Vorschläge (Ollama)

Kein systemd-Unit nötig — läuft on-demand über den `/api/devices/suggest-types`-
Endpoint der WebGUI. Braucht einen erreichbaren Ollama-Server (siehe
Konfiguration unten) und wird nur als dritte, letzte Stufe befragt, wenn
Fingerprint- und Regel-basierte Klassifizierung nichts gefunden haben.

---

## 4. Konfiguration

Alles per Environment-Variable, mit sinnvollen Defaults für mein eigenes
Setup — für den Eigenbetrieb überschreiben. Am saubersten via
`EnvironmentFile=` in den jeweiligen systemd-Units oder über
`systemctl edit <unit>`.

| Variable | Default | Wofür |
|---|---|---|
| `NETWATCH_DB` | `/var/lib/netwatch/flows.db` | Pfad zur SQLite-DB |
| `NETWATCH_NFCAPD_DIR` | `/var/cache/nfdump` | nfcapd-Ausgabeverzeichnis |
| `NETWATCH_RETENTION_DAYS` | `30` | Flow-Retention in Tagen |
| `NETWATCH_INTERFACE` | `enx6c1ff76157a7` | Mirror-NIC für den DNS-Sniffer |
| `NETWATCH_GATEWAY_IP` | `192.168.10.1` | Gateway/Router-IP fürs eigene Netz |
| `NETWATCH_SWITCH_IP` | `192.168.10.2` | Switch-IP fürs SNMP-Port-Mapping |
| `NETWATCH_SNMP_COMMUNITY` | `public` | SNMP-Community-String |
| `NETWATCH_FRITZ_HOST` / `_PORT` / `_USER` / `_PASSWORD` | `192.168.10.1` / `49000` / `admin` / *(leer)* | FritzBox-WAN-Poller |
| `NETWATCH_UNIFI_HOST` / `_PORT` / `_SITE` / `_API_KEY` | `192.168.10.49` / `11443` / `default` / *(leer)* | UniFi-Sync |
| `NETWATCH_API_URL` | `http://192.168.10.50:8080/api/devices` | Ziel-API für den UniFi-Sync |
| `CYBERPULSE_URL` / `CYBERPULSE_TOKEN` | `http://192.168.10.48:5000` / `cyberpulse_internal` | CyberPulse-Sync |
| `CLOUDFLARE_RADAR_TOKEN` | *(leer, Feature deaktiviert)* | Cloudflare-Radar-Kategorien für die IP-Kategorisierung |
| `NETWATCH_OLLAMA_URL` / `_MODEL` / `_TOKEN` | `http://worker.lan.example:11435` / `qwen2.5:14b` / *(leer)* | LLM-Fallback für Device-Type-Vorschläge |

**Secrets nie hardcoden.** `NETWATCH_FRITZ_PASSWORD` und
`NETWATCH_UNIFI_API_KEY` gehören in eine `EnvironmentFile` mit engen
Rechten (`chmod 640`, Owner `root:netwatch`), nicht ins Unit-File selbst und
erst recht nicht in den Code. Genau das war der Anlass für den
History-Rewrite kurz vor dem GitHub-Release — siehe Blogpost. ;)

---

## 5. Verifikation

```bash
# 1. Zählt der Import überhaupt Flows?
sqlite3 /var/lib/netwatch/flows.db "SELECT COUNT(*) FROM flows;"

# 2. Läuft der Import-Timer?
systemctl status netwatch-importer.timer

# 3. Web-GUI erreichbar?
curl -s http://localhost:8080/api/stats | head -c 200

# 4. Nach ~5 Minuten: neue nfcapd-Datei vorhanden?
ls /var/cache/nfdump/$(date +%Y/%m/%d)/
```

Vollständige Checkliste (inkl. Host-Bridge-Verifikation für Proxmox-Setups)
in der [README](README.md#verifikation).

---

## Updates

Für mein eigenes Deployment läuft das ausschließlich über LabControl (siehe
[CLAUDE.md](CLAUDE.md)) — für den Eigenbetrieb ohne LabControl reicht:

```bash
git pull
sudo ./setup/03_install_vm.sh   # idempotent, kopiert nur geänderten Code + Units neu
sudo systemctl restart netwatch-web.service netwatch-importer.timer
```

Bei Änderungen an den in Abschnitt 3 manuell installierten Units (Suricata,
DNS-Sniffer, Analytics, Feeds) die jeweiligen `.service`-Dateien erneut nach
`/etc/systemd/system/` kopieren und `daemon-reload` + `restart`.

---

## Troubleshooting

**Keine Flows in der DB:** Mirror-Port am Switch korrekt konfiguriert?
`ip -s link show <mirror-interface>` — steigen die RX-Zähler? Falls nicht,
liegt's am Switch/SPAN-Setup, nicht an NetWatch.

**`softflowd@mirror` startet nicht:** `journalctl -u softflowd@mirror -e` —
meistens fehlende Promiscuous-Mode-Berechtigung oder falscher
Interface-Name in `/etc/softflowd/mirror.conf`.

**DNS-Sniffer läuft, aber keine Fingerprints:** `netwatch-dns.service`
braucht `root` und das *richtige* Mirror-Interface in `NETWATCH_INTERFACE` —
läuft es auf dem Management-Interface statt der Mirror-NIC, sieht es nie
fremden Broadcast-Traffic.

**LLM-Fallback liefert nichts:** `NETWATCH_OLLAMA_URL` erreichbar?
`curl $NETWATCH_OLLAMA_URL/api/tags`. Ist der Server down, bricht das
Feature einfach graceful ab — kein hartes Fail, nur ein bisschen weniger
schlau (Fingerprint- und Regel-Stufe laufen trotzdem normal weiter).

---

Fragen, Bugs, PRs: [github.com/MrMarco74/netwatch](https://github.com/MrMarco74/netwatch/issues).
Hobby-Projekt, keine SLA, but I read every issue. ;)
