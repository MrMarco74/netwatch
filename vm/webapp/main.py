import json
import os
import sqlite3
import subprocess
import shlex

import httpx
from fastapi import FastAPI, HTTPException, Query, Body
from pydantic import BaseModel
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.requests import Request

import db
import capture
import categorize

app = FastAPI(title="Network Watcher", docs_url="/api/docs", redoc_url="/api/redoc")
templates = Jinja2Templates(directory="templates")
app.mount("/static", StaticFiles(directory="static"), name="static")

OLLAMA_URL_DEFAULT = os.environ.get("NETWATCH_OLLAMA_URL", "http://worker.lan.example:11435")
OLLAMA_MODEL_DEFAULT = os.environ.get("NETWATCH_OLLAMA_MODEL", "qwen2.5:14b")
OLLAMA_TOKEN_DEFAULT = os.environ.get("NETWATCH_OLLAMA_TOKEN", "")


def get_ollama_config() -> dict:
    """Saved settings (via /settings page) win over the env-var defaults --
    same fallback relationship as every other env-configured constant here,
    just made runtime-editable instead of requiring a redeploy."""
    return {
        "ollama_url": db.get_setting("ollama_url", OLLAMA_URL_DEFAULT),
        "ollama_token": db.get_setting("ollama_token", OLLAMA_TOKEN_DEFAULT),
        "ollama_model": db.get_setting("ollama_model", OLLAMA_MODEL_DEFAULT),
        "curated_models": json.loads(db.get_setting("curated_models", "[]") or "[]"),
    }


def _ollama_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"} if token else {}

ANALYSIS_SYSTEM_PROMPT = """\
Du bist ein Security-Analyst und untersuchst NetFlow-Metadaten (Quelle/Ziel-IP \
und -Port, Protokoll, Datenvolumen, Paketzahl) aus einem privaten Heimnetz. \
Du erhältst eine JSON-Zusammenfassung des Traffics eines Zeitfensters \
("intern" = RFC1918/private Adresse, "extern" = öffentliches Internet).

Suche gezielt nach Auffälligkeiten, z.B.:
- Ungewöhnliche oder unbekannte Ports / Dienste
- Verbindungen von internen Geräten zu vielen verschiedenen externen Zielen \
  (mögliches Scanning, C2-Beaconing, Datenexfiltration)
- Auffällig hohe Datenvolumen zu externen Zielen
- Ports, die typischerweise für Malware/Backdoors genutzt werden
- Interne Geräte, die untypischerweise als Server agieren (viele eingehende \
  Verbindungen)

WICHTIG: Verbindungen zu Zielen, die mit [VERIFIED KNOWN-GOOD] markiert sind, \
sind als harmlos einzustufen und explizit erwünscht. Ignoriere diese bei der \
Anomalie-Suche vollständig!

Antworte AUSSCHLIESSLICH mit einem JSON-Objekt exakt dieser Form:
{"summary": "Kurze Gesamteinschätzung auf Deutsch, 1-2 Sätze",
 "findings": [{"title": "Kurzer Titel", "severity": "low|medium|high", "description": "Begründung auf Deutsch"}]}

Wenn nichts auffällig ist, gib findings als leere Liste [] zurück und \
erkläre das in summary. Erfinde keine Hosts oder Werte, die nicht in den \
Daten enthalten sind.
"""


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    # Starlette >=1.0 requires `request` as the first positional argument.
    return templates.TemplateResponse(request, "index.html", {})


@app.get("/topology", response_class=HTMLResponse)
def topology(request: Request):
    return templates.TemplateResponse(request, "topology.html", {})


@app.get("/targets", response_class=HTMLResponse)
def targets_view(request: Request):
    return templates.TemplateResponse(request, "targets.html", {})

@app.get("/client", response_class=HTMLResponse)
def client_view(request: Request):
    return templates.TemplateResponse(request, "client.html", {})

@app.get("/trends", response_class=HTMLResponse)
def trends_view(request: Request):
    return templates.TemplateResponse(request, "trends.html", {})

@app.get("/map", response_class=HTMLResponse)
def map_view(request: Request):
    return templates.TemplateResponse(request, "map.html", {})



@app.get("/internal", response_class=HTMLResponse)
def internal_view(request: Request):
    return templates.TemplateResponse(request, "internal.html", {})

@app.get("/analysis", response_class=HTMLResponse)
def analysis_view(request: Request):
    return templates.TemplateResponse(request, "analysis.html", {})


@app.get("/docs", response_class=HTMLResponse)
def docs(request: Request):
    return templates.TemplateResponse(request, "docs.html", {})


@app.get("/clients", response_class=HTMLResponse)
def clients_view(request: Request):
    return templates.TemplateResponse(request, "clients.html", {})


@app.get("/settings", response_class=HTMLResponse)
def settings_view(request: Request):
    return templates.TemplateResponse(request, "settings.html", {})


@app.get("/api/graph")
def api_graph(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    return db.graph_data(range, start=start, end=end)


@app.get("/api/graph-internal")
def api_graph_internal(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    return db.internal_graph_data(range, start=start, end=end)


@app.get("/api/topology")
def api_topology(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    return db.topology_data(range, start=start, end=end)


@app.get("/api/flows")
def api_flows(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), limit: int = 100000, device: str = None, start: int = None, end: int = None):
    return {"flows": db.top_flows(range, limit, device, start=start, end=end)}


@app.get("/api/ports")
def api_ports(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    return db.port_stats(range, start=start, end=end)


@app.get("/api/protocols")
def api_protocols(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), device: str = None, start: int = None, end: int = None):
    return {"protocols": db.protocol_breakdown(range, start=start, end=end)}


@app.get("/api/timeseries")
def api_timeseries(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), device: str = "all", start: int = None, end: int = None):
    return db.traffic_timeseries(range, None if device == "all" else device, start=start, end=end)


@app.get("/api/devices")
def api_devices():
    return {"devices": db.device_list()}


@app.get("/api/internet-talkers")
def api_internet_talkers(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), device: str = None, start: int = None, end: int = None):
    return {"talkers": db.internet_talkers(range, device=device, start=start, end=end)}


@app.get("/api/wan-traffic")
def api_wan_traffic(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    return db.wan_traffic(range, start=start, end=end)


@app.get("/api/targets")
def api_targets(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    return {"targets": db.external_targets(range, start=start, end=end)}


from pydantic import BaseModel
class KnownGoodUpdate(BaseModel):
    is_known_good: int

@app.post("/api/targets/{ip}/known-good")
def api_targets_known_good(ip: str, data: KnownGoodUpdate):
    db.set_known_good(ip, data.is_known_good)
    return {"status": "ok"}


@app.get("/api/categories")
def api_categories():
    return {"categories": db.list_categories()}


class CategoryCreate(BaseModel):
    name: str
    color: str = "#64748b"

@app.post("/api/categories")
def api_create_category(data: CategoryCreate):
    name = data.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Name darf nicht leer sein")
    try:
        return db.create_category(name, data.color)
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Kategorie existiert bereits")


@app.delete("/api/categories/{category_id}")
def api_delete_category(category_id: int):
    db.delete_category(category_id)
    return {"status": "ok"}


class DeviceCategoryUpdate(BaseModel):
    category_id: int | None = None

@app.post("/api/devices/{ip}/category")
def api_set_device_category(ip: str, data: DeviceCategoryUpdate):
    db.set_device_category(ip, data.category_id)
    return {"status": "ok"}


@app.get("/api/url-categories")
def api_url_categories():
    return db.list_url_categories()


class UrlCategoryUpdate(BaseModel):
    category_id: int | None = None


@app.post("/api/devices/{ip}/url-category")
def api_set_url_category(ip: str, body: UrlCategoryUpdate):
    db.set_url_category(ip, body.category_id)
    return {"ok": True}


@app.get("/api/devices/{ip}")
def api_device_detail(ip: str):
    detail = db.ip_detail(ip)
    if detail is None:
        raise HTTPException(status_code=404, detail="Unknown IP")
    return detail


@app.get("/api/sources")
def api_sources():
    return db.sources_status()


@app.get("/sources", response_class=HTMLResponse)
def sources_page(request: Request):
    return templates.TemplateResponse(request, "sources.html", {})


class DeviceMetadataUpdate(BaseModel):
    os_name: str | None = None
    device_type: str | None = None

@app.post("/api/devices/{ip}/metadata")
def api_set_device_metadata(ip: str, data: DeviceMetadataUpdate):
    db.set_device_metadata(ip, data.os_name, data.device_type)
    return {"status": "ok"}


DEVICE_TYPE_SUGGEST_BATCH_LIMIT = 50


def _mac_for_device(device: dict) -> str | None:
    """device_list() groups by MAC but doesn't surface it in the returned
    dict -- look it up the same way db._ip_metadata does, via
    ip_mac_mapping, for just this one IP."""
    conn = db.get_conn()
    try:
        row = conn.execute(
            "SELECT mac FROM ip_mac_mapping WHERE ip = ?", (device["ip"],)
        ).fetchone()
        return row["mac"] if row else None
    except sqlite3.OperationalError:
        # ip_mac_mapping is created lazily by dns_sniffer.py -- on a fresh
        # DB it may not exist yet. Degrade gracefully like db.device_list()
        # does for the same query: no known MAC just means the OUI-vendor
        # rule is skipped and classification falls through to hostname-only
        # rules / LLM fallback.
        return None
    finally:
        conn.close()


@app.post("/api/devices/suggest-types")
async def api_suggest_device_types():
    ollama_config = get_ollama_config()
    devices = db.device_list()
    candidates = [d for d in devices if not d.get("device_type")]
    # device_list() sorts by first_seen desc for its other callers -- for
    # this batch we want the most-recently-*active* devices first (spec
    # wording: "most-recently-seen"), so re-sort just this filtered list
    # rather than changing device_list()'s overall order.
    candidates.sort(key=lambda d: d["last_seen"], reverse=True)

    batch = candidates[:DEVICE_TYPE_SUGGEST_BATCH_LIMIT]
    remaining = max(0, len(candidates) - len(batch))

    suggested = 0
    skipped = 0
    for device in batch:
        mac = _mac_for_device(device)
        fingerprint = db.get_device_fingerprint(mac)
        device_type, source = await categorize.suggest_device_type(
            mac, device.get("hostname"), ollama_config, fingerprint
        )
        if device_type:
            db.set_device_type_suggestion(device["ip"], device_type, source)
            suggested += 1
        else:
            skipped += 1

    return {"suggested": suggested, "skipped": skipped, "remaining": remaining}


@app.get("/api/stats")
def api_stats():
    return db.stats()


def human_bytes(n: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    f = float(n)
    i = 0
    while f >= 1024 and i < len(units) - 1:
        f /= 1024
        i += 1
    return f"{f:.1f} {units[i]}"


def format_summary_as_text(summary: dict) -> str:
    """Plain-text rendering of the traffic summary. Avoids passing raw JSON
    to the LLM, which otherwise tends to mirror JSON back as its answer."""
    t = summary["totals"]
    lines = [
        f"Zeitraum: {summary['range']}",
        f"Gesamt: {t['flow_count']} Flows, {human_bytes(t['bytes'])}, "
        f"{t['packets']} Pakete, {t['unique_src']} Quell-Hosts, {t['unique_dst']} Ziel-Hosts",
        "",
        "Top-Verbindungen nach Datenvolumen:",
    ]
    
    rules = db.get_known_good_rules()
    
    for f in summary["top_flows"]:
        # Skip explicitly known good targets so AI doesn't process them at all
        is_good = f.get("dst_known_good", 0) == 1 or f.get("src_known_good", 0) == 1
        if not is_good:
            for r in rules:
                if not r["is_active"]: continue
                if r["source_ip"] and r["source_ip"] != f.get("src_ip"): continue
                if r["dest_ip"] and r["dest_ip"] != f.get("dst_ip"): continue
                if r["dest_port"] and r["dest_port"] != f.get("dst_port"): continue
                if r["service"] and r["service"] != f.get("service"): continue
                # Matches rule
                is_good = True
                break
                
        if is_good:
            continue
            
        service = f" ({f['service']})" if f["service"] else ""
        lines.append(
            f"- {f['src']} [{f['src_scope']}] -> {f['dst']} [{f['dst_scope']}] "
            f"{f['proto']}/{f['dst_port']}{service}: "
            f"{human_bytes(f['bytes'])}, {f['packets']} Pakete, {f['flow_count']} Flows"
        )

    lines.append("")
    lines.append("Top Ziel-Ports (Empfangen):")
    for p in summary["top_dst_ports"]:
        service = f" ({p['service']})" if p["service"] else ""
        lines.append(f"- {p['proto']}/{p['port']}{service}: {human_bytes(p['bytes'])}, {p['flow_count']} Flows")

    lines.append("")
    lines.append("Top Quell-Ports (Senden):")
    for p in summary["top_src_ports"]:
        service = f" ({p['service']})" if p["service"] else ""
        lines.append(f"- {p['proto']}/{p['port']}{service}: {human_bytes(p['bytes'])}, {p['flow_count']} Flows")

    return "\n".join(lines)


@app.post("/api/analyze")
async def api_analyze(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    cfg = get_ollama_config()
    summary = db.analysis_summary(range, start=start, end=end)
    if summary["totals"]["flow_count"] == 0:
        return {"model": cfg["ollama_model"], "summary": "Keine Flows in diesem Zeitraum.", "findings": []}

    user_prompt = (
        "Hier sind die Verkehrsdaten:\n\n" + format_summary_as_text(summary)
    )

    try:
        async with httpx.AsyncClient(timeout=180) as client:
            resp = await client.post(
                f"{cfg['ollama_url']}/api/chat",
                headers=_ollama_headers(cfg["ollama_token"]),
                json={
                    "model": cfg["ollama_model"],
                    "format": "json",
                    "messages": [
                        {"role": "system", "content": ANALYSIS_SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                    "stream": False,
                },
            )
            resp.raise_for_status()
            data = resp.json()
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Ollama-Proxy nicht erreichbar: {exc}")

    try:
        result = json.loads(data["message"]["content"])
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=f"Unerwartete Antwort vom Modell: {exc}")

    findings = result.get("findings") or []
    return {
        "model": cfg["ollama_model"],
        "summary": result.get("summary", ""),
        "findings": [
            {
                "title": f.get("title", ""),
                "severity": f.get("severity", "low"),
                "description": f.get("description", ""),
            }
            for f in findings
        ],
    }

@app.get("/api/internal-peers")
def api_internal_peers(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), device: str = None, start: int = None, end: int = None):
    if not device: return {"peers": []}
    return {"peers": db.internal_peers(range, device, start=start, end=end)}

@app.get("/api/geo-traffic")
def api_geo_traffic(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    return {"countries": db.geo_traffic(range, start=start, end=end)}

@app.get("/api/trends/daily")
def api_trends_daily(range: str = Query("30d", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    return {"daily": db.trends_daily(range, start=start, end=end)}

@app.get("/api/trends/hourly")
def api_trends_hourly(range: str = Query("7d", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    return {"hourly": db.trends_hourly(range, start=start, end=end)}

@app.get("/api/trends/devices")
def api_trends_devices(range: str = Query("30d", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    return {"devices": db.trends_top_devices(range, start=start, end=end)}

@app.get("/country", response_class=HTMLResponse)
def country_view(request: Request):
    return templates.TemplateResponse(request, "country.html", {})

@app.get("/api/country-stats")
def api_country_stats(code: str, range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    return db.country_stats(code, range, start=start, end=end)

@app.get("/api/country-flows")
def api_country_flows(code: str, range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):
    return db.country_flows(code, range, start=start, end=end)


@app.post("/api/capture/start")
def api_capture_start(target: str, is_country: bool = False, duration: int = 30):
    if duration != 0: duration = min(max(duration, 5), 120)
    job_id = capture.start_capture(target, is_country, duration)
    return {"job_id": job_id}

@app.get("/api/capture/status/{job_id}")
def api_capture_status(job_id: str):
    res = capture.get_status(job_id)
    if res.get("status") == "not_found":
        raise HTTPException(status_code=404, detail="Job not found")
    return res

@app.get("/api/capture/view/{job_id}")
def api_capture_view(job_id: str):
    res = capture.get_status(job_id)
    if res.get("status") != "done":
        raise HTTPException(status_code=400, detail="Capture not ready")
    packets = capture.get_preview(job_id, max_packets=200)
    return {"packets": packets}

@app.get("/api/capture/download/{job_id}")
def api_capture_download(job_id: str):
    file_path = capture.get_file_path(job_id)
    if not file_path:
        raise HTTPException(status_code=404, detail="File not found or not ready")
    return FileResponse(file_path, media_type="application/vnd.tcpdump.pcap", filename=f"capture_{job_id}.pcap")

@app.get("/api/capture/list")
def api_capture_list():
    return {"jobs": capture.list_captures()}

@app.post("/api/capture/stop/{job_id}")
def api_capture_stop(job_id: str):
    capture.stop_capture(job_id)
    return {"status": "stopped"}

@app.delete("/api/capture/{job_id}")
def api_capture_delete(job_id: str):
    capture.delete_capture(job_id)
    return {"status": "deleted"}

@app.get("/api/tools/ping")
def api_tools_ping(ip: str):
    cmd = ["ping", "-c", "3", "-W", "1", ip]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return {"output": res.stdout, "status": res.returncode == 0}
    except Exception as e:
        return {"output": str(e), "status": False}

@app.get("/api/tools/nmap")
def api_tools_nmap(ip: str):
    cmd = ["nmap", "-F", "-sV", "-T4", ip]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return {"output": res.stdout, "status": res.returncode == 0}
    except Exception as e:
        return {"output": str(e), "status": False}

@app.post("/api/tools/wol")
def api_tools_wol(mac: str):
    cmd = ["wakeonlan", mac]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return {"output": res.stdout, "status": res.returncode == 0}
    except Exception as e:
        return {"output": str(e), "status": False}

@app.get("/api/tools/mac")
def api_tools_mac(ip: str):
    cmd = ["ip", "neighbor", "show", ip]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        parts = res.stdout.strip().split()
        if "lladdr" in parts:
            idx = parts.index("lladdr")
            return {"mac": parts[idx+1], "status": True}
        return {"mac": None, "status": False, "output": res.stdout}
    except Exception as e:
        return {"mac": None, "status": False, "error": str(e)}

@app.get("/captures", response_class=HTMLResponse)
def page_captures(request: Request):
    return templates.TemplateResponse(request, "captures.html", {})

@app.get("/alerts", response_class=HTMLResponse)
def page_alerts(request: Request):
    return templates.TemplateResponse(request, "alerts.html", {})

@app.get("/services", response_class=HTMLResponse)
def page_services(request: Request):
    return templates.TemplateResponse(request, "services.html", {})

@app.get("/rules", response_class=HTMLResponse)
def page_rules(request: Request):
    return templates.TemplateResponse(request, "rules.html", {"active": "rules"})


@app.get("/api/alerts/aggregate")
def api_alerts_aggregate(hours: int = 24, bucket_minutes: int = 15):
    return db.alerts_aggregated(hours, bucket_minutes)

@app.get("/api/alerts")
def api_alerts(limit: int = 100000):
    conn = db.get_conn()
    rows = conn.execute("SELECT id, timestamp, severity, source, target, description, detail FROM security_alerts ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    
    alerts = []
    for r in rows:
        alerts.append({
            "id": r[0],
            "timestamp": r[1],
            "severity": r[2],
            "source": r[3],
            "target": r[4],
            "description": r[5],
            "detail": r[6]
        })
    return alerts

@app.get("/api/export/threat_hits")
def api_export_threat_hits(range: str = Query("24h", pattern="^(5m|1h|24h|7d|30d|custom)$"), limit: int = 100000, start: int = None, end: int = None):
    """Read-only export of flows to/from IPs flagged by threat intel feeds (FireHOL etc.)."""
    return {"threat_hits": db.threat_hits(range, limit, start=start, end=end)}


@app.get("/api/services")
def api_services():
    conn = db.get_conn()
    rows = conn.execute("SELECT ip, port, proto, first_seen, last_seen, confidence FROM discovered_services ORDER BY confidence DESC, last_seen DESC LIMIT 500").fetchall()
    conn.close()

    services = []
    for r in rows:
        services.append({
            "ip": r[0],
            "port": r[1],
            "proto": r[2],
            "first_seen": r[3],
            "last_seen": r[4],
            "confidence": r[5],
            "port_name": db.port_label(r[1])
        })
    return services


class RuleCreate(BaseModel):
    source_ip: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    service: str | None = None
    time_schedule: str | None = None

@app.get("/api/rules")
def get_rules():
    return db.get_known_good_rules()

@app.post("/api/rules")
def add_rule(rule: RuleCreate):
    rule_id = db.add_known_good_rule(rule.source_ip, rule.dest_ip, rule.dest_port, rule.service, rule.time_schedule)
    return {"id": rule_id, "status": "added"}

@app.delete("/api/rules/{rule_id}")
def delete_rule(rule_id: int):
    success = db.delete_known_good_rule(rule_id)
    return {"status": "deleted" if success else "not_found"}

@app.post("/api/rules/{rule_id}/toggle")
def toggle_rule(rule_id: int, is_active: int = Query(..., ge=0, le=1)):
    success = db.toggle_known_good_rule(rule_id, is_active)
    return {"status": "updated" if success else "not_found"}


class OllamaSettings(BaseModel):
    ollama_url: str
    ollama_token: str | None = None
    ollama_model: str | None = None
    curated_models: list[str] | None = None


class OllamaTestRequest(BaseModel):
    ollama_url: str
    ollama_token: str | None = None


async def _fetch_ollama_models(url: str, token: str | None) -> list[str]:
    """GET {url}/api/tags -- the native-Ollama model catalog endpoint that
    llmproxy also implements (merged across its upstreams), so this works
    against either a bare Ollama instance or llmproxy in front of it."""
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(f"{url.rstrip('/')}/api/tags", headers=_ollama_headers(token or ""))
        resp.raise_for_status()
        data = resp.json()
    return sorted(m["name"] for m in data.get("models", []))


@app.get("/api/settings")
def api_get_settings():
    return get_ollama_config()


@app.post("/api/settings")
def api_save_settings(settings: OllamaSettings):
    db.set_setting("ollama_url", settings.ollama_url)
    db.set_setting("ollama_token", settings.ollama_token or "")
    if settings.ollama_model:
        db.set_setting("ollama_model", settings.ollama_model)
    if settings.curated_models is not None:
        db.set_setting("curated_models", json.dumps(settings.curated_models))
    return {"status": "saved"}


@app.get("/api/settings/models")
async def api_settings_models(url: str | None = None, token: str | None = None):
    """Model catalog for the settings page's curation list. Reads url/token
    from query params (so the "Modelle laden" button can preview against
    whatever's currently typed in the form, unsaved) and falls back to the
    saved settings if omitted."""
    cfg = get_ollama_config()
    effective_url = url or cfg["ollama_url"]
    effective_token = token if token is not None else cfg["ollama_token"]
    try:
        models = await _fetch_ollama_models(effective_url, effective_token)
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Ollama-Proxy nicht erreichbar: {exc}")
    return {"models": models}


@app.post("/api/settings/test")
async def api_settings_test(req: OllamaTestRequest):
    try:
        models = await _fetch_ollama_models(req.ollama_url, req.ollama_token)
    except httpx.HTTPError as exc:
        return {"status": "error", "detail": str(exc)}
    return {"status": "ok", "model_count": len(models)}
