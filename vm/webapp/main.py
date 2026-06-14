import json
import os
import sqlite3

import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.requests import Request

import db
import capture

app = FastAPI(title="Network Watcher")
templates = Jinja2Templates(directory="templates")
app.mount("/static", StaticFiles(directory="static"), name="static")

OLLAMA_URL = os.environ.get("NETWATCH_OLLAMA_URL", "http://worker.lan.example:11435")
OLLAMA_MODEL = os.environ.get("NETWATCH_OLLAMA_MODEL", "qwen2.5:14b")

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


@app.get("/docs", response_class=HTMLResponse)
def docs(request: Request):
    return templates.TemplateResponse(request, "docs.html", {})


@app.get("/clients", response_class=HTMLResponse)
def clients_view(request: Request):
    return templates.TemplateResponse(request, "clients.html", {})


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
def api_flows(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d|custom)$"), limit: int = 100, device: str = None, start: int = None, end: int = None):
    return {"flows": db.top_flows(range, min(limit, 1000), device, start=start, end=end)}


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
    for f in summary["top_flows"]:
        # Skip explicitly known good targets so AI doesn't process them at all
        if f.get("dst_known_good", 0) == 1 or f.get("src_known_good", 0) == 1:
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
    summary = db.analysis_summary(range, start=start, end=end)
    if summary["totals"]["flow_count"] == 0:
        return {"model": OLLAMA_MODEL, "summary": "Keine Flows in diesem Zeitraum.", "findings": []}

    user_prompt = (
        "Hier sind die Verkehrsdaten:\n\n" + format_summary_as_text(summary)
    )

    try:
        async with httpx.AsyncClient(timeout=180) as client:
            resp = await client.post(
                f"{OLLAMA_URL}/api/chat",
                json={
                    "model": OLLAMA_MODEL,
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
        "model": OLLAMA_MODEL,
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

@app.get("/captures", response_class=HTMLResponse)
def page_captures(request: Request):
    return templates.TemplateResponse(request, "captures.html", {})

@app.get("/alerts", response_class=HTMLResponse)
def page_alerts(request: Request):
    return templates.TemplateResponse(request, "alerts.html", {})

@app.get("/services", response_class=HTMLResponse)
def page_services(request: Request):
    return templates.TemplateResponse(request, "services.html", {})

@app.get("/api/alerts")
def api_alerts(limit: int = 100):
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
def api_export_threat_hits(range: str = Query("24h", pattern="^(5m|1h|24h|7d|30d|custom)$"), limit: int = 200, start: int = None, end: int = None):
    """Read-only export of flows to/from IPs flagged by threat intel feeds (FireHOL etc.)."""
    return {"threat_hits": db.threat_hits(range, min(limit, 1000), start=start, end=end)}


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
