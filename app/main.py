"""FastAPI server and real-time NOC web interface for NetPulse Sentinel."""

import sqlite3
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from app.scanner import DEFAULT_DB, add_target, init_db, list_targets, run_sweep_and_persist

app = FastAPI(title="NetPulse Sentinel NOC", version="1.0.0")


class TargetInput(BaseModel):
    host: str = Field(..., min_length=3, max_length=253)
    port: int = Field(default=443, ge=1, le=65535)


@app.get("/api/health")
def health():
    init_db()
    return {"status": "ok", "service": "netpulse-sentinel"}


@app.get("/api/targets")
def api_list_targets():
    return {"targets": list_targets()}


@app.post("/api/targets")
def api_add_target(payload: TargetInput):
    if " " in payload.host.strip():
        raise HTTPException(status_code=400, detail="Invalid hostname")
    return add_target(payload.host, payload.port)


@app.post("/api/scan")
async def api_run_scan():
    return await run_sweep_and_persist()


@app.get("/api/history")
def api_history(limit: int = 30):
    init_db()
    with sqlite3.connect(DEFAULT_DB) as conn:
        rows = conn.execute(
            "SELECT host, port, tcp_status, latency_ms, tls_status, ssl_days_left, http_code, checked_at FROM checks_history ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 200)),),
        ).fetchall()
    return [
        {
            "host": r[0],
            "port": r[1],
            "tcp_status": r[2],
            "latency_ms": r[3],
            "tls_status": r[4],
            "ssl_days_left": r[5],
            "http_code": r[6],
            "checked_at": r[7],
        }
        for r in rows
    ]


NOC_HTML = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>NetPulse Sentinel · NOC</title>
<style>
  body { background:#070b12; color:#e2e8f0; font-family:system-ui,sans-serif; margin:0; padding:20px; }
  .top { display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #1e293b; padding-bottom:12px; margin-bottom:18px; }
  .kpis { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:16px; }
  .card { background:#0f172a; border:1px solid #1e293b; border-radius:10px; padding:15px; margin-bottom:14px; }
  .kpi strong { display:block; font-size:1.4rem; font-family:monospace; margin-top:4px; }
  .controls { display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
  input { background:#1e293b; color:#fff; border:1px solid #334155; padding:8px 10px; border-radius:6px; font-family:monospace; }
  button { background:#0ea5e9; color:#070b12; border:none; padding:9px 14px; font-weight:700; border-radius:6px; cursor:pointer; }
  .btn-scan { background:#10b981; }
  table { width:100%; border-collapse:collapse; font-family:monospace; font-size:0.84rem; }
  th, td { padding:9px 10px; border-bottom:1px solid #1e293b; text-align:left; }
  th { color:#94a3b8; }
  .ok { color:#10b981; font-weight:700; }
  .warn { color:#f59e0b; font-weight:700; }
  .err { color:#ef4444; font-weight:700; }
  canvas { width:100%; background:#090f1d; border-radius:8px; }
</style>
</head>
<body>
<div class="top">
  <h2>NETPULSE SENTINEL · Centro de Operaciones de Red (NOC)</h2>
  <a href="/docs" style="color:#38bdf8;">Swagger OpenAPI</a>
</div>
<div class="kpis">
  <div class="card kpi">Nodos Online<strong id="k-on" class="ok">0</strong></div>
  <div class="card kpi">Degradados / Caídos<strong id="k-down">0</strong></div>
  <div class="card kpi">Latencia Media TCP<strong id="k-lat">0 ms</strong></div>
  <div class="card kpi">Alertas SSL/TLS<strong id="k-ssl">0</strong></div>
</div>
<div class="card controls">
  <input id="host" placeholder="Dominio o IP (ej. upea.bo)" style="width:240px;">
  <input id="port" type="number" value="443" style="width:90px;">
  <button onclick="addNode()">+ Agregar Nodo</button>
  <button class="btn-scan" onclick="runSweep()">Ejecutar Barrido Ahora</button>
  <span id="status-msg" style="color:#94a3b8; font-size:0.85rem;"></span>
</div>
<div class="card">
  <h3>Matriz de Telemetría TCP · TLS · HTTP</h3>
  <table>
    <thead>
      <tr><th>Nodo</th><th>Estado TCP</th><th>Latencia</th><th>HTTP</th><th>Protocolo TLS</th><th>Vigencia SSL</th><th>Uptime</th></tr>
    </thead>
    <tbody id="tbody"></tbody>
  </table>
</div>
<div class="card">
  <h3>Comparativa de Latencia RTT en Vivo (ms)</h3>
  <canvas id="latChart" width="820" height="190"></canvas>
</div>
<script>
async function addNode() {
  const host = document.getElementById("host").value.trim();
  const port = Number(document.getElementById("port").value) || 443;
  if (!host) return;
  await fetch("/api/targets", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({host:host, port:port})});
  document.getElementById("host").value = "";
  runSweep();
}
async function runSweep() {
  document.getElementById("status-msg").textContent = "Escaneando sockets TCP y certificados SSL...";
  const res = await fetch("/api/scan", {method:"POST"});
  const data = await res.json();
  const s = data.summary;
  document.getElementById("k-on").textContent = s.online_nodes + " / " + s.total_nodes;
  document.getElementById("k-down").textContent = String(s.degraded_or_down);
  document.getElementById("k-down").className = s.degraded_or_down > 0 ? "err" : "ok";
  document.getElementById("k-lat").textContent = s.avg_latency_ms + " ms";
  document.getElementById("k-ssl").textContent = String(s.ssl_alerts);
  document.getElementById("k-ssl").className = s.ssl_alerts > 0 ? "warn" : "ok";

  const tb = document.getElementById("tbody");
  tb.innerHTML = "";
  data.nodes.forEach(function(n) {
    const cls = n.tcp_status === "ONLINE" ? "ok" : (n.tcp_status === "DEGRADED" ? "warn" : "err");
    const sslCls = n.tls_status === "SECURE" ? "ok" : (n.tls_status === "WARNING" ? "warn" : "err");
    const days = n.ssl_days_left !== null ? (n.ssl_days_left + " días") : "N/A";
    const tr = document.createElement("tr");
    tr.innerHTML = "<td>" + n.host + ":" + n.port + "</td>"
      + "<td class='" + cls + "'>" + n.tcp_status + "</td>"
      + "<td>" + n.latency_ms + " ms</td>"
      + "<td>" + n.http_status + " (" + n.http_code + ")</td>"
      + "<td>" + n.tls_version + "</td>"
      + "<td class='" + sslCls + "'>" + n.tls_status + " · " + days + "</td>"
      + "<td>" + n.uptime_pct + "%</td>";
    tb.appendChild(tr);
  });
  drawBars(data.nodes);
  document.getElementById("status-msg").textContent = "Último barrido completado";
}
function drawBars(nodes) {
  const c = document.getElementById("latChart"), ctx = c.getContext("2d");
  ctx.clearRect(0, 0, c.width, c.height);
  if (!nodes.length) return;
  const maxL = Math.max.apply(null, nodes.map(function(n){ return n.latency_ms || 10; })) * 1.2;
  const barW = Math.min(110, (c.width - 60) / nodes.length - 20);
  nodes.forEach(function(n, i) {
    const x = 40 + i * (barW + 28);
    const h = ((n.latency_ms || 2) / maxL) * (c.height - 45);
    ctx.fillStyle = n.tcp_status === "ONLINE" ? "#10b981" : "#ef4444";
    ctx.fillRect(x, c.height - 25 - h, barW, h);
    ctx.fillStyle = "#e2e8f0";
    ctx.font = "11px monospace";
    ctx.fillText(n.latency_ms + "ms", x, c.height - 30 - h);
    ctx.fillStyle = "#94a3b8";
    ctx.fillText(n.host.slice(0, 14), x, c.height - 8);
  });
}
runSweep();
setInterval(runSweep, 30000);
</script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
def noc_dashboard():
    return NOC_HTML
