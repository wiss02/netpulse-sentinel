"""Asynchronous TCP, TLS/X.509 certificate, and HTTP telemetry scanner with SQLite storage."""

from datetime import datetime, timezone
from typing import Dict, List
import asyncio
import os
import socket
import sqlite3
import ssl
import time
import urllib.error
import urllib.request

DEFAULT_DB = os.getenv("NETPULSE_DB", "netpulse.db")

SEED_HOSTS = [
    ("github.com", 443),
    ("cloudflare.com", 443),
    ("google.com", 443),
]


def build_url(host: str, port: int) -> str:
    scheme = "https" if port == 443 else "http"
    return scheme + "://" + host


def init_db(db_path: str = DEFAULT_DB) -> None:
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                url TEXT NOT NULL,
                UNIQUE(host, port)
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS checks_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                tcp_status TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                tls_status TEXT NOT NULL,
                tls_version TEXT NOT NULL,
                ssl_days_left INTEGER,
                http_status TEXT NOT NULL,
                http_code INTEGER,
                checked_at TEXT NOT NULL
            )"""
        )
        cur = conn.execute("SELECT COUNT(*) FROM targets")
        if cur.fetchone()[0] == 0:
            rows = [(h, p, build_url(h, p)) for h, p in SEED_HOSTS]
            conn.executemany(
                "INSERT OR IGNORE INTO targets (host, port, url) VALUES (?, ?, ?)",
                rows,
            )
        conn.commit()


def list_targets(db_path: str = DEFAULT_DB) -> List[Dict]:
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute("SELECT id, host, port, url FROM targets ORDER BY id ASC").fetchall()
    return [{"id": r[0], "host": r[1], "port": r[2], "url": r[3]} for r in rows]


def add_target(host: str, port: int = 443, db_path: str = DEFAULT_DB) -> Dict:
    init_db(db_path)
    clean_host = host.strip().split("://")[-1].split("/")[0]
    url = build_url(clean_host, port)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO targets (host, port, url) VALUES (?, ?, ?)",
            (clean_host, port, url),
        )
        conn.commit()
    return {"host": clean_host, "port": port, "url": url}


async def probe_tcp_port(host: str, port: int, timeout: float = 3.0) -> Dict:
    t0 = time.perf_counter()
    try:
        conn = asyncio.open_connection(host, port)
        _, writer = await asyncio.wait_for(conn, timeout=timeout)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        status = "ONLINE" if elapsed_ms < 250.0 else "DEGRADED"
        return {"tcp_status": status, "latency_ms": round(elapsed_ms, 2)}
    except Exception:
        return {"tcp_status": "DOWN", "latency_ms": 0.0}


def inspect_tls_cert(host: str, port: int = 443, timeout: float = 3.5) -> Dict:
    if port != 443:
        return {"tls_status": "N/A", "tls_version": "NONE", "ssl_days_left": None}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_ver = ssock.version() or "TLS"
                not_after = cert.get("notAfter")
                if not not_after:
                    return {"tls_status": "UNKNOWN", "tls_version": tls_ver, "ssl_days_left": None}
                exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (exp_dt - datetime.now(timezone.utc)).days
                if days_left <= 0:
                    st = "EXPIRED"
                elif days_left <= 30:
                    st = "WARNING"
                else:
                    st = "SECURE"
                return {"tls_status": st, "tls_version": tls_ver, "ssl_days_left": days_left}
    except Exception:
        return {"tls_status": "EXPIRED", "tls_version": "ERROR", "ssl_days_left": 0}


def probe_http_status(url: str, timeout: float = 3.5) -> Dict:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "NetPulse-Sentinel/1.0"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = int(resp.getcode() or 200)
            st = "HEALTHY" if 200 <= code < 400 else "CRITICAL"
            return {"http_status": st, "http_code": code}
    except urllib.error.HTTPError as err:
        st = "HEALTHY" if 200 <= err.code < 400 else "CRITICAL"
        return {"http_status": st, "http_code": int(err.code)}
    except Exception:
        return {"http_status": "CRITICAL", "http_code": 0}


async def scan_target(target: Dict) -> Dict:
    host = target["host"]
    port = int(target["port"])
    url = target["url"]

    tcp_res = await probe_tcp_port(host, port)
    tls_res = await asyncio.to_thread(inspect_tls_cert, host, port)
    http_res = await asyncio.to_thread(probe_http_status, url)

    return {
        "host": host,
        "port": port,
        "url": url,
        **tcp_res,
        **tls_res,
        **http_res,
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


async def run_sweep_and_persist(db_path: str = DEFAULT_DB) -> Dict:
    targets = list_targets(db_path)
    results = await asyncio.gather(*(scan_target(t) for t in targets))

    with sqlite3.connect(db_path) as conn:
        for r in results:
            conn.execute(
                """INSERT INTO checks_history
                   (host, port, tcp_status, latency_ms, tls_status, tls_version, ssl_days_left, http_status, http_code, checked_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    r["host"],
                    r["port"],
                    r["tcp_status"],
                    r["latency_ms"],
                    r["tls_status"],
                    r["tls_version"],
                    r["ssl_days_left"],
                    r["http_status"],
                    r["http_code"],
                    r["checked_at"],
                ),
            )
        conn.commit()

        for r in results:
            total, up = conn.execute(
                "SELECT COUNT(*), SUM(CASE WHEN tcp_status != 'DOWN' THEN 1 ELSE 0 END) FROM checks_history WHERE host = ? AND port = ?",
                (r["host"], r["port"]),
            ).fetchone()
            r["uptime_pct"] = round(((up or 0) / total) * 100.0, 1) if total else 100.0

    online = sum(1 for r in results if r["tcp_status"] == "ONLINE")
    issues = sum(1 for r in results if r["tcp_status"] != "ONLINE" or r["http_status"] == "CRITICAL")
    latencies = [r["latency_ms"] for r in results if r["latency_ms"] > 0]
    avg_lat = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    ssl_alerts = sum(1 for r in results if r["tls_status"] in ("WARNING", "EXPIRED"))

    return {
        "summary": {
            "total_nodes": len(results),
            "online_nodes": online,
            "degraded_or_down": issues,
            "avg_latency_ms": avg_lat,
            "ssl_alerts": ssl_alerts,
        },
        "nodes": results,
    }
