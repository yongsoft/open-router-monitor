#!/usr/bin/env python3
from __future__ import annotations

import bisect
import ipaddress
import enrich
import json
import math
import os
import queue
import fcntl
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from pathlib import Path
from typing import Any

import settings

BASE = settings.BASE_DIR
DATA_DIR = settings.DATA_DIR
DB_PATH = settings.DB_PATH
WEB_DIR = settings.WEB_DIR
KEY_PATH = settings.KEY_PATH
ROUTER_IP = settings.ROUTER_IP
ROUTER_PORT = settings.ROUTER_PORT
ROUTER_USER = settings.ROUTER_USER
HTTP_HOST = settings.HTTP_HOST
HTTP_PORT = settings.HTTP_PORT

SSH_BASE = [
    "ssh",
    "-i", str(KEY_PATH),
    "-p", str(ROUTER_PORT),
    "-o", "IdentitiesOnly=yes",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "HostKeyAlgorithms=+ssh-rsa",
    "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
    "-o", "LogLevel=ERROR",
    "-o", "ServerAliveInterval=5",
    "-o", "ServerAliveCountMax=3",
    f"{ROUTER_USER}@{ROUTER_IP}",
]


HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")

EVENT_QUEUE: "queue.Queue[tuple[str, dict[str, Any]]]" = queue.Queue()

DB_LOCK = threading.RLock()
STATE_LOCK = threading.RLock()

STATE: dict[str, Any] = {
    "ip_to_mac": {},
    "devices": {},
    "rates": {},
    "status": {"agent": False, "capture": False, "agent_ts": 0, "capture_ts": 0, "metrics_ts": 0},
    "minute_cache": {},
    "visit_cache": {},
    "flow_domains": {},
    "ip_domains": {},
    "ip_services": {},
}

STOP = threading.Event()
CHILD_LOCK = threading.Lock()
CHILDREN: list[subprocess.Popen[Any]] = []


def spawn_process(args: list[str], stderr: Any) -> subprocess.Popen[Any]:
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=stderr)
    with CHILD_LOCK:
        CHILDREN.append(proc)
    return proc


def unregister_process(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None:
        return
    with CHILD_LOCK:
        if proc in CHILDREN:
            CHILDREN.remove(proc)


def stop_children() -> None:
    with CHILD_LOCK:
        procs = list(CHILDREN)
    for proc in procs:
        try:
            if proc.poll() is None:
                proc.terminate()
        except Exception:
            pass
    deadline = time.time() + 2
    for proc in procs:
        try:
            remain = max(0.0, deadline - time.time())
            proc.wait(timeout=remain)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def log(message: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {message}", flush=True)


def open_db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA journal_size_limit=4194304")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS devices (
          mac TEXT PRIMARY KEY,
          ip TEXT,
          hostname TEXT,
          iface TEXT,
          link TEXT,
          arp INTEGER DEFAULT 0,
          first_seen INTEGER,
          last_seen INTEGER,
          last_lease INTEGER,
          up_total INTEGER DEFAULT 0,
          down_total INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS dns_queries (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ts INTEGER,
          client_ip TEXT,
          mac TEXT,
          domain TEXT,
          qtype TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_queries(ts);
        CREATE INDEX IF NOT EXISTS idx_dns_domain ON dns_queries(domain);
        CREATE TABLE IF NOT EXISTS ip_domains (
          ip TEXT PRIMARY KEY,
          domain TEXT,
          ts INTEGER
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS traffic_minute (
          minute INTEGER,
          mac TEXT,
          up INTEGER DEFAULT 0,
          down INTEGER DEFAULT 0,
          PRIMARY KEY (minute, mac)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS traffic_10s (
          ts INTEGER,
          mac TEXT,
          up INTEGER DEFAULT 0,
          down INTEGER DEFAULT 0,
          PRIMARY KEY (ts, mac)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS system_metrics (
          ts INTEGER PRIMARY KEY,
          cpu REAL,
          mem_pct REAL,
          mem_used_kb INTEGER,
          mem_total_kb INTEGER,
          mem_avail_kb INTEGER,
          mem_free_kb INTEGER,
          load1 REAL,
          load5 REAL,
          load15 REAL,
          uptime REAL
        );
        CREATE TABLE IF NOT EXISTS sys_errors (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ts INTEGER,
          last_ts INTEGER,
          hits INTEGER DEFAULT 1,
          level TEXT,
          source TEXT,
          message TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_errors_last ON sys_errors(last_ts);
        CREATE TABLE IF NOT EXISTS router_reboots (
          boot_ts INTEGER PRIMARY KEY,
          detected_ts INTEGER,
          boot_id TEXT,
          uptime REAL
        );
        CREATE TABLE IF NOT EXISTS online_minute (
          minute INTEGER PRIMARY KEY,
          count INTEGER
        );
        CREATE TABLE IF NOT EXISTS device_online_ranges (
          mac TEXT,
          start_minute INTEGER,
          end_minute INTEGER,
          PRIMARY KEY (mac, start_minute)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS device_aliases (
          mac TEXT PRIMARY KEY,
          alias TEXT,
          updated_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_metrics_ts ON system_metrics(ts);
        CREATE TABLE IF NOT EXISTS metrics_hourly (
          hour_ts INTEGER PRIMARY KEY,
          cpu_avg REAL,
          cpu_max REAL,
          mem_avg REAL,
          mem_max REAL,
          load1_avg REAL,
          samples INTEGER
        );
        CREATE TABLE IF NOT EXISTS traffic_hourly (
          hour_ts INTEGER,
          mac TEXT,
          up INTEGER DEFAULT 0,
          down INTEGER DEFAULT 0,
          PRIMARY KEY (hour_ts, mac)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS dns_hourly (
          hour_ts INTEGER,
          mac TEXT,
          domain TEXT,
          count INTEGER DEFAULT 0,
          PRIMARY KEY (hour_ts, mac, domain)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS site_sessions (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          devkey TEXT,
          mac TEXT,
          client_ip TEXT,
          service TEXT,
          category TEXT,
          start_ts INTEGER,
          end_ts INTEGER,
          hits INTEGER DEFAULT 1,
          domains TEXT DEFAULT '{}',
          ips TEXT DEFAULT '[]',
          sources TEXT DEFAULT '[]',
          detail TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_end ON site_sessions(end_ts);
        CREATE INDEX IF NOT EXISTS idx_sessions_dev_service ON site_sessions(devkey, service, end_ts);
        CREATE TABLE IF NOT EXISTS site_traffic_10s (
          ts INTEGER,
          mac TEXT,
          service TEXT,
          up INTEGER DEFAULT 0,
          down INTEGER DEFAULT 0,
          PRIMARY KEY (ts, mac, service)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS site_traffic_hourly (
          hour_ts INTEGER,
          mac TEXT,
          service TEXT,
          up INTEGER DEFAULT 0,
          down INTEGER DEFAULT 0,
          PRIMARY KEY (hour_ts, mac, service)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS site_stats_hourly (
          hour_ts INTEGER,
          mac TEXT,
          service TEXT,
          category TEXT,
          sessions INTEGER DEFAULT 0,
          hits INTEGER DEFAULT 0,
          domains TEXT DEFAULT '{}',
          PRIMARY KEY (hour_ts, mac, service)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS meta (
          key TEXT PRIMARY KEY,
          value TEXT
        );
        """
    )
    conn.commit()
    return conn


DB = open_db()
DB.create_function("service_of", 1, lambda d: enrich.classify_domain(d))
DB.create_function("base_domain_of", 1, lambda d: enrich.base_domain(d))


def ensure_device_columns() -> None:
    cols = {r[1] for r in DB.execute("PRAGMA table_info(devices)").fetchall()}
    for col in ("model", "notes", "type_override"):
        if col not in cols:
            DB.execute(f"ALTER TABLE devices ADD COLUMN {col} TEXT")
    DB.commit()


ensure_device_columns()


RAW_RETENTION = 7200
SITE_RAW_RETENTION = 7 * 86400
IP_DOMAINS_RETENTION = 30 * 86400


def get_meta(key: str, default: str | None = None) -> str | None:
    row = DB.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_meta(key: str, value: Any) -> None:
    DB.execute(
        "INSERT INTO meta (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(value)),
    )


def last_compacted_end() -> int:
    value = get_meta("last_compacted_hour")
    if value is None:
        return 0
    try:
        return int(value) + 3600
    except Exception:
        return 0


def _safe_json(value: str | None, fallback: Any) -> Any:
    if not value:
        return fallback
    try:
        return json.loads(value)
    except Exception:
        return fallback


def _trim_top_domains(domains: dict[str, Any], limit: int = 3) -> dict[str, int]:
    items = []
    for k, v in domains.items():
        try:
            n = int(v or 0)
        except Exception:
            n = 0
        items.append((str(k), n))
    items.sort(key=lambda kv: (-kv[1], kv[0]))
    return {k: n for k, n in items[:limit]}


def merge_session_row(
    v_start: int,
    v_end: int,
    client_ip: str | None,
    mac: str | None,
    domain: str | None,
    dst_ip: str | None,
    hits: int,
    source: str | None,
    detail: str | None,
) -> None:
    if not domain:
        return
    cip = client_ip or ""
    if cip.startswith("127.") or cip in ("10.1.1.1", "192.168.32.1"):
        return
    try:
        ipaddress.ip_address(domain)
        return
    except ValueError:
        pass
    service, category = enrich.classify_full(domain)
    devkey = mac or cip or "unknown"
    src = source or "tcp"
    v_start = int(v_start or 0)
    v_end = max(v_start, int(v_end or v_start))
    hits = max(1, int(hits or 1))
    with DB_LOCK:
        row = DB.execute(
            "SELECT * FROM site_sessions WHERE devkey=? AND service=? AND end_ts >= ? ORDER BY end_ts DESC LIMIT 1",
            (devkey, service, v_start - 120),
        ).fetchone()
        if row is not None:
            domains = _safe_json(row["domains"], {})
            ips = _safe_json(row["ips"], [])
            sources = _safe_json(row["sources"], [])
            if not isinstance(domains, dict):
                domains = {}
            if not isinstance(ips, list):
                ips = []
            if not isinstance(sources, list):
                sources = []
            domains[domain] = int(domains.get(domain, 0)) + hits
            if dst_ip and dst_ip not in ips:
                ips.append(dst_ip)
            if src not in sources:
                sources.append(src)
            new_start = min(int(row["start_ts"] or v_start), v_start)
            new_end = max(int(row["end_ts"] or v_end), v_end)
            domains = _trim_top_domains(domains, 3)
            DB.execute(
                "UPDATE site_sessions SET start_ts=?, end_ts=?, hits=hits+?, domains=?, ips=?, sources=?, "
                "detail=CASE WHEN ?<>'' THEN ? ELSE detail END WHERE id=?",
                (
                    new_start,
                    new_end,
                    hits,
                    json.dumps(domains, ensure_ascii=False),
                    json.dumps(ips, ensure_ascii=False),
                    json.dumps(sources, ensure_ascii=False),
                    detail or "",
                    detail or "",
                    row["id"],
                ),
            )
        else:
            domains = _trim_top_domains({domain: hits}, 3)
            DB.execute(
                "INSERT INTO site_sessions (devkey, mac, client_ip, service, category, start_ts, end_ts, hits, domains, ips, sources, detail) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    devkey,
                    mac,
                    client_ip,
                    service,
                    category,
                    v_start,
                    v_end,
                    hits,
                    json.dumps(domains, ensure_ascii=False),
                    json.dumps([dst_ip] if dst_ip else [], ensure_ascii=False),
                    json.dumps([src], ensure_ascii=False),
                    detail or "",
                ),
            )
        DB.commit()


def migrate_visits() -> None:
    with DB_LOCK:
        if get_meta("visits_migrated") == "1":
            return
        has_visits = DB.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='visits'"
        ).fetchone()
        if not has_visits:
            set_meta("visits_migrated", "1")
            DB.commit()
            return
        rows = DB.execute("SELECT * FROM visits ORDER BY ts ASC, id ASC").fetchall()
        ip_map = {r["ip"]: r["domain"] for r in DB.execute("SELECT ip, domain FROM ip_domains").fetchall()}
    for r in rows:
        domain = r["domain"] or ip_map.get(r["dst_ip"])
        merge_session_row(
            int(r["ts"] or 0),
            int(r["last_ts"] or r["ts"] or 0),
            r["client_ip"],
            r["mac"],
            domain,
            r["dst_ip"],
            int(r["hits"] or 1),
            r["source"],
            r["detail"],
        )
    with DB_LOCK:
        DB.execute("DELETE FROM visits")
        set_meta("visits_migrated", "1")
        DB.commit()


def compact_hour(hour_start: int) -> None:
    hour_end = hour_start + 3600
    with DB_LOCK:
        m = DB.execute(
            "SELECT COUNT(*) AS n, AVG(cpu) AS cpu_avg, MAX(cpu) AS cpu_max, AVG(mem_pct) AS mem_avg, "
            "MAX(mem_pct) AS mem_max, AVG(load1) AS load_avg FROM system_metrics WHERE ts >= ? AND ts < ?",
            (hour_start, hour_end),
        ).fetchone()
        if m and m["n"]:
            DB.execute(
                "INSERT OR REPLACE INTO metrics_hourly (hour_ts, cpu_avg, cpu_max, mem_avg, mem_max, load1_avg, samples) "
                "VALUES (?,?,?,?,?,?,?)",
                (hour_start, m["cpu_avg"], m["cpu_max"], m["mem_avg"], m["mem_max"], m["load_avg"], m["n"]),
            )
        traffic_rows = DB.execute(
            "SELECT mac, SUM(up) AS up, SUM(down) AS down FROM traffic_minute "
            "WHERE minute * 60 >= ? AND minute * 60 < ? GROUP BY mac",
            (hour_start, hour_end),
        ).fetchall()
        for r in traffic_rows:
            DB.execute(
                "INSERT INTO traffic_hourly (hour_ts, mac, up, down) VALUES (?,?,?,?) "
                "ON CONFLICT(hour_ts, mac) DO UPDATE SET up=excluded.up, down=excluded.down",
                (hour_start, r["mac"], int(r["up"] or 0), int(r["down"] or 0)),
            )
        DB.execute("DELETE FROM traffic_minute WHERE minute * 60 >= ? AND minute * 60 < ?", (hour_start, hour_end))
        dns_rows = DB.execute(
            "SELECT COALESCE(mac, client_ip) AS dev, domain, COUNT(*) AS n FROM dns_queries "
            "WHERE ts >= ? AND ts < ? GROUP BY dev, domain",
            (hour_start, hour_end),
        ).fetchall()
        dns_agg: dict[tuple[str, str], int] = {}
        for r in dns_rows:
            domain = r["domain"] or ""
            if not domain:
                continue
            dev = r["dev"] or ""
            base = enrich.base_domain(domain)
            key = (dev, base)
            dns_agg[key] = dns_agg.get(key, 0) + int(r["n"] or 0)
        for (dev, base), n in dns_agg.items():
            DB.execute(
                "INSERT INTO dns_hourly (hour_ts, mac, domain, count) VALUES (?,?,?,?) "
                "ON CONFLICT(hour_ts, mac, domain) DO UPDATE SET count=excluded.count",
                (hour_start, dev, base, n),
            )
        DB.execute("DELETE FROM dns_queries WHERE ts >= ? AND ts < ?", (hour_start, hour_end))
        site_rows = DB.execute(
            "SELECT mac, service, SUM(up) AS up, SUM(down) AS down FROM site_traffic_10s "
            "WHERE ts >= ? AND ts < ? GROUP BY mac, service",
            (hour_start, hour_end),
        ).fetchall()
        for r in site_rows:
            DB.execute(
                "INSERT INTO site_traffic_hourly (hour_ts, mac, service, up, down) VALUES (?,?,?,?,?) "
                "ON CONFLICT(hour_ts, mac, service) DO UPDATE SET up=excluded.up, down=excluded.down",
                (hour_start, r["mac"], r["service"], int(r["up"] or 0), int(r["down"] or 0)),
            )
        set_meta("last_compacted_hour", hour_start)
        DB.commit()


def run_compaction() -> None:
    now = int(time.time())
    current_hour = (now // 3600) * 3600
    with DB_LOCK:
        last_val = get_meta("last_compacted_hour")
        if last_val is None:
            mins = []
            for query in (
                "SELECT MIN(ts) AS v FROM system_metrics",
                "SELECT MIN(minute * 60) AS v FROM traffic_minute",
                "SELECT MIN(ts) AS v FROM dns_queries",
                "SELECT MIN(ts) AS v FROM traffic_10s",
            ):
                r = DB.execute(query).fetchone()
                if r and r["v"]:
                    mins.append(int(r["v"]))
            if mins:
                earliest = max((min(mins) // 3600) * 3600, current_hour - 48 * 3600)
                last = earliest - 3600
            else:
                last = current_hour - 3600
        else:
            last = int(last_val)
    while last + 3600 < current_hour:
        compact_hour(last + 3600)
        last += 3600
    with DB_LOCK:
        cutoff = now - RAW_RETENTION
        DB.execute("DELETE FROM system_metrics WHERE ts < ?", (cutoff,))
        DB.execute("DELETE FROM traffic_10s WHERE ts < ?", (cutoff,))
        DB.execute("DELETE FROM site_traffic_10s WHERE ts < ?", (cutoff - 10,))
        DB.commit()
        try:
            DB.execute("PRAGMA incremental_vacuum(256)")
        except Exception:
            pass


def compaction_loop() -> None:
    while not STOP.is_set():
        try:
            run_compaction()
        except Exception:
            log("compaction error: " + traceback.format_exc().splitlines()[-1])
        STOP.wait(30)


def backfill_traffic_10s() -> None:
    now = int(time.time())
    cutoff = (now - 7200) // 60
    current_minute = now // 60
    with DB_LOCK:
        rows = DB.execute(
            "SELECT minute, mac, up, down FROM traffic_minute WHERE minute >= ? AND minute < ?",
            (cutoff, current_minute),
        ).fetchall()
        inserts = []
        for r in rows:
            base = int(r["minute"]) * 60
            up = int(r["up"] or 0)
            down = int(r["down"] or 0)
            uq, ur = divmod(up, 6)
            dq, dr = divmod(down, 6)
            for i in range(6):
                inserts.append((base + i * 10, r["mac"], uq + (1 if i < ur else 0), dq + (1 if i < dr else 0)))
        if inserts:
            DB.executemany(
                "INSERT OR REPLACE INTO traffic_10s (ts, mac, up, down) VALUES (?,?,?,?)",
                inserts,
            )
            DB.commit()



def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except Exception:
        return False


def is_lan_client(ip: str) -> bool:
    return ip.startswith("10.1.1.") and ip != "10.1.1.1"


def resolve_mac(ip: str | None) -> str | None:
    if not ip:
        return None
    with STATE_LOCK:
        return STATE["ip_to_mac"].get(ip)


def upsert_device_snapshot(ts: int, items: list[dict[str, Any]]) -> None:
    with STATE_LOCK:
        old = dict(STATE["ip_to_mac"])
        new_map = {k: v for k, v in old.items() if v not in {i.get("mac") for i in items}}
        for item in items:
            mac = item.get("mac")
            ip = item.get("ip")
            if mac and ip:
                new_map[ip] = mac
                dev = STATE["devices"].setdefault(mac, {})
                dev.update({
                    "mac": mac,
                    "ip": ip,
                    "hostname": item.get("hostname"),
                    "iface": item.get("iface"),
                    "link": item.get("link"),
                    "arp": bool(item.get("arp")),
                    "last_lease": ts,
                })
        STATE["ip_to_mac"] = new_map
    with DB_LOCK:
        for item in items:
            mac = item.get("mac")
            ip = item.get("ip")
            if not mac or not ip:
                continue
            arp = 1 if item.get("arp") else 0
            row = DB.execute("SELECT mac FROM devices WHERE mac=?", (mac,)).fetchone()
            if row is None:
                DB.execute(
                    "INSERT INTO devices (mac, ip, hostname, iface, link, arp, first_seen, last_seen, last_lease) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        mac,
                        ip,
                        item.get("hostname"),
                        item.get("iface"),
                        item.get("link"),
                        arp,
                        ts,
                        ts if arp else 0,
                        ts,
                    ),
                )
            else:
                if arp:
                    DB.execute(
                        "UPDATE devices SET ip=?, hostname=COALESCE(?, hostname), iface=?, link=?, arp=1, last_seen=?, last_lease=? WHERE mac=?",
                        (ip, item.get("hostname"), item.get("iface"), item.get("link"), ts, ts, mac),
                    )
                else:
                    DB.execute(
                        "UPDATE devices SET ip=?, hostname=COALESCE(?, hostname), iface=?, link=?, arp=0, last_lease=? WHERE mac=?",
                        (ip, item.get("hostname"), item.get("iface"), item.get("link"), ts, mac),
                    )
        DB.commit()


def record_dns_query(ev: dict[str, Any]) -> None:
    ts = int(ev.get("ts") or time.time())
    client = ev.get("client") or ""
    domain = ev.get("domain") or ""
    qtype = ev.get("qtype") or ""
    if not domain:
        return
    mac = resolve_mac(client)
    with DB_LOCK:
        DB.execute(
            "INSERT INTO dns_queries (ts, client_ip, mac, domain, qtype) VALUES (?,?,?,?,?)",
            (ts, client, mac, domain, qtype),
        )
        DB.commit()
    if client and not client.startswith("127.") and client not in ("10.1.1.1", "192.168.32.1"):
        record_visit({
            "ts": ts,
            "client_ip": client,
            "domain": domain,
            "dst_ip": "",
            "dst_port": 53,
            "proto": "dns",
            "source": "dns",
            "detail": qtype,
        })


def record_dns_reply(ev: dict[str, Any]) -> None:
    ts = int(ev.get("ts") or time.time())
    ip = ev.get("ip")
    if not ip:
        return
    domain = ev.get("qdomain") or ev.get("name") or ""
    if not domain:
        return
    domain = domain.lower()
    with DB_LOCK:
        DB.execute(
            "INSERT INTO ip_domains (ip, domain, ts) VALUES (?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET domain=excluded.domain, ts=excluded.ts",
            (ip, domain, ts),
        )
        DB.commit()
    with STATE_LOCK:
        STATE.setdefault("ip_domains", {})[ip] = domain


def record_traffic(ev: dict[str, Any]) -> None:
    ts = int(ev.get("ts") or time.time())
    minute = ts // 60
    items = ev.get("items") or []
    with STATE_LOCK:
        rates = STATE["rates"]
        ip_to_mac = STATE["ip_to_mac"]
        for item in items:
            ip = item.get("ip")
            up = int(item.get("up") or 0)
            down = int(item.get("down") or 0)
            if not ip or (up <= 0 and down <= 0):
                continue
            mac = item.get("mac") or ip_to_mac.get(ip) or f"ip:{ip}"
            ring = rates.setdefault(mac, [])
            now = time.time()
            ring.append((now, up, down))
            cutoff = now - 15
            while ring and ring[0][0] < cutoff:
                ring.pop(0)
        with DB_LOCK:
            for item in items:
                ip = item.get("ip")
                up = int(item.get("up") or 0)
                down = int(item.get("down") or 0)
                if not ip or (up <= 0 and down <= 0):
                    continue
                mac = item.get("mac") or ip_to_mac.get(ip) or f"ip:{ip}"
                row = DB.execute("SELECT mac FROM devices WHERE mac=?", (mac,)).fetchone()
                if row is None:
                    DB.execute(
                        "INSERT INTO devices (mac, ip, first_seen, last_seen, up_total, down_total) VALUES (?,?,?,?,?,?)",
                        (mac, ip, ts, ts, up, down),
                    )
                else:
                    DB.execute(
                        "UPDATE devices SET ip=COALESCE(ip, ?), last_seen=?, up_total=up_total+?, down_total=down_total+? WHERE mac=?",
                        (ip, ts, up, down, mac),
                    )
                DB.execute(
                    "INSERT INTO traffic_minute (minute, mac, up, down) VALUES (?,?,?,?) "
                    "ON CONFLICT(minute, mac) DO UPDATE SET up=up+excluded.up, down=down+excluded.down",
                    (minute, mac, up, down),
                )
                b10 = ts - (ts % 10)
                DB.execute(
                    "INSERT INTO traffic_10s (ts, mac, up, down) VALUES (?,?,?,?) "
                    "ON CONFLICT(ts, mac) DO UPDATE SET up=up+excluded.up, down=down+excluded.down",
                    (b10, mac, up, down),
                )
            DB.commit()


def record_flow_traffic(ev: dict[str, Any]) -> None:
    ts = int(ev.get("ts") or time.time())
    bucket = ts - (ts % 10)
    items = ev.get("items") or []
    if not items:
        return
    with STATE_LOCK:
        ip_to_mac = dict(STATE.get("ip_to_mac") or {})
        flow_domains = dict(STATE.get("flow_domains") or {})
        ip_domains = dict(STATE.get("ip_domains") or {})
        ip_services = dict(STATE.get("ip_services") or {})
    totals: dict[tuple[str, str], list[int]] = {}
    for item in items:
        client = str(item.get("client") or "")
        remote = str(item.get("remote") or "")
        if not client or not remote:
            continue
        up = int(item.get("up") or 0)
        down = int(item.get("down") or 0)
        if up <= 0 and down <= 0:
            continue
        mac = ip_to_mac.get(client)
        if not mac:
            continue
        cport = int(item.get("cport") or 0)
        rport = int(item.get("rport") or 0)
        proto = str(item.get("proto") or "tcp")
        key = f"{client}|{cport}|{remote}|{rport}|{proto}"
        fd = flow_domains.get(key)
        service = None
        if fd and 0 <= ts - int(fd.get("ts") or 0) <= 86400:
            service = fd.get("service")
        if not service:
            ips = ip_services.get(remote)
            if ips and 0 <= ts - int(ips.get("ts") or 0) <= 30 * 86400:
                service = ips.get("service")
        if not service:
            domain = ip_domains.get(remote)
            if domain:
                service = enrich.classify_domain(domain)
        if not service:
            continue
        agg = totals.setdefault((mac, service), [0, 0])
        agg[0] += up
        agg[1] += down
    if not totals:
        return
    with DB_LOCK:
        for (mac, service), (up, down) in totals.items():
            DB.execute(
                "INSERT INTO site_traffic_10s (ts, mac, service, up, down) VALUES (?,?,?,?,?) "
                "ON CONFLICT(ts, mac, service) DO UPDATE SET up=up+excluded.up, down=down+excluded.down",
                (bucket, mac, service, up, down),
            )
        DB.commit()


def record_visit(ev: dict[str, Any]) -> None:
    ts = int(ev.get("ts") or time.time())
    client = ev.get("client_ip") or ""
    dst_ip = ev.get("dst_ip") or ""
    dst_port = int(ev.get("dst_port") or 0)
    src = ev.get("source") or "tls"
    domain = (ev.get("domain") or "").lower() or None
    detail = ev.get("detail") or ""
    proto = ev.get("proto") or "tcp"
    client_port = int(ev.get("client_port") or 0)
    mac = resolve_mac(client)
    if domain is None and dst_ip:
        with DB_LOCK:
            row = DB.execute("SELECT domain FROM ip_domains WHERE ip=?", (dst_ip,)).fetchone()
            if row:
                domain = row["domain"]
    if not domain:
        return
    merge_session_row(ts, ts, client, mac, domain, dst_ip, 1, src, detail)


def _insert_reboot_locked(boot_ts: int, detected_ts: int, boot_id: str, uptime: float) -> None:
    row = DB.execute(
        "SELECT boot_ts FROM router_reboots WHERE boot_ts BETWEEN ? AND ? ORDER BY ABS(boot_ts - ?) LIMIT 1",
        (boot_ts - 60, boot_ts + 60, boot_ts),
    ).fetchone()
    if row:
        DB.execute(
            "UPDATE router_reboots SET detected_ts=MIN(detected_ts, ?), "
            "boot_id=CASE WHEN ? != '' THEN ? ELSE boot_id END, "
            "uptime=CASE WHEN uptime IS NULL OR uptime <= 0 THEN ? ELSE uptime END WHERE boot_ts=?",
            (detected_ts, boot_id, boot_id, uptime, row["boot_ts"]),
        )
    else:
        DB.execute(
            "INSERT INTO router_reboots (boot_ts, detected_ts, boot_id, uptime) VALUES (?,?,?,?)",
            (boot_ts, detected_ts, boot_id, uptime),
        )


def backfill_reboots() -> None:
    if get_meta("reboots_backfilled") == "1":
        return
    with DB_LOCK:
        rows = DB.execute(
            "SELECT ts, uptime FROM system_metrics WHERE uptime IS NOT NULL ORDER BY ts ASC"
        ).fetchall()
        prev_up = None
        for r in rows:
            up = float(r["uptime"] or 0)
            if prev_up is not None and up + 30 < prev_up:
                boot_ts = int(round(int(r["ts"]) - up))
                _insert_reboot_locked(boot_ts, int(r["ts"]), "", up)
            prev_up = up
        set_meta("reboots_backfilled", "1")
        DB.commit()


def record_system(ev: dict[str, Any]) -> None:
    ts = int(ev.get("ts") or time.time())
    boot_id = str(ev.get("boot_id") or "")
    uptime_val = float(ev.get("uptime") or 0)
    with DB_LOCK:
        DB.execute(
            "INSERT INTO system_metrics (ts, cpu, mem_pct, mem_used_kb, mem_total_kb, mem_avail_kb, mem_free_kb, load1, load5, load15, uptime) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(ts) DO UPDATE SET cpu=excluded.cpu, mem_pct=excluded.mem_pct, mem_used_kb=excluded.mem_used_kb, "
            "mem_total_kb=excluded.mem_total_kb, mem_avail_kb=excluded.mem_avail_kb, mem_free_kb=excluded.mem_free_kb, "
            "load1=excluded.load1, load5=excluded.load5, load15=excluded.load15, uptime=excluded.uptime",
            (
                ts,
                float(ev.get("cpu") or 0),
                float(ev.get("mem_pct") or 0),
                int(ev.get("mem_used_kb") or 0),
                int(ev.get("mem_total_kb") or 0),
                int(ev.get("mem_avail_kb") or 0),
                int(ev.get("mem_free_kb") or 0),
                float(ev.get("load1") or 0),
                float(ev.get("load5") or 0),
                float(ev.get("load15") or 0),
                uptime_val,
            ),
        )
        prev_boot = get_meta("router_boot_id") or ""
        prev_uptime_raw = get_meta("router_uptime")
        prev_uptime = float(prev_uptime_raw) if prev_uptime_raw is not None else None
        is_reboot = False
        if boot_id:
            if not prev_boot or prev_boot != boot_id:
                is_reboot = True
        elif prev_uptime is not None and uptime_val + 30 < prev_uptime:
            is_reboot = True
        if is_reboot and uptime_val >= 0:
            _insert_reboot_locked(int(round(ts - uptime_val)), ts, boot_id, uptime_val)
        if boot_id:
            set_meta("router_boot_id", boot_id)
        set_meta("router_uptime", str(int(uptime_val)))
        DB.commit()
    with STATE_LOCK:
        STATE["status"]["metrics_ts"] = time.time()


def record_system_error(level: str, source: str, message: str, ts: int | None = None) -> None:
    if not message:
        return
    ts = int(ts or time.time())
    message = message[:500]
    with DB_LOCK:
        row = DB.execute(
            "SELECT id FROM sys_errors WHERE source=? AND message=? AND last_ts >= ? ORDER BY last_ts DESC LIMIT 1",
            (source, message, ts - 21600),
        ).fetchone()
        if row:
            DB.execute("UPDATE sys_errors SET last_ts=?, hits=hits+1 WHERE id=?", (ts, row["id"]))
        else:
            DB.execute(
                "INSERT INTO sys_errors (ts, last_ts, hits, level, source, message) VALUES (?,?,1,?,?,?)",
                (ts, ts, level, source, message),
            )
        DB.commit()


def record_syslog(ev: dict[str, Any]) -> None:
    ts = int(ev.get("ts") or time.time())
    level = str(ev.get("level") or "warn")
    source = str(ev.get("source") or "syslog")[:60]
    message = str(ev.get("message") or "")
    record_system_error(level, source, message, ts)


def archive_old_sessions(cutoff_ts: int) -> int:
    with DB_LOCK:
        rows = DB.execute(
            "SELECT * FROM site_sessions WHERE end_ts < ? ORDER BY end_ts ASC", (cutoff_ts,)
        ).fetchall()
        if not rows:
            return 0
        grouped: dict[tuple[int, str, str], dict[str, Any]] = {}
        for r in rows:
            mac = r["mac"] or r["devkey"] or ""
            service = r["service"] or ""
            end_ts = int(r["end_ts"] or 0)
            hour_ts = (end_ts // 3600) * 3600
            key = (hour_ts, mac, service)
            g = grouped.get(key)
            if g is None:
                g = {"category": r["category"] or "", "sessions": 0, "hits": 0, "domains": {}}
                grouped[key] = g
            g["sessions"] += 1
            g["hits"] += int(r["hits"] or 0)
            doms = _safe_json(r["domains"], {})
            if isinstance(doms, dict):
                for d, n in doms.items():
                    g["domains"][str(d)] = g["domains"].get(str(d), 0) + int(n or 0)
        for (hour_ts, mac, service), g in grouped.items():
            existing = DB.execute(
                "SELECT sessions, hits, domains FROM site_stats_hourly WHERE hour_ts=? AND mac=? AND service=?",
                (hour_ts, mac, service),
            ).fetchone()
            sessions = int(g["sessions"])
            hits = int(g["hits"])
            domains = dict(g["domains"])
            if existing is not None:
                sessions += int(existing["sessions"] or 0)
                hits += int(existing["hits"] or 0)
                prev_doms = _safe_json(existing["domains"], {})
                if isinstance(prev_doms, dict):
                    for d, n in prev_doms.items():
                        domains[str(d)] = domains.get(str(d), 0) + int(n or 0)
            domains = _trim_top_domains(domains, 3)
            DB.execute(
                "INSERT INTO site_stats_hourly (hour_ts, mac, service, category, sessions, hits, domains) "
                "VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(hour_ts, mac, service) DO UPDATE SET sessions=excluded.sessions, hits=excluded.hits, domains=excluded.domains",
                (hour_ts, mac, service, g["category"], sessions, hits, json.dumps(domains, ensure_ascii=False)),
            )
        DB.execute("DELETE FROM site_sessions WHERE end_ts < ?", (cutoff_ts,))
        DB.commit()
        return len(rows)


def presence_loop() -> None:
    last_prune = 0.0
    while not STOP.is_set():
        now = int(time.time())
        minute = now // 60
        try:
            with DB_LOCK:
                rows = DB.execute(
                    "SELECT mac FROM devices WHERE last_seen >= ?", (now - 120,)
                ).fetchall()
                macs = [r["mac"] for r in rows]
                DB.execute(
                    "INSERT INTO online_minute (minute, count) VALUES (?,?) "
                    "ON CONFLICT(minute) DO UPDATE SET count=MAX(count, excluded.count)",
                    (minute, len(macs)),
                )
                for m in macs:
                    row_r = DB.execute(
                        "SELECT start_minute, end_minute FROM device_online_ranges WHERE mac=? ORDER BY start_minute DESC LIMIT 1",
                        (m,),
                    ).fetchone()
                    if row_r is not None and minute <= int(row_r["end_minute"]) + 1:
                        if minute > int(row_r["end_minute"]):
                            DB.execute(
                                "UPDATE device_online_ranges SET end_minute=? WHERE mac=? AND start_minute=?",
                                (minute, m, row_r["start_minute"]),
                            )
                    else:
                        DB.execute(
                            "INSERT INTO device_online_ranges (mac, start_minute, end_minute) VALUES (?,?,?)",
                            (m, minute, minute),
                        )
                if time.time() - last_prune > 3600:
                    last_prune = time.time()
                    DB.execute("DELETE FROM system_metrics WHERE ts < ?", (now - RAW_RETENTION,))
                    DB.execute("DELETE FROM traffic_10s WHERE ts < ?", (now - RAW_RETENTION,))
                    DB.execute("DELETE FROM metrics_hourly WHERE hour_ts < ?", ((now - 30 * 86400) // 3600 * 3600,))
                    DB.execute("DELETE FROM traffic_hourly WHERE hour_ts < ?", ((now - 365 * 86400) // 3600 * 3600,))
                    DB.execute("DELETE FROM site_traffic_hourly WHERE hour_ts < ?", ((now - 365 * 86400) // 3600 * 3600,))
                    DB.execute("DELETE FROM site_stats_hourly WHERE hour_ts < ?", ((now - 365 * 86400) // 3600 * 3600,))
                    DB.execute("DELETE FROM router_reboots WHERE boot_ts < ?", (now - 365 * 86400,))
                    DB.execute("DELETE FROM dns_hourly WHERE hour_ts < ?", ((now - 90 * 86400) // 3600 * 3600,))
                    DB.execute("DELETE FROM ip_domains WHERE ts < ?", (now - IP_DOMAINS_RETENTION,))
                    DB.execute("DELETE FROM sys_errors WHERE last_ts < ?", (now - 30 * 86400,))
                    DB.execute("DELETE FROM online_minute WHERE minute < ?", ((now - 30 * 86400) // 60,))
                    DB.execute("DELETE FROM device_online_ranges WHERE end_minute < ?", ((now - 30 * 86400) // 60,))
                    archive_old_sessions(now - SITE_RAW_RETENTION)
                DB.commit()
        except Exception:
            log("presence_loop error: " + traceback.format_exc().splitlines()[-1])
        STOP.wait(10)


def process_event(kind: str, ev: dict[str, Any]) -> None:
    if kind == "visit":
        record_visit(ev)
        return
    t = ev.get("t")
    if t == "devices":
        upsert_device_snapshot(int(ev.get("ts") or time.time()), ev.get("items") or [])
    elif t == "dns_query":
        record_dns_query(ev)
    elif t == "dns_reply":
        record_dns_reply(ev)
    elif t == "traffic":
        record_traffic(ev)
    elif t == "sys":
        record_system(ev)
    elif t == "syslog":
        record_syslog(ev)
    elif t == "flow":
        record_flow_traffic(ev)
    elif t == "ping":
        with STATE_LOCK:
            STATE["status"]["agent_ts"] = time.time()


def agent_stream_loop() -> None:
    err_log = open(DATA_DIR / "agent.err.log", "ab", buffering=0)
    while not STOP.is_set():
        proc = None
        try:
            proc = spawn_process(SSH_BASE + ["lua /data/router-monitor/agent.lua"], err_log)
            with STATE_LOCK:
                STATE["status"]["agent"] = True
                STATE["status"]["agent_ts"] = time.time()
            log("agent stream connected")
            assert proc.stdout is not None
            for raw in proc.stdout:
                line = raw.decode("utf-8", "ignore").strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                with STATE_LOCK:
                    STATE["status"]["agent_ts"] = time.time()
                EVENT_QUEUE.put(("agent", ev))
            code = proc.wait()
            log(f"agent stream ended code={code}")
        except Exception as exc:
            log(f"agent stream error: {exc}")
            if not STOP.is_set():
                record_system_error("error", "monitor", f"采集通道异常：{exc}")
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
            unregister_process(proc)
            with STATE_LOCK:
                STATE["status"]["agent"] = False
        STOP.wait(3)


def parse_tls_sni(payload: bytes) -> str | None:
    try:
        if len(payload) < 44 or payload[0] != 0x16 or payload[1] != 0x03:
            return None
        if payload[5] != 0x01:
            return None
        pos = 9 + 2 + 32
        sid_len = payload[pos]
        pos += 1 + sid_len
        cs_len = struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2 + cs_len
        comp_len = payload[pos]
        pos += 1 + comp_len
        if pos + 2 > len(payload):
            return None
        ext_total = struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2
        end = min(len(payload), pos + ext_total)
        while pos + 4 <= end:
            etype, elen = struct.unpack("!HH", payload[pos:pos + 4])
            pos += 4
            if etype == 0:
                p = pos
                if p + 2 > end:
                    return None
                list_len = struct.unpack("!H", payload[p:p + 2])[0]
                p += 2
                lend = min(end, p + list_len)
                while p + 3 <= lend:
                    ntype = payload[p]
                    nlen = struct.unpack("!H", payload[p + 1:p + 3])[0]
                    p += 3
                    if ntype == 0 and p + nlen <= lend:
                        return payload[p:p + nlen].decode("ascii", "ignore").lower()
                    p += nlen
                return None
            pos += elen
    except Exception:
        return None
    return None


def parse_http_request(payload: bytes) -> tuple[str | None, str] | None:
    if not any(payload.startswith(m) for m in HTTP_METHODS):
        return None
    try:
        head = payload.split(b"\r\n\r\n", 1)[0]
        text = head.decode("latin-1", "ignore")
        lines = text.split("\r\n")
        first = lines[0].split()
        if len(first) < 2:
            return None
        detail = f"{first[0]} {first[1]}"[:300]
        host = None
        for line in lines[1:]:
            if line.lower().startswith("host:"):
                host = line.split(":", 1)[1].strip()
                break
        domain = None
        if host:
            domain = host.split(":")[0].strip().lower()
        return domain, detail
    except Exception:
        return None


def parse_packet(pkt: bytes, deadline_ts: int) -> tuple[str, dict[str, Any]] | None:
    if len(pkt) < 14:
        return None
    ethertype = struct.unpack("!H", pkt[12:14])[0]
    off = 14
    if ethertype == 0x8100 and len(pkt) >= 18:
        ethertype = struct.unpack("!H", pkt[16:18])[0]
        off = 18
    if ethertype != 0x0800:
        return None
    if len(pkt) < off + 20:
        return None
    ver_ihl = pkt[off]
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(pkt) < off + ihl:
        return None
    total_len = struct.unpack("!H", pkt[off + 2:off + 4])[0]
    if total_len < ihl:
        return None
    frag = struct.unpack("!H", pkt[off + 6:off + 8])[0]
    if frag & 0x1FFF:
        return None
    proto = pkt[off + 9]
    if proto != 6:
        return None
    src = socket.inet_ntoa(pkt[off + 12:off + 16])
    dst = socket.inet_ntoa(pkt[off + 16:off + 20])
    if not is_lan_client(src):
        return None
    if is_private_ip(dst):
        return None
    tcp_off = off + ihl
    if len(pkt) < tcp_off + 20:
        return None
    sport, dport, seq, ack = struct.unpack("!HHII", pkt[tcp_off:tcp_off + 12])
    doff = (pkt[tcp_off + 12] >> 4) * 4
    if doff < 20 or len(pkt) < tcp_off + doff:
        return None
    flags = pkt[tcp_off + 13]
    ip_end = min(len(pkt), off + total_len)
    payload = pkt[tcp_off + doff:ip_end]
    ts = int(deadline_ts or time.time())
    if payload:
        sni = parse_tls_sni(payload)
        if sni:
            return ("visit", {
                "ts": ts,
                "client_ip": src,
                "domain": sni,
                "dst_ip": dst,
                "dst_port": dport,
                "client_port": sport,
                "proto": "tcp",
                "source": "tls",
                "detail": "",
            })
        http = parse_http_request(payload)
        if http and dport == 80:
            domain, detail = http
            return ("visit", {
                "ts": ts,
                "client_ip": src,
                "domain": domain,
                "dst_ip": dst,
                "dst_port": dport,
                "client_port": sport,
                "proto": "tcp",
                "source": "http",
                "detail": detail,
            })
    if (flags & 0x02) and not (flags & 0x10):
        if dport not in (80, 443):
            return ("visit", {
                "ts": ts,
                "client_ip": src,
                "domain": None,
                "dst_ip": dst,
                "dst_port": dport,
                "client_port": sport,
                "proto": "tcp",
                "source": "tcp",
                "detail": "",
            })
    return None


def read_exact(stream: Any, n: int) -> bytes | None:
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def capture_stream_loop() -> None:
    err_log = open(DATA_DIR / "tcpdump.err.log", "ab", buffering=0)
    while not STOP.is_set():
        proc = None
        try:
            proc = spawn_process(SSH_BASE + ["/data/router-monitor/capture.sh"], err_log)
            with STATE_LOCK:
                STATE["status"]["capture"] = True
                STATE["status"]["capture_ts"] = time.time()
            log("capture stream connected")
            assert proc.stdout is not None
            header = read_exact(proc.stdout, 24)
            if not header:
                raise RuntimeError("no pcap header")
            magic = struct.unpack("<I", header[0:4])[0]
            if magic == 0xA1B2C3D4:
                endian, nano = "<", False
            elif magic == 0xA1B23C4D:
                endian, nano = "<", True
            elif magic == 0xD4C3B2A1:
                endian, nano = ">", False
            elif magic == 0x4D3CB2A1:
                endian, nano = ">", True
            else:
                raise RuntimeError(f"unexpected pcap magic {magic:#x}")
            while not STOP.is_set():
                rec = read_exact(proc.stdout, 16)
                if not rec:
                    break
                ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", rec)
                if incl_len > 200000:
                    raise RuntimeError(f"unexpected pcap packet length {incl_len}")
                pkt = read_exact(proc.stdout, incl_len)
                if not pkt:
                    break
                with STATE_LOCK:
                    STATE["status"]["capture_ts"] = time.time()
                parsed = parse_packet(pkt, ts_sec)
                if parsed:
                    EVENT_QUEUE.put(parsed)
            code = proc.wait()
            log(f"capture stream ended code={code}")
        except Exception as exc:
            log(f"capture stream error: {exc}")
            if not STOP.is_set():
                record_system_error("error", "monitor", f"抓包通道异常：{exc}")
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
            unregister_process(proc)
            with STATE_LOCK:
                STATE["status"]["capture"] = False
        STOP.wait(3)


def parse_pcap_datagram(data: bytes) -> tuple[str, dict[str, Any]] | None:
    if len(data) < 40:
        return None
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        endian = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        endian = ">"
    else:
        return None
    try:
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(endian + "IIII", data, 24)
    except Exception:
        return None
    if incl_len <= 0 or incl_len > 200000 or 40 + incl_len > len(data):
        return None
    pkt = data[40:40 + incl_len]
    return parse_packet(pkt, int(ts_sec))


def _open_udp_socket(host: str, port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    except OSError:
        pass
    sock.bind((host, port))
    sock.settimeout(1.0)
    return sock


def udp_telemetry_loop() -> None:
    sock = _open_udp_socket(settings.UDP_BIND_HOST, settings.UDP_TELEMETRY_PORT)
    log(f"udp telemetry listening on {settings.UDP_BIND_HOST}:{settings.UDP_TELEMETRY_PORT}")
    last_seen = 0.0
    try:
        while not STOP.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                if last_seen and time.time() - last_seen > 20:
                    with STATE_LOCK:
                        STATE["status"]["agent"] = False
                        STATE["status"]["capture"] = False
                continue
            except OSError:
                break
            if addr[0] != ROUTER_IP:
                continue
            now = time.time()
            last_seen = now
            with STATE_LOCK:
                STATE["status"]["agent"] = True
                STATE["status"]["agent_ts"] = now
            for raw in data.splitlines():
                line = raw.decode("utf-8", "ignore").strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                if ev.get("t") == "ping":
                    alive = bool(ev.get("capture"))
                    with STATE_LOCK:
                        STATE["status"]["capture"] = alive
                        STATE["status"]["capture_ts"] = now if alive else STATE["status"].get("capture_ts", 0)
                EVENT_QUEUE.put(("agent", ev))
    finally:
        sock.close()
        with STATE_LOCK:
            STATE["status"]["agent"] = False


def udp_capture_loop() -> None:
    sock = _open_udp_socket(settings.UDP_BIND_HOST, settings.UDP_CAPTURE_PORT)
    log(f"udp capture listening on {settings.UDP_BIND_HOST}:{settings.UDP_CAPTURE_PORT}")
    try:
        while not STOP.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if addr[0] != ROUTER_IP:
                continue
            now = time.time()
            with STATE_LOCK:
                STATE["status"]["capture_ts"] = now
            parsed = parse_pcap_datagram(data)
            if parsed:
                EVENT_QUEUE.put(parsed)
    finally:
        sock.close()


def consumer_loop() -> None:
    while not STOP.is_set():
        try:
            kind, ev = EVENT_QUEUE.get(timeout=0.5)
        except queue.Empty:
            continue
        try:
            process_event(kind, ev)
        except Exception:
            log("process_event error: " + traceback.format_exc().splitlines()[-1])


TZ_OFFSET = -time.timezone
RANGE_CHOICES = (600, 3600, 21600, 86400)
ACTIVITY_CHOICES = (600, 3600, 21600, 86400)


def _is_ip_literal(value: Any) -> bool:
    try:
        ipaddress.ip_address(str(value or ""))
        return True
    except ValueError:
        return False


def meaningful_hostname(hostname: str | None, mac: str | None) -> str | None:
    if not hostname:
        return None
    h = hostname.strip()
    if not h or h == "*":
        return None
    if mac and h.lower() == mac.lower().replace(":", ""):
        return None
    if len(h) == 12 and all(c in "0123456789abcdef" for c in h.lower()):
        return None
    return h


def local_day_range(date_str: str | None) -> tuple[str, int, int]:
    today = time.strftime("%Y-%m-%d")
    if not date_str:
        date_str = today
    try:
        t = time.strptime(date_str, "%Y-%m-%d")
    except Exception:
        date_str = today
        t = time.strptime(date_str, "%Y-%m-%d")
    start = int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0, -1)))
    return date_str, start, start + 86400


def pick_window(value: str | None, default: int, choices: tuple[int, ...]) -> int:
    try:
        v = int(value or default)
    except Exception:
        return default
    return max(60, min(86400, v))


def downsample_metrics(start: int, end: int) -> list[dict[str, Any]]:
    span = max(60, end - start)
    if span <= RAW_RETENTION:
        bucket = max(2, int(span / 300))
        with DB_LOCK:
            rows = DB.execute(
                f"SELECT (ts / {bucket}) * {bucket} AS b, AVG(cpu) AS cpu, AVG(mem_pct) AS mem, AVG(load1) AS load1 "
                "FROM system_metrics WHERE ts >= ? AND ts <= ? GROUP BY b ORDER BY b",
                (start, end),
            ).fetchall()
        return [
            {
                "ts": int(r["b"]),
                "cpu": round(float(r["cpu"] or 0), 2),
                "mem": round(float(r["mem"] or 0), 2),
                "load1": round(float(r["load1"] or 0), 2),
            }
            for r in rows
        ]
    points = []
    with DB_LOCK:
        rows = DB.execute(
            "SELECT hour_ts, cpu_avg, mem_avg, load1_avg FROM metrics_hourly "
            "WHERE hour_ts >= ? AND hour_ts <= ? ORDER BY hour_ts",
            (start, end),
        ).fetchall()
        for r in rows:
            points.append({
                "ts": int(r["hour_ts"]),
                "cpu": round(float(r["cpu_avg"] or 0), 2),
                "mem": round(float(r["mem_avg"] or 0), 2),
                "load1": round(float(r["load1_avg"] or 0), 2),
            })
        current_hour = (int(time.time()) // 3600) * 3600
        if start <= current_hour <= end:
            r = DB.execute(
                "SELECT COUNT(*) AS n, AVG(cpu) AS cpu, AVG(mem_pct) AS mem, AVG(load1) AS load1 "
                "FROM system_metrics WHERE ts >= ? AND ts <= ?",
                (current_hour, end),
            ).fetchone()
            if r and r["n"]:
                points.append({
                    "ts": current_hour,
                    "cpu": round(float(r["cpu"] or 0), 2),
                    "mem": round(float(r["mem"] or 0), 2),
                    "load1": round(float(r["load1"] or 0), 2),
                })
    points.sort(key=lambda x: x["ts"])
    return points


def online_series(from_ts: int, to_ts: int) -> list[dict[str, Any]]:
    span = max(1, to_ts - from_ts)
    bucket = max(1, int(span / 280 / 60))
    start_minute = from_ts // 60
    end_minute = to_ts // 60
    with DB_LOCK:
        rows = DB.execute(
            f"SELECT (minute / {bucket}) * {bucket} AS b, MAX(count) AS c FROM online_minute "
            "WHERE minute >= ? AND minute <= ? GROUP BY b ORDER BY b",
            (start_minute, end_minute),
        ).fetchall()
    return [{"ts": int(r["b"] * 60), "count": int(r["c"] or 0)} for r in rows]


def traffic_by_mac(start: int, end: int, device_mac: str | None = None, use_raw: bool = False) -> dict[str, tuple[int, int]]:
    result: dict[str, list[int]] = {}
    with DB_LOCK:
        if use_raw:
            if device_mac:
                rows = DB.execute(
                    "SELECT mac, SUM(up) AS up, SUM(down) AS down FROM traffic_10s "
                    "WHERE ts >= ? AND ts < ? AND mac=? GROUP BY mac",
                    (start, end, device_mac),
                ).fetchall()
            else:
                rows = DB.execute(
                    "SELECT mac, SUM(up) AS up, SUM(down) AS down FROM traffic_10s "
                    "WHERE ts >= ? AND ts < ? GROUP BY mac",
                    (start, end),
                ).fetchall()
            for r in rows:
                result[r["mac"]] = [int(r["up"] or 0), int(r["down"] or 0)]
            return {mac: (vals[0], vals[1]) for mac, vals in result.items()}
        cut = last_compacted_end()
        hourly_end = min(end, cut) if cut > 0 else 0
        if hourly_end > start:
            if device_mac:
                rows = DB.execute(
                    "SELECT mac, SUM(up) AS up, SUM(down) AS down FROM traffic_hourly "
                    "WHERE hour_ts >= ? AND hour_ts < ? AND mac=? GROUP BY mac",
                    (start, hourly_end, device_mac),
                ).fetchall()
            else:
                rows = DB.execute(
                    "SELECT mac, SUM(up) AS up, SUM(down) AS down FROM traffic_hourly "
                    "WHERE hour_ts >= ? AND hour_ts < ? GROUP BY mac",
                    (start, hourly_end),
                ).fetchall()
            for r in rows:
                cur = result.setdefault(r["mac"], [0, 0])
                cur[0] += int(r["up"] or 0)
                cur[1] += int(r["down"] or 0)
        minute_start = max(start, cut)
        if minute_start < end:
            if device_mac:
                rows = DB.execute(
                    "SELECT mac, SUM(up) AS up, SUM(down) AS down FROM traffic_minute "
                    "WHERE minute * 60 >= ? AND minute * 60 < ? AND mac=? GROUP BY mac",
                    (minute_start, end, device_mac),
                ).fetchall()
            else:
                rows = DB.execute(
                    "SELECT mac, SUM(up) AS up, SUM(down) AS down FROM traffic_minute "
                    "WHERE minute * 60 >= ? AND minute * 60 < ? GROUP BY mac",
                    (minute_start, end),
                ).fetchall()
            for r in rows:
                cur = result.setdefault(r["mac"], [0, 0])
                cur[0] += int(r["up"] or 0)
                cur[1] += int(r["down"] or 0)
    return {mac: (vals[0], vals[1]) for mac, vals in result.items()}


def traffic_hour_points(start: int, end: int, device_mac: str | None = None) -> dict[int, tuple[int, int]]:
    result: dict[int, list[int]] = {}
    with DB_LOCK:
        cut = last_compacted_end()
        hourly_end = min(end, cut) if cut > 0 else 0
        if hourly_end > start:
            if device_mac:
                rows = DB.execute(
                    "SELECT hour_ts AS h, SUM(up) AS up, SUM(down) AS down FROM traffic_hourly "
                    "WHERE hour_ts >= ? AND hour_ts < ? AND mac=? GROUP BY hour_ts",
                    (start, hourly_end, device_mac),
                ).fetchall()
            else:
                rows = DB.execute(
                    "SELECT hour_ts AS h, SUM(up) AS up, SUM(down) AS down FROM traffic_hourly "
                    "WHERE hour_ts >= ? AND hour_ts < ? GROUP BY hour_ts",
                    (start, hourly_end),
                ).fetchall()
            for r in rows:
                h = int(r["h"])
                cur = result.setdefault(h, [0, 0])
                cur[0] += int(r["up"] or 0)
                cur[1] += int(r["down"] or 0)
        minute_start = max(start, cut)
        if minute_start < end:
            if device_mac:
                rows = DB.execute(
                    "SELECT CAST((minute * 60) / 3600 AS INTEGER) * 3600 AS h, SUM(up) AS up, SUM(down) AS down "
                    "FROM traffic_minute WHERE minute * 60 >= ? AND minute * 60 < ? AND mac=? GROUP BY h",
                    (minute_start, end, device_mac),
                ).fetchall()
            else:
                rows = DB.execute(
                    "SELECT CAST((minute * 60) / 3600 AS INTEGER) * 3600 AS h, SUM(up) AS up, SUM(down) AS down "
                    "FROM traffic_minute WHERE minute * 60 >= ? AND minute * 60 < ? GROUP BY h",
                    (minute_start, end),
                ).fetchall()
            for r in rows:
                h = int(r["h"])
                cur = result.setdefault(h, [0, 0])
                cur[0] += int(r["up"] or 0)
                cur[1] += int(r["down"] or 0)
    return {h: (vals[0], vals[1]) for h, vals in result.items()}


def traffic_day_payload(date_str: str | None) -> dict[str, Any]:
    date_str, day_start, day_end = local_day_range(date_str)
    hour_map = traffic_hour_points(day_start, day_end)
    dev_map = traffic_by_mac(day_start, day_end)
    days_start = day_end - 14 * 86400
    day_map: dict[int, list[int]] = {}
    online_day_map: dict[int, tuple[float, int]] = {}
    with DB_LOCK:
        cut = last_compacted_end()
        hourly_end = min(day_end, cut) if cut > 0 else 0
        if hourly_end > days_start:
            rows = DB.execute(
                f"SELECT CAST((hour_ts + {TZ_OFFSET}) / 86400 AS INTEGER) AS d, SUM(up) AS up, SUM(down) AS down "
                "FROM traffic_hourly WHERE hour_ts >= ? AND hour_ts < ? GROUP BY d",
                (days_start, hourly_end),
            ).fetchall()
            for r in rows:
                d = int(r["d"])
                cur = day_map.setdefault(d, [0, 0])
                cur[0] += int(r["up"] or 0)
                cur[1] += int(r["down"] or 0)
        minute_start = max(days_start, cut)
        if minute_start < day_end:
            rows = DB.execute(
                f"SELECT CAST((minute * 60 + {TZ_OFFSET}) / 86400 AS INTEGER) AS d, SUM(up) AS up, SUM(down) AS down "
                "FROM traffic_minute WHERE minute * 60 >= ? AND minute * 60 < ? GROUP BY d",
                (minute_start, day_end),
            ).fetchall()
            for r in rows:
                d = int(r["d"])
                cur = day_map.setdefault(d, [0, 0])
                cur[0] += int(r["up"] or 0)
                cur[1] += int(r["down"] or 0)
        online_rows = DB.execute(
            f"SELECT CAST((minute * 60 + {TZ_OFFSET}) / 86400 AS INTEGER) AS d, "
            "AVG(count) AS avg_count, MAX(count) AS max_count FROM online_minute "
            "WHERE minute * 60 >= ? AND minute * 60 < ? GROUP BY d",
            (days_start, day_end),
        ).fetchall()
        for r in online_rows:
            online_day_map[int(r["d"])] = (float(r["avg_count"] or 0), int(r["max_count"] or 0))
    hours = [{"hour": h, "up": 0, "down": 0} for h in range(24)]
    for h, (up, down) in hour_map.items():
        idx = int((h - day_start) // 3600)
        if 0 <= idx < 24:
            hours[idx]["up"] += up
            hours[idx]["down"] += down
    days = []
    for i in range(13, -1, -1):
        start = day_end - (i + 1) * 86400
        d = int((start + TZ_OFFSET) // 86400)
        up, down = day_map.get(d, [0, 0])
        online_avg, online_peak = online_day_map.get(d, (0.0, 0))
        days.append({
            "ts": int(start),
            "date": time.strftime("%Y-%m-%d", time.localtime(start)),
            "up": up,
            "down": down,
            "online_avg": round(online_avg, 1),
            "online_peak": online_peak,
        })
    total_up = sum(h["up"] for h in hours)
    total_down = sum(h["down"] for h in hours)
    return {
        "date": date_str,
        "total_up": total_up,
        "total_down": total_down,
        "hours": hours,
        "devices": [{"mac": mac, "up": vals[0], "down": vals[1]} for mac, vals in dev_map.items()],
        "days": days,
    }


def sessions_from_table(now: int, from_ts: int, to_ts: int, selected: sqlite3.Row | None) -> list[dict[str, Any]]:
    sql = "SELECT * FROM site_sessions WHERE end_ts >= ? AND start_ts < ?"
    args: list[Any] = [from_ts, to_ts]
    if selected is not None:
        sql += " AND (mac=? OR client_ip=?)"
        args.extend([selected["mac"], selected["ip"]])
    sql += " ORDER BY end_ts DESC, hits DESC LIMIT 5000"
    with DB_LOCK:
        rows = DB.execute(sql, args).fetchall()
    result = []
    for r in rows:
        sources = _safe_json(r["sources"], [])
        if not isinstance(sources, list):
            sources = []
        has_net = any(x in ("tls", "http", "tcp") for x in sources)
        raw_end = int(r["end_ts"] or 0)
        start_ts = max(int(r["start_ts"] or 0), from_ts)
        end_ts = min(raw_end, to_ts)
        if end_ts < from_ts or start_ts > to_ts:
            continue
        ongoing = (now - raw_end) <= (60 if has_net else 30) and to_ts >= now - 5
        if ongoing:
            end_ts = to_ts
        domains = _safe_json(r["domains"], {})
        if not isinstance(domains, dict):
            domains = {}
        domain_list = [d for d, _ in sorted(domains.items(), key=lambda kv: -int(kv[1]))[:4]]
        ips = _safe_json(r["ips"], [])
        if not isinstance(ips, list):
            ips = []
        result.append({
            "key": f"session:{r['id']}",
            "mac": r["mac"],
            "client_ip": r["client_ip"],
            "service": r["service"],
            "category": r["category"],
            "start_ts": start_ts,
            "end_ts": end_ts,
            "ongoing": ongoing,
            "hits": int(r["hits"] or 0),
            "sources": sorted(sources),
            "domains": domain_list,
            "ips": sorted(str(x) for x in ips)[:3],
            "detail": r["detail"] or "",
            "duration": max(0, end_ts - start_ts),
        })
    result.sort(key=lambda x: (0 if x["ongoing"] else 1, -x["end_ts"], -x["hits"]))
    return result[:2000]


def traffic_series_payload(mode: str, from_ts: int, to_ts: int, device_mac: str | None) -> dict[str, Any]:
    span = max(1, to_ts - from_ts)
    if mode == "day" or span > RAW_RETENTION:
        bucket = 3600
        data = traffic_hour_points(from_ts, to_ts, device_mac)
        points = []
        if mode == "day":
            for h in range(24):
                ts = from_ts + h * 3600
                if ts >= to_ts:
                    break
                up, down = data.get(ts, (0, 0))
                points.append({"ts": ts, "up": up, "down": down})
        else:
            b = (from_ts // 3600) * 3600
            guard = 0
            while b < to_ts and guard < 400:
                ts = max(b, from_ts)
                up, down = data.get(b, (0, 0))
                points.append({"ts": ts, "up": up, "down": down})
                b += 3600
                guard += 1
    else:
        raw_bucket = int(math.ceil(span / 120 / 10.0) * 10)
        bucket = max(10, raw_bucket)
        with DB_LOCK:
            if device_mac:
                rows = DB.execute(
                    f"SELECT CAST(ts / {bucket} AS INTEGER) * {bucket} AS b, SUM(up) AS up, SUM(down) AS down "
                    "FROM traffic_10s WHERE ts + 10 > ? AND ts < ? AND mac=? GROUP BY b",
                    (from_ts, to_ts, device_mac),
                ).fetchall()
            else:
                rows = DB.execute(
                    f"SELECT CAST(ts / {bucket} AS INTEGER) * {bucket} AS b, SUM(up) AS up, SUM(down) AS down "
                    "FROM traffic_10s WHERE ts + 10 > ? AND ts < ? GROUP BY b",
                    (from_ts, to_ts),
                ).fetchall()
        data = {int(r["b"]): (int(r["up"] or 0), int(r["down"] or 0)) for r in rows}
        points = []
        b = (from_ts // bucket) * bucket
        guard = 0
        while b < to_ts and guard < 400:
            ts = max(b, from_ts)
            up, down = data.get(b, (0, 0))
            points.append({"ts": ts, "up": up, "down": down})
            b += bucket
            guard += 1
    total_up = sum(p["up"] for p in points)
    total_down = sum(p["down"] for p in points)
    return {
        "mode": mode,
        "from": from_ts,
        "to": to_ts,
        "bucket": bucket,
        "points": points,
        "total_up": total_up,
        "total_down": total_down,
    }


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    cleaned = sorted((int(a), int(b) if int(b) > int(a) else int(a) + 1) for a, b in intervals)
    if not cleaned:
        return []
    merged = [cleaned[0]]
    for start, end in cleaned[1:]:
        last_s, last_e = merged[-1]
        if start <= last_e:
            merged[-1] = (last_s, max(last_e, end))
        else:
            merged.append((start, end))
    return merged


def attribute_service_traffic(from_ts: int, to_ts: int, now: int, device_mac: str | None = None) -> dict[str, Any]:
    with DB_LOCK:
        if device_mac:
            dev_rows = DB.execute("SELECT mac, ip FROM devices WHERE mac=?", (device_mac,)).fetchall()
            selected_ip = next((r["ip"] for r in dev_rows if r["mac"] == device_mac), None)
            rows = DB.execute(
                "SELECT * FROM site_sessions WHERE end_ts >= ? AND start_ts < ? AND (mac=? OR client_ip=?)",
                (from_ts, to_ts, device_mac, selected_ip or ""),
            ).fetchall()
        else:
            dev_rows = DB.execute("SELECT mac, ip FROM devices").fetchall()
            rows = DB.execute(
                "SELECT * FROM site_sessions WHERE end_ts >= ? AND start_ts < ?",
                (from_ts, to_ts),
            ).fetchall()
    ip_to_mac = {r["ip"]: r["mac"] for r in dev_rows if r["ip"]}
    by_dev: dict[str, dict[str, list[tuple[int, int]]]] = {}
    for r in rows:
        mac = r["mac"] or ip_to_mac.get(r["client_ip"] or "")
        if not mac:
            continue
        if device_mac and mac != device_mac:
            continue
        start_ts = max(int(r["start_ts"] or 0), from_ts)
        end_ts = min(int(r["end_ts"] or 0), to_ts)
        if end_ts <= start_ts:
            end_ts = start_ts + 1
        by_dev.setdefault(mac, {}).setdefault(r["service"], []).append((start_ts, end_ts))

    device_service: dict[tuple[str, str], dict[str, int]] = {}

    def split_ints(value: int, count: int) -> list[int]:
        base, rem = divmod(int(value), count)
        return [base + (1 if i < rem else 0) for i in range(count)]

    def add_split(mac: str, active: list[str], up: int, down: int) -> None:
        ordered = sorted(active)
        up_parts = split_ints(up, len(ordered))
        down_parts = split_ints(down, len(ordered))
        for i, service in enumerate(ordered):
            cur = device_service.setdefault((mac, service), {"up": 0, "down": 0})
            cur["up"] += up_parts[i]
            cur["down"] += down_parts[i]

    raw_ok = from_ts >= now - RAW_RETENTION - 120
    if raw_ok:
        slot_maps: dict[str, dict[int, set[str]]] = {}
        for mac, services in by_dev.items():
            slots: dict[int, set[str]] = {}
            for service, intervals in services.items():
                for s, e in _merge_intervals(intervals):
                    b = (s // 10) * 10
                    while b < e:
                        if b + 10 > s:
                            slots.setdefault(b // 10, set()).add(service)
                        b += 10
            slot_maps[mac] = slots
        with DB_LOCK:
            for mac in by_dev:
                rows_t = DB.execute(
                    "SELECT ts, up, down FROM traffic_10s WHERE mac=? AND ts + 10 > ? AND ts < ?",
                    (mac, from_ts, to_ts),
                ).fetchall()
                slots = slot_maps.get(mac, {})
                for r in rows_t:
                    active = slots.get(int(r["ts"]) // 10)
                    if not active:
                        continue
                    add_split(mac, list(active), int(r["up"] or 0), int(r["down"] or 0))
    else:
        with DB_LOCK:
            cut = last_compacted_end()
            for mac, services in by_dev.items():
                merged = {svc: _merge_intervals(iv) for svc, iv in services.items()}

                def active_services(a: int, b: int) -> list[str]:
                    res = []
                    for svc, ivs in merged.items():
                        for s, e in ivs:
                            if s < b and e > a:
                                res.append(svc)
                                break
                    return res

                h_end = min(to_ts, cut) if cut > 0 else 0
                if h_end > from_ts:
                    hrows = DB.execute(
                        "SELECT hour_ts, up, down FROM traffic_hourly WHERE mac=? AND hour_ts >= ? AND hour_ts < ?",
                        (mac, from_ts, h_end),
                    ).fetchall()
                    for r in hrows:
                        h = int(r["hour_ts"])
                        active = active_services(max(h, from_ts), min(h + 3600, to_ts))
                        if not active:
                            continue
                        add_split(mac, active, int(r["up"] or 0), int(r["down"] or 0))
                m_start = max(from_ts, cut)
                if m_start < to_ts:
                    mrows = DB.execute(
                        "SELECT minute, up, down FROM traffic_minute WHERE mac=? AND minute * 60 >= ? AND minute * 60 < ?",
                        (mac, m_start, to_ts),
                    ).fetchall()
                    for r in mrows:
                        ms = int(r["minute"]) * 60
                        active = active_services(ms, ms + 60)
                        if not active:
                            continue
                        add_split(mac, active, int(r["up"] or 0), int(r["down"] or 0))

    service_totals: dict[str, dict[str, int]] = {}
    for (mac, service), vals in device_service.items():
        up = int(vals["up"])
        down = int(vals["down"])
        cur = service_totals.setdefault(service, {"up": 0, "down": 0, "total": 0})
        cur["up"] += up
        cur["down"] += down
        cur["total"] += up + down
    return {"services": service_totals, "device_service": device_service}


def _split_weighted(total: int, weights: list[int]) -> list[int]:
    total = int(total)
    if total <= 0 or not weights:
        return [0] * len(weights)
    weight_sum = sum(max(0, int(w)) for w in weights)
    if weight_sum <= 0:
        return [0] * len(weights)
    out = [total * max(0, int(w)) // weight_sum for w in weights]
    remainder = total - sum(out)
    for i in range(remainder):
        out[i % len(out)] += 1
    return out


def blend_flow_attribution(flow_attr: dict[str, Any], time_attr: dict[str, Any]) -> dict[str, Any]:
    flow_ds = flow_attr.get("device_service") or {}
    time_ds = time_attr.get("device_service") or {}
    blended: dict[tuple[str, str], dict[str, int]] = {
        (mac, service): {"up": int(vals.get("up") or 0), "down": int(vals.get("down") or 0)}
        for (mac, service), vals in flow_ds.items()
    }
    flow_by_mac: dict[str, list[int]] = {}
    for (mac, _service), vals in flow_ds.items():
        cur = flow_by_mac.setdefault(mac, [0, 0])
        cur[0] += int(vals.get("up") or 0)
        cur[1] += int(vals.get("down") or 0)
    time_by_mac: dict[str, list[tuple[str, dict[str, int]]]] = {}
    for (mac, service), vals in time_ds.items():
        time_by_mac.setdefault(mac, []).append((service, vals))
    for mac, items in time_by_mac.items():
        t_up = sum(int(v.get("up") or 0) for _s, v in items)
        t_down = sum(int(v.get("down") or 0) for _s, v in items)
        f_up, f_down = flow_by_mac.get(mac, [0, 0])
        res_up = max(0, t_up - f_up)
        res_down = max(0, t_down - f_down)
        if res_up <= 0 and res_down <= 0:
            continue
        up_parts = _split_weighted(res_up, [int(v.get("up") or 0) for _s, v in items])
        down_parts = _split_weighted(res_down, [int(v.get("down") or 0) for _s, v in items])
        for i, (service, _vals) in enumerate(items):
            cur = blended.setdefault((mac, service), {"up": 0, "down": 0})
            cur["up"] += up_parts[i]
            cur["down"] += down_parts[i]
    service_totals: dict[str, dict[str, int]] = {}
    device_service: dict[tuple[str, str], dict[str, int]] = {}
    for (mac, service), vals in blended.items():
        up = int(vals.get("up") or 0)
        down = int(vals.get("down") or 0)
        if up <= 0 and down <= 0:
            continue
        device_service[(mac, service)] = {"up": up, "down": down, "total": up + down}
        cur = service_totals.setdefault(service, {"up": 0, "down": 0, "total": 0})
        cur["up"] += up
        cur["down"] += down
        cur["total"] += up + down
    return {"services": service_totals, "device_service": device_service}


def site_payload(params: dict[str, list[str]]) -> dict[str, Any]:
    service = (params.get("service") or [""])[0].strip()
    if not service:
        raise ValueError("missing service")
    now = int(time.time())
    mode, from_ts, to_ts = parse_activity_range(params, now)
    window = to_ts - from_ts
    with DB_LOCK:
        rows = DB.execute(
            "SELECT * FROM site_sessions WHERE service=? AND end_ts >= ? AND start_ts < ? ORDER BY start_ts ASC",
            (service, from_ts, to_ts),
        ).fetchall()
        dev_rows = {r["mac"]: r for r in DB.execute("SELECT * FROM devices").fetchall()}
        aliases = {
            r["mac"]: r["alias"]
            for r in DB.execute("SELECT mac, alias FROM device_aliases").fetchall()
            if r["alias"]
        }
        ip_to_mac = {r["ip"]: r["mac"] for r in DB.execute("SELECT mac, ip FROM devices WHERE ip IS NOT NULL").fetchall()}
    raw_mode = from_ts >= now - RAW_RETENTION - 120
    window_traffic = traffic_by_mac(from_ts, to_ts, use_raw=raw_mode)
    time_attr = attribute_service_traffic(from_ts, to_ts, now)
    flow_attr = flow_service_traffic(from_ts, to_ts, now)
    if flow_attr["has_data"]:
        attribution = blend_flow_attribution(flow_attr, time_attr)["device_service"]
    else:
        attribution = time_attr["device_service"]

    groups: dict[str, dict[str, Any]] = {}
    category = enrich.category_for_service(service)
    for r in rows:
        raw_start = int(r["start_ts"] or 0)
        raw_end = int(r["end_ts"] or raw_start)
        start_ts = max(raw_start, from_ts)
        end_ts = min(raw_end, to_ts)
        if end_ts < from_ts or start_ts > to_ts:
            continue
        sources = _safe_json(r["sources"], [])
        if not isinstance(sources, list):
            sources = []
        has_net = any(x in ("tls", "http", "tcp") for x in sources)
        ongoing = (now - raw_end) <= (60 if has_net else 30) and to_ts >= now - 5
        if ongoing:
            end_ts = to_ts
        client_ip = r["client_ip"] or ""
        mac = r["mac"] or ip_to_mac.get(client_ip)
        devkey = r["devkey"] or mac or client_ip or "unknown"
        group = groups.get(devkey)
        if group is None:
            group = {
                "devkey": devkey,
                "mac": mac,
                "client_ip": client_ip,
                "service": service,
                "category": r["category"] or category,
                "sessions": [],
                "hits": 0,
                "domains": {},
            }
            groups[devkey] = group
        if not group["mac"] and mac:
            group["mac"] = mac
        group["sessions"].append({
            "start_ts": start_ts,
            "end_ts": end_ts,
            "ongoing": ongoing,
            "hits": int(r["hits"] or 0),
        })
        group["hits"] += int(r["hits"] or 0)
        domains = _safe_json(r["domains"], {})
        if isinstance(domains, dict):
            for dom, cnt in domains.items():
                group["domains"][dom] = group["domains"].get(dom, 0) + int(cnt or 0)

    devices_out = []
    for group in groups.values():
        mac = group.get("mac")
        dev = dev_rows.get(mac) if mac else None
        raw_hostname = dev["hostname"] if dev else None
        hostname = meaningful_hostname(raw_hostname, mac)
        alias = aliases.get(mac) if mac else None
        info = enrich.enrich_device(mac, hostname, alias)
        auto_type = info.get("device_type") or "unknown"
        override = dev["type_override"] if dev else None
        display = alias or hostname or (dev["ip"] if dev and dev["ip"] else None) or group["client_ip"] or mac or "Unknown"
        wu, wd = window_traffic.get(mac, (0, 0)) if mac else (0, 0)
        est = attribution.get((mac, service), {}) if mac else {}
        est_up = int(est.get("up") or 0)
        est_down = int(est.get("down") or 0)
        if est_up > wu:
            est_up = wu
        if est_down > wd:
            est_down = wd
        domains_sorted = sorted(group["domains"].items(), key=lambda kv: -kv[1])
        devices_out.append({
            "devkey": group["devkey"],
            "mac": mac,
            "client_ip": group["client_ip"],
            "ip": dev["ip"] if dev else group["client_ip"],
            "display": display,
            "alias": alias,
            "vendor": info.get("vendor"),
            "device_type": override or auto_type,
            "online": bool(dev and (dev["last_seen"] or 0) >= now - 120),
            "sessions": sorted(group["sessions"], key=lambda x: x["start_ts"]),
            "session_count": len(group["sessions"]),
            "hits": group["hits"],
            "estimated_up": est_up,
            "estimated_down": est_down,
            "window_up": wu,
            "window_down": wd,
            "domains": [d for d, _ in domains_sorted[:5]],
        })
    devices_out.sort(key=lambda d: (-(d["estimated_up"] + d["estimated_down"]), -d["hits"], d["display"]))
    return {
        "now": now,
        "service": service,
        "category": category,
        "activity": {"mode": mode, "window": window, "from": from_ts, "to": to_ts},
        "device_count": len(devices_out),
        "session_count": sum(d["session_count"] for d in devices_out),
        "total_hits": sum(d["hits"] for d in devices_out),
        "traffic_note": "Site traffic is an estimated share of device traffic during visit intervals, split across services active at the same time.",
        "devices": devices_out,
    }


def flow_service_traffic(from_ts: int, to_ts: int, now: int, device_mac: str | None = None) -> dict[str, Any]:
    totals: dict[tuple[str, str], list[int]] = {}
    has_data = False
    with DB_LOCK:
        raw_mode = from_ts >= now - RAW_RETENTION - 120
        if raw_mode:
            if DB.execute(
                "SELECT 1 FROM site_traffic_10s WHERE ts + 10 > ? AND ts < ? LIMIT 1", (from_ts, to_ts)
            ).fetchone() is not None:
                has_data = True
            if device_mac:
                rows = DB.execute(
                    "SELECT mac, service, SUM(up) AS up, SUM(down) AS down FROM site_traffic_10s "
                    "WHERE ts + 10 > ? AND ts < ? AND mac=? GROUP BY mac, service",
                    (from_ts, to_ts, device_mac),
                ).fetchall()
            else:
                rows = DB.execute(
                    "SELECT mac, service, SUM(up) AS up, SUM(down) AS down FROM site_traffic_10s "
                    "WHERE ts + 10 > ? AND ts < ? GROUP BY mac, service",
                    (from_ts, to_ts),
                ).fetchall()
            for r in rows:
                key = (r["mac"], r["service"])
                agg = totals.setdefault(key, [0, 0])
                agg[0] += int(r["up"] or 0)
                agg[1] += int(r["down"] or 0)
        else:
            cut = last_compacted_end()
            h_end = min(to_ts, cut) if cut > 0 else 0
            if h_end > from_ts:
                if DB.execute(
                    "SELECT 1 FROM site_traffic_hourly WHERE hour_ts >= ? AND hour_ts < ? LIMIT 1",
                    (from_ts, h_end),
                ).fetchone() is not None:
                    has_data = True
                if device_mac:
                    rows = DB.execute(
                        "SELECT mac, service, SUM(up) AS up, SUM(down) AS down FROM site_traffic_hourly "
                        "WHERE hour_ts >= ? AND hour_ts < ? AND mac=? GROUP BY mac, service",
                        (from_ts, h_end, device_mac),
                    ).fetchall()
                else:
                    rows = DB.execute(
                        "SELECT mac, service, SUM(up) AS up, SUM(down) AS down FROM site_traffic_hourly "
                        "WHERE hour_ts >= ? AND hour_ts < ? GROUP BY mac, service",
                        (from_ts, h_end),
                    ).fetchall()
                for r in rows:
                    key = (r["mac"], r["service"])
                    agg = totals.setdefault(key, [0, 0])
                    agg[0] += int(r["up"] or 0)
                    agg[1] += int(r["down"] or 0)
            m_start = max(from_ts, cut)
            if m_start < to_ts:
                if DB.execute(
                    "SELECT 1 FROM site_traffic_10s WHERE ts >= ? AND ts < ? LIMIT 1",
                    (m_start, to_ts),
                ).fetchone() is not None:
                    has_data = True
                if device_mac:
                    rows = DB.execute(
                        "SELECT mac, service, SUM(up) AS up, SUM(down) AS down FROM site_traffic_10s "
                        "WHERE ts >= ? AND ts < ? AND mac=? GROUP BY mac, service",
                        (m_start, to_ts, device_mac),
                    ).fetchall()
                else:
                    rows = DB.execute(
                        "SELECT mac, service, SUM(up) AS up, SUM(down) AS down FROM site_traffic_10s "
                        "WHERE ts >= ? AND ts < ? GROUP BY mac, service",
                        (m_start, to_ts),
                    ).fetchall()
                for r in rows:
                    key = (r["mac"], r["service"])
                    agg = totals.setdefault(key, [0, 0])
                    agg[0] += int(r["up"] or 0)
                    agg[1] += int(r["down"] or 0)
    services: dict[str, dict[str, int]] = {}
    device_service: dict[tuple[str, str], dict[str, int]] = {}
    for (mac, service), vals in totals.items():
        up, down = vals
        device_service[(mac, service)] = {"up": up, "down": down, "total": up + down}
        cur = services.setdefault(service, {"up": 0, "down": 0, "total": 0})
        cur["up"] += up
        cur["down"] += down
        cur["total"] += up + down
    return {"services": services, "device_service": device_service, "has_data": has_data}


def estimate_service_traffic(
    sessions: list[dict[str, Any]],
    from_ts: int,
    to_ts: int,
    now: int,
    ip_to_mac: dict[str, str],
    device_mac: str | None = None,
) -> dict[str, dict[str, int]]:
    return attribute_service_traffic(from_ts, to_ts, now, device_mac=device_mac)["services"]


def parse_activity_range(params: dict[str, list[str]], now: int) -> tuple[str, int, int]:
    def first(key: str) -> str | None:
        vals = params.get(key)
        return vals[0] if vals else None

    mode = first("activity_mode") or "rolling"
    try:
        from_ts = int(first("activity_from") or "")
        to_ts = int(first("activity_to") or "")
    except Exception:
        from_ts = to_ts = None
    if mode == "day" and from_ts is not None and to_ts is not None:
        end_ts = min(to_ts, now)
        start_ts = min(from_ts, end_ts)
        return "day", start_ts, end_ts
    window = pick_window(first("activity_window"), 3600, ACTIVITY_CHOICES)
    return "rolling", now - window, now


def dashboard_payload(params: dict[str, list[str]]) -> dict[str, Any]:
    now = int(time.time())
    activity_mode, activity_from, activity_to = parse_activity_range(params, now)
    activity_window = activity_to - activity_from
    metrics_range = activity_window
    traffic_date = (params.get("traffic_date") or [None])[0]
    device_filter = (params.get("device") or [None])[0]
    activity_start = activity_from

    with DB_LOCK:
        alias_rows = DB.execute("SELECT mac, alias FROM device_aliases").fetchall()
        aliases = {r["mac"]: r["alias"] for r in alias_rows if r["alias"]}
        dev_rows = DB.execute("SELECT * FROM devices ORDER BY ip").fetchall()
        window_use_raw = activity_mode == "rolling" and activity_window <= RAW_RETENTION
        window_traffic = traffic_by_mac(activity_start, activity_to, use_raw=window_use_raw)
        window_online: dict[str, int] = {}
        m_lo = (activity_start + 59) // 60
        m_hi = (activity_to - 1) // 60
        if m_lo <= m_hi:
            window_online = {
                r["mac"]: int(r["n"] or 0) for r in DB.execute(
                    "SELECT mac, SUM(MIN(end_minute, ?) - MAX(start_minute, ?) + 1) AS n "
                    "FROM device_online_ranges WHERE end_minute >= ? AND start_minute <= ? "
                    "GROUP BY mac HAVING n > 0",
                    (m_hi, m_lo, m_lo, m_hi),
                )
            }
        window_visits = {
            r["mac"]: int(r["n"]) for r in DB.execute(
                "SELECT mac, COUNT(*) AS n FROM site_sessions WHERE end_ts >= ? AND start_ts < ? AND mac IS NOT NULL GROUP BY mac",
                (activity_start, activity_to),
            )
        }
        selected = None
        if device_filter:
            for r in dev_rows:
                if r["mac"] == device_filter:
                    selected = r
                    break
        sql_top = "SELECT service, SUM(hits) AS hits FROM site_sessions WHERE end_ts >= ? AND start_ts < ?"
        top_args: list[Any] = [activity_start, activity_to]
        if selected:
            sql_top += " AND (mac=? OR client_ip=?)"
            top_args.extend([selected["mac"], selected["ip"]])
        sql_top += " GROUP BY service ORDER BY hits DESC LIMIT 10"
        top_rows = DB.execute(sql_top, top_args).fetchall()
        err_rows = DB.execute(
            "SELECT * FROM sys_errors ORDER BY last_ts DESC, id DESC LIMIT 60"
        ).fetchall()
        reboot_rows = DB.execute(
            "SELECT boot_ts, detected_ts, boot_id, uptime FROM router_reboots ORDER BY boot_ts DESC LIMIT 30"
        ).fetchall()
        latest_sys = DB.execute("SELECT * FROM system_metrics ORDER BY ts DESC LIMIT 1").fetchone()

    with STATE_LOCK:
        rates_snapshot = {k: list(v) for k, v in STATE["rates"].items()}
    devices = []
    for r in dev_rows:
        mac = r["mac"]
        ring = rates_snapshot.get(mac, [])
        up_rate = sum(x[1] for x in ring)
        down_rate = sum(x[2] for x in ring)
        if ring:
            span = max(1.0, min(15.0, time.time() - ring[0][0]))
            up_rate = int(up_rate / span)
            down_rate = int(down_rate / span)
        wu, wd = window_traffic.get(mac, (0, 0))
        hostname = meaningful_hostname(r["hostname"], mac)
        alias = aliases.get(mac)
        info = enrich.enrich_device(mac, hostname, alias)
        auto_type = info.get("device_type") or "unknown"
        override = r["type_override"]
        devices.append({
            "mac": mac,
            "ip": r["ip"],
            "hostname": hostname,
            "raw_hostname": r["hostname"],
            "alias": alias,
            "model": r["model"],
            "notes": r["notes"],
            "type_override": override,
            "vendor": info.get("vendor"),
            "auto_type": auto_type,
            "device_type": override or auto_type,
            "display": alias or hostname or r["ip"] or mac,
            "iface": r["iface"],
            "link": r["link"],
            "online": (r["last_seen"] or 0) >= now - 120,
            "last_seen": r["last_seen"],
            "up_total": r["up_total"] or 0,
            "down_total": r["down_total"] or 0,
            "up_rate": up_rate,
            "down_rate": down_rate,
            "window_up": wu,
            "window_down": wd,
            "window_online_minutes": window_online.get(mac, 0),
            "window_visits": window_visits.get(mac, 0),
        })
    for d in devices:
        d["active_in_window"] = bool(
            d["online"]
            or (d["window_down"] + d["window_up"]) > 0
            or d["window_visits"] > 0
            or d["window_online_minutes"] > 0
        )
    devices = [d for d in devices if d["active_in_window"]]
    devices.sort(key=lambda d: (
        -(d["window_down"] + d["window_up"]),
        0 if d["online"] else 1,
        -(d["down_rate"] + d["up_rate"]),
        d["ip"] or "",
    ))

    sessions = sessions_from_table(now, activity_from, activity_to, selected)
    ip_to_mac_dash = {r["ip"]: r["mac"] for r in dev_rows if r["ip"] and r["mac"]}
    selected_mac = selected["mac"] if selected else None
    time_attr = attribute_service_traffic(
        activity_from, activity_to, now, device_mac=selected_mac
    )
    flow_attr = flow_service_traffic(activity_from, activity_to, now, selected_mac)
    if flow_attr["has_data"]:
        site_traffic = blend_flow_attribution(flow_attr, time_attr)["services"]
    else:
        site_traffic = time_attr["services"]
    traffic_series = traffic_series_payload(activity_mode, activity_from, activity_to, selected_mac)
    attr_up = sum(v["up"] for v in site_traffic.values())
    attr_down = sum(v["down"] for v in site_traffic.values())
    total_up = int(traffic_series.get("total_up") or 0)
    total_down = int(traffic_series.get("total_down") or 0)
    if attr_up > total_up or attr_down > total_down:
        up_scale = (total_up / attr_up) if attr_up > total_up and attr_up > 0 else 1.0
        down_scale = (total_down / attr_down) if attr_down > total_down and attr_down > 0 else 1.0
        scaled: dict[str, dict[str, int]] = {}
        for name, vals in site_traffic.items():
            su = int(vals["up"] * up_scale) if attr_up > total_up else int(vals["up"])
            sd = int(vals["down"] * down_scale) if attr_down > total_down else int(vals["down"])
            if su or sd:
                scaled[name] = {"up": su, "down": sd, "total": su + sd}
        site_traffic = scaled
        attr_up = sum(v["up"] for v in site_traffic.values())
        attr_down = sum(v["down"] for v in site_traffic.values())
    residual_up = max(0, traffic_series["total_up"] - attr_up)
    residual_down = max(0, traffic_series["total_down"] - attr_down)
    if residual_up or residual_down:
        site_traffic["__other__"] = {
            "up": residual_up,
            "down": residual_down,
            "total": residual_up + residual_down,
        }

    metrics_points = downsample_metrics(activity_from, activity_to)
    online_points = online_series(activity_from, activity_to)
    traffic_day = traffic_day_payload(traffic_date)

    router = None
    if latest_sys:
        router = {
            "ts": latest_sys["ts"],
            "cpu": latest_sys["cpu"],
            "cores": 2,
            "mem_pct": latest_sys["mem_pct"],
            "mem_used_kb": latest_sys["mem_used_kb"],
            "mem_total_kb": latest_sys["mem_total_kb"],
            "mem_avail_kb": latest_sys["mem_avail_kb"],
            "mem_free_kb": latest_sys["mem_free_kb"],
            "load1": latest_sys["load1"],
            "load5": latest_sys["load5"],
            "load15": latest_sys["load15"],
            "uptime": latest_sys["uptime"],
            "boot_ts": int(round(latest_sys["ts"] - latest_sys["uptime"])) if latest_sys["uptime"] is not None else None,
        }
    with STATE_LOCK:
        status = dict(STATE["status"])
        selected_mac = device_filter if selected else None
    metrics_age = None
    if status.get("metrics_ts"):
        metrics_age = int(time.time() - status["metrics_ts"])
    current_online = sum(1 for d in devices if d["online"])
    return {
        "now": now,
        "status": {
            "agent": status["agent"],
            "capture": status["capture"],
            "agent_age": int(time.time() - status["agent_ts"]) if status.get("agent_ts") else None,
            "capture_age": int(time.time() - status["capture_ts"]) if status.get("capture_ts") else None,
            "metrics_age": metrics_age,
        },
        "router": router,
        "metrics": {"range": metrics_range, "from": activity_from, "to": activity_to, "points": metrics_points},
        "online": {
            "window": activity_window,
            "from": activity_from,
            "to": activity_to,
            "points": online_points,
            "current": current_online,
            "peak": max([p["count"] for p in online_points] + [current_online]),
        },
        "traffic_day": traffic_day,
        "activity": {
            "mode": activity_mode,
            "window": activity_window,
            "from": activity_from,
            "to": activity_to,
            "device": selected_mac,
        },
        "traffic_series": traffic_series,
        "devices": devices,
        "sessions": sessions,
        "site_traffic": site_traffic,
        "top_domains": [
            {"domain": r["service"] or "未知目标", "hits": r["hits"] or 0, "category": enrich.category_for_service(r["service"])}
            for r in top_rows
            if not _is_ip_literal(r["service"])
        ],
        "reboots": [
            {
                "boot_ts": int(r["boot_ts"]),
                "detected_ts": int(r["detected_ts"] or r["boot_ts"]),
                "uptime": round(float(r["uptime"] or 0), 1),
            }
            for r in reboot_rows
        ],
        "errors": [
            {
                "id": r["id"],
                "ts": r["ts"],
                "last_ts": r["last_ts"],
                "hits": r["hits"],
                "level": r["level"],
                "source": r["source"],
                "message": r["message"],
            }
            for r in err_rows
        ],
    }


def overview_payload() -> dict[str, Any]:
    return dashboard_payload({})

class Handler(BaseHTTPRequestHandler):
    server_version = "RouterMonitor/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            try:
                body = (WEB_DIR / "index.html").read_bytes()
            except FileNotFoundError:
                self._send(404, b"not found", "text/plain; charset=utf-8")
                return
            self._send(200, body, "text/html; charset=utf-8")
            return
        if path in ("/api/dashboard", "/api/overview"):
            try:
                params = parse_qs(urlparse(self.path).query)
                payload = dashboard_payload(params)
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            except Exception as exc:
                log("dashboard error: " + traceback.format_exc().splitlines()[-1])
                body = json.dumps({"error": str(exc)}).encode("utf-8")
                self._send(500, body, "application/json; charset=utf-8")
            return
        if path == "/api/health":
            self._send(200, b'{"ok":true}', "application/json")
            return
        if path == "/api/site":
            try:
                params = parse_qs(urlparse(self.path).query)
                payload = site_payload(params)
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            except ValueError as exc:
                body = json.dumps({"error": str(exc)}).encode("utf-8")
                self._send(400, body, "application/json; charset=utf-8")
            except Exception as exc:
                log("site api error: " + traceback.format_exc().splitlines()[-1])
                body = json.dumps({"error": str(exc)}).encode("utf-8")
                self._send(500, body, "application/json; charset=utf-8")
            return
        self._send(404, b"not found", "text/plain; charset=utf-8")


    def do_POST(self) -> None:
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            self._send(400, json.dumps({"error": "invalid json"}).encode("utf-8"), "application/json; charset=utf-8")
            return
        if path == "/api/alias":
            mac = str(data.get("mac") or "").strip().lower()
            alias = str(data.get("alias") or "").strip()[:60]
            if not mac:
                self._send(400, json.dumps({"error": "missing mac"}).encode("utf-8"), "application/json; charset=utf-8")
                return
            with DB_LOCK:
                if alias:
                    DB.execute(
                        "INSERT INTO device_aliases (mac, alias, updated_at) VALUES (?,?,?) "
                        "ON CONFLICT(mac) DO UPDATE SET alias=excluded.alias, updated_at=excluded.updated_at",
                        (mac, alias, int(time.time())),
                    )
                else:
                    DB.execute("DELETE FROM device_aliases WHERE mac=?", (mac,))
                DB.commit()
            body = json.dumps({"ok": True, "mac": mac, "alias": alias or None}).encode("utf-8")
            self._send(200, body, "application/json; charset=utf-8")
            return
        if path == "/api/device_profile":
            allowed_types = {"", "phone", "tablet", "laptop", "desktop", "tv", "speaker", "watch", "camera", "game", "iot", "printer", "router", "unknown"}
            mac = str(data.get("mac") or "").strip().lower()
            if not mac:
                self._send(400, json.dumps({"error": "missing mac"}).encode("utf-8"), "application/json; charset=utf-8")
                return
            alias = str(data.get("alias") or "").strip()[:60]
            model = str(data.get("model") or "").strip()[:80]
            notes = str(data.get("notes") or "").strip()[:500]
            dtype = str(data.get("device_type") or "").strip().lower()
            if dtype not in allowed_types:
                dtype = ""
            now = int(time.time())
            with DB_LOCK:
                if alias:
                    DB.execute(
                        "INSERT INTO device_aliases (mac, alias, updated_at) VALUES (?,?,?) "
                        "ON CONFLICT(mac) DO UPDATE SET alias=excluded.alias, updated_at=excluded.updated_at",
                        (mac, alias, now),
                    )
                else:
                    DB.execute("DELETE FROM device_aliases WHERE mac=?", (mac,))
                DB.execute(
                    "INSERT INTO devices (mac, model, notes, type_override, first_seen, last_seen) VALUES (?,?,?,?,?,?) "
                    "ON CONFLICT(mac) DO UPDATE SET model=excluded.model, notes=excluded.notes, type_override=excluded.type_override",
                    (mac, model or None, notes or None, dtype or None, now, now),
                )
                DB.commit()
            body = json.dumps({"ok": True, "mac": mac}).encode("utf-8")
            self._send(200, body, "application/json; charset=utf-8")
            return
        self._send(404, b"not found", "text/plain; charset=utf-8")


def _schema_needs_v2() -> bool:
    old_tables = DB.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN "
        "('device_online_minute','flow_domains','ip_services','visits')"
    ).fetchall()
    if old_tables:
        return True
    if DB.execute(
        "SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_sessions_mac'"
    ).fetchone():
        return True
    targets = (
        "ip_domains", "traffic_minute", "traffic_10s", "traffic_hourly",
        "dns_hourly", "site_traffic_10s", "site_traffic_hourly",
        "device_online_ranges", "site_stats_hourly",
    )
    for name in targets:
        row = DB.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)
        ).fetchone()
        if not row:
            return True
        if "WITHOUT ROWID" not in (row["sql"] or "").upper():
            return True
    return False


def optimize_schema_v2() -> None:
    with DB_LOCK:
        if not _schema_needs_v2():
            if get_meta("schema_optimization_v2") != "1":
                set_meta("schema_optimization_v2", "1")
                DB.commit()
            return
        DB.commit()
        stamp = time.strftime("%Y%m%d-%H%M%S")
        backup_path = DATA_DIR / f"monitor.db.pre-optimization-{stamp}.bak"
        bk = sqlite3.connect(backup_path)
        try:
            DB.backup(bk)
        finally:
            bk.close()
        log(f"schema v2 backup saved: {backup_path}")
        try:
            DB.execute("BEGIN IMMEDIATE")
            DB.execute("DROP TABLE IF EXISTS flow_domains")
            DB.execute("DROP TABLE IF EXISTS ip_services")
            if DB.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='visits'"
            ).fetchone():
                if DB.execute("SELECT COUNT(*) FROM visits").fetchone()[0] == 0:
                    DB.execute("DROP TABLE visits")
            DB.execute("DELETE FROM sqlite_sequence WHERE name IN ('visits')")

            DB.execute("DROP TABLE IF EXISTS device_online_ranges")
            DB.execute(
                "CREATE TABLE device_online_ranges (mac TEXT, start_minute INTEGER, end_minute INTEGER, "
                "PRIMARY KEY (mac, start_minute)) WITHOUT ROWID"
            )
            if DB.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_online_minute'"
            ).fetchone():
                old_rows = DB.execute(
                    "SELECT mac, minute FROM device_online_minute ORDER BY mac, minute"
                ).fetchall()
                ranges: list[tuple[str, int, int]] = []
                cur_mac = None
                cur_start = None
                cur_end = None
                for r in old_rows:
                    mac = str(r["mac"])
                    minute = int(r["minute"])
                    if mac != cur_mac or cur_start is None or minute != cur_end + 1:
                        if cur_mac is not None and cur_start is not None and cur_end is not None:
                            ranges.append((cur_mac, cur_start, cur_end))
                        cur_mac = mac
                        cur_start = minute
                        cur_end = minute
                    else:
                        cur_end = minute
                if cur_mac is not None and cur_start is not None and cur_end is not None:
                    ranges.append((cur_mac, cur_start, cur_end))
                if ranges:
                    DB.executemany(
                        "INSERT INTO device_online_ranges (mac, start_minute, end_minute) VALUES (?,?,?)",
                        ranges,
                    )
                DB.execute("DROP TABLE device_online_minute")

            dns_row = DB.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='dns_hourly'"
            ).fetchone()
            if dns_row and "WITHOUT ROWID" not in (dns_row["sql"] or "").upper():
                DB.execute("DROP TABLE IF EXISTS dns_hourly_v2")
                DB.execute(
                    "CREATE TABLE dns_hourly_v2 (hour_ts INTEGER, mac TEXT, domain TEXT, "
                    "count INTEGER DEFAULT 0, PRIMARY KEY (hour_ts, mac, domain)) WITHOUT ROWID"
                )
                DB.execute(
                    "INSERT INTO dns_hourly_v2 (hour_ts, mac, domain, count) "
                    "SELECT hour_ts, COALESCE(mac, ''), base_domain_of(domain), SUM(count) "
                    "FROM dns_hourly WHERE domain IS NOT NULL AND domain <> '' "
                    "GROUP BY hour_ts, COALESCE(mac, ''), base_domain_of(domain)"
                )
                DB.execute("DROP TABLE dns_hourly")
                DB.execute("ALTER TABLE dns_hourly_v2 RENAME TO dns_hourly")

            rebuilds = {
                "ip_domains": (
                    "CREATE TABLE ip_domains_v2 (ip TEXT PRIMARY KEY, domain TEXT, ts INTEGER) WITHOUT ROWID",
                    "ip, domain, ts",
                ),
                "traffic_minute": (
                    "CREATE TABLE traffic_minute_v2 (minute INTEGER, mac TEXT, up INTEGER DEFAULT 0, "
                    "down INTEGER DEFAULT 0, PRIMARY KEY (minute, mac)) WITHOUT ROWID",
                    "minute, mac, up, down",
                ),
                "traffic_10s": (
                    "CREATE TABLE traffic_10s_v2 (ts INTEGER, mac TEXT, up INTEGER DEFAULT 0, "
                    "down INTEGER DEFAULT 0, PRIMARY KEY (ts, mac)) WITHOUT ROWID",
                    "ts, mac, up, down",
                ),
                "traffic_hourly": (
                    "CREATE TABLE traffic_hourly_v2 (hour_ts INTEGER, mac TEXT, up INTEGER DEFAULT 0, "
                    "down INTEGER DEFAULT 0, PRIMARY KEY (hour_ts, mac)) WITHOUT ROWID",
                    "hour_ts, mac, up, down",
                ),
                "site_traffic_10s": (
                    "CREATE TABLE site_traffic_10s_v2 (ts INTEGER, mac TEXT, service TEXT, up INTEGER DEFAULT 0, "
                    "down INTEGER DEFAULT 0, PRIMARY KEY (ts, mac, service)) WITHOUT ROWID",
                    "ts, mac, service, up, down",
                ),
                "site_traffic_hourly": (
                    "CREATE TABLE site_traffic_hourly_v2 (hour_ts INTEGER, mac TEXT, service TEXT, up INTEGER DEFAULT 0, "
                    "down INTEGER DEFAULT 0, PRIMARY KEY (hour_ts, mac, service)) WITHOUT ROWID",
                    "hour_ts, mac, service, up, down",
                ),
            }
            for name, (create_sql, cols) in rebuilds.items():
                row = DB.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)
                ).fetchone()
                if not row or "WITHOUT ROWID" in (row["sql"] or "").upper():
                    continue
                tmp = name + "_v2"
                DB.execute(f"DROP TABLE IF EXISTS {tmp}")
                DB.execute(create_sql)
                DB.execute(f"INSERT INTO {tmp} ({cols}) SELECT {cols} FROM {name}")
                DB.execute(f"DROP TABLE {name}")
                DB.execute(f"ALTER TABLE {tmp} RENAME TO {name}")

            DB.execute(
                "CREATE TABLE IF NOT EXISTS site_stats_hourly (hour_ts INTEGER, mac TEXT, service TEXT, "
                "category TEXT, sessions INTEGER DEFAULT 0, hits INTEGER DEFAULT 0, domains TEXT DEFAULT '{}', "
                "PRIMARY KEY (hour_ts, mac, service)) WITHOUT ROWID"
            )
            DB.execute("DROP INDEX IF EXISTS idx_sessions_mac")

            updates = []
            for r in DB.execute("SELECT id, domains FROM site_sessions").fetchall():
                try:
                    doms = json.loads(r["domains"] or "{}")
                except Exception:
                    doms = {}
                if not isinstance(doms, dict):
                    doms = {}
                trimmed_raw = json.dumps(_trim_top_domains(doms, 3), ensure_ascii=False)
                if trimmed_raw != (r["domains"] or "{}"):
                    updates.append((trimmed_raw, r["id"]))
            if updates:
                DB.executemany("UPDATE site_sessions SET domains=? WHERE id=?", updates)

            set_meta("schema_optimization_v2", "1")
            DB.commit()
        except Exception:
            DB.rollback()
            raise
        DB.execute("PRAGMA auto_vacuum=INCREMENTAL")
        DB.execute("VACUUM")
        DB.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        DB.commit()
        log(f"schema v2 optimized: db={DB_PATH}")


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    lock_file = open(DATA_DIR / "collector.lock", "w")
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("another collector is already running")
        return

    def handle_signal(signum: int, frame: Any) -> None:
        STOP.set()
        stop_children()
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    log(f"router-monitor starting, db={DB_PATH}, transport={settings.TRANSPORT}")
    try:
        optimize_schema_v2()
        migrate_visits()
        run_compaction()
    except Exception:
        log("startup migration/compaction error: " + traceback.format_exc().splitlines()[-1])
    backfill_traffic_10s()
    backfill_reboots()
    with DB_LOCK:
        existing_domains = {
            r["ip"]: r["domain"] for r in DB.execute("SELECT ip, domain FROM ip_domains").fetchall()
        }
    with STATE_LOCK:
        STATE.setdefault("ip_domains", {}).update(existing_domains)
    if settings.TRANSPORT == "ssh":
        threads = [
            threading.Thread(target=agent_stream_loop, name="agent", daemon=True),
            threading.Thread(target=capture_stream_loop, name="capture", daemon=True),
        ]
    else:
        threads = [
            threading.Thread(target=udp_telemetry_loop, name="agent", daemon=True),
            threading.Thread(target=udp_capture_loop, name="capture", daemon=True),
        ]
    threads.extend([
        threading.Thread(target=consumer_loop, name="consumer", daemon=True),
        threading.Thread(target=presence_loop, name="presence", daemon=True),
        threading.Thread(target=compaction_loop, name="compaction", daemon=True),
    ])
    for t in threads:
        t.start()
    server = ThreadingHTTPServer((HTTP_HOST, HTTP_PORT), Handler)
    server.daemon_threads = True
    log(f"dashboard: http://{HTTP_HOST}:{HTTP_PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        STOP.set()
        stop_children()
        server.server_close()
        try:
            lock_file.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()
