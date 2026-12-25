#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sqlite3
import time
from pathlib import Path

import enrich
import settings

BASE = settings.BASE_DIR
DB_PATH = settings.DB_PATH


def fmt_bytes(v: int | float) -> str:
    v = float(v or 0)
    if v < 1024:
        return f"{int(v)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        v /= 1024
        if v < 1024:
            return f"{v:.2f} {unit}"
    return f"{v:.2f} PB"


def main() -> None:
    parser = argparse.ArgumentParser(description="路由器设备行为日报")
    parser.add_argument("--date", default=time.strftime("%Y-%m-%d"), help="日期 YYYY-MM-DD，默认今天")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args()

    day = time.strptime(args.date, "%Y-%m-%d")
    day_start = int(time.mktime((day.tm_year, day.tm_mon, day.tm_mday, 0, 0, 0, 0, 0, -1)))
    day_end = day_start + 86400

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    devices = conn.execute("SELECT * FROM devices ORDER BY ip").fetchall()
    traffic: dict[str, dict[str, int]] = {}
    for sql, qargs in (
        ("SELECT mac, SUM(up) AS up, SUM(down) AS down FROM traffic_hourly WHERE hour_ts >= ? AND hour_ts < ? GROUP BY mac", (day_start, day_end)),
        ("SELECT mac, SUM(up) AS up, SUM(down) AS down FROM traffic_minute WHERE minute * 60 >= ? AND minute * 60 < ? GROUP BY mac", (day_start, day_end)),
    ):
        for r in conn.execute(sql, qargs):
            cur = traffic.setdefault(r["mac"], {"up": 0, "down": 0})
            cur["up"] += int(r["up"] or 0)
            cur["down"] += int(r["down"] or 0)
    dns_counts: dict[str, int] = {}
    for sql, qargs in (
        ("SELECT mac, SUM(count) AS n FROM dns_hourly WHERE hour_ts >= ? AND hour_ts < ? GROUP BY mac", (day_start, day_end)),
        ("SELECT mac, COUNT(*) AS n FROM dns_queries WHERE ts >= ? AND ts < ? GROUP BY mac", (day_start, day_end)),
    ):
        for r in conn.execute(sql, qargs):
            if r["mac"]:
                dns_counts[r["mac"]] = dns_counts.get(r["mac"], 0) + int(r["n"] or 0)
    report = []
    for d in devices:
        mac = d["mac"]
        visit_rows = conn.execute(
            "SELECT service AS dom, SUM(hits) AS hits FROM site_sessions "
            "WHERE end_ts >= ? AND start_ts < ? AND (mac=? OR client_ip=?) "
            "GROUP BY service ORDER BY hits DESC LIMIT 100",
            (day_start, day_end, mac, d["ip"]),
        ).fetchall()
        dns_rows = []
        for r in conn.execute(
            "SELECT domain, SUM(count) AS n FROM dns_hourly WHERE hour_ts >= ? AND hour_ts < ? AND mac=? GROUP BY domain",
            (day_start, day_end, mac),
        ):
            dns_rows.append(r)
        for r in conn.execute(
            "SELECT domain, COUNT(*) AS n FROM dns_queries WHERE ts >= ? AND ts < ? AND mac=? GROUP BY domain",
            (day_start, day_end, mac),
        ):
            dns_rows.append(r)
        visits = [
            {"dom": v["dom"], "n": 0, "hits": v["hits"]}
            for v in visit_rows[:10]
        ]
        dns_agg: dict[str, int] = {}
        for v in dns_rows:
            svc = enrich.classify_domain(v["domain"])
            dns_agg[svc] = dns_agg.get(svc, 0) + v["n"]
        dns_top = [
            {"domain": k, "n": v}
            for k, v in sorted(dns_agg.items(), key=lambda kv: -kv[1])[:10]
        ]
        events = conn.execute(
            "SELECT MIN(start_ts) AS first_ts, MAX(end_ts) AS last_ts, COUNT(*) AS n FROM site_sessions "
            "WHERE start_ts < ? AND end_ts >= ? AND (mac=? OR client_ip=?)",
            (day_end, day_start, mac, d["ip"]),
        ).fetchone()
        t = traffic.get(mac, {"up": 0, "down": 0})
        report.append({
            "mac": mac,
            "ip": d["ip"],
            "hostname": d["hostname"],
            "link": d["link"],
            "up": t["up"],
            "down": t["down"],
            "dns_queries": dns_counts.get(mac, 0),
            "visits": events["n"] if events else 0,
            "first_ts": events["first_ts"] if events else None,
            "last_ts": events["last_ts"] if events else None,
            "top_visits": [{"domain": v["dom"], "count": v["n"], "hits": v["hits"]} for v in visits],
            "top_dns": [{"domain": v["domain"], "count": v["n"]} for v in dns_top],
        })
    conn.close()

    if args.json:
        print(json.dumps({"date": args.date, "devices": report}, ensure_ascii=False, indent=2))
        return

    print(f"设备行为记录 {args.date}")
    print("=" * 72)
    for item in report:
        if not (item["up"] or item["down"] or item["dns_queries"] or item["visits"]):
            continue
        name = item["hostname"] or item["ip"] or item["mac"]
        print(f"\n{name}  {item['ip']}  {item['mac']}  [{item['link'] or '-'}]")
        print(f"  流量: 下载 {fmt_bytes(item['down'])}  上传 {fmt_bytes(item['up'])}")
        print(f"  DNS 查询 {item['dns_queries']} 次，访问记录 {item['visits']} 条")
        if item["top_visits"]:
            top = ", ".join(f"{v['domain']}({v['hits']})" for v in item["top_visits"][:6])
            print(f"  主要访问: {top}")
        if item["top_dns"]:
            top = ", ".join(f"{v['domain']}({v['count']})" for v in item["top_dns"][:6])
            print(f"  主要查域名: {top}")


if __name__ == "__main__":
    main()
