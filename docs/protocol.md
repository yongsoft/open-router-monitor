# RouterMonitor Wire Protocol & Data Model

Version: **1.2** (2026-12)

RouterMonitor separates the problem into two parts:

1. **Router agent → Mac collector** streams: UDP-pushed NDJSON telemetry (port 8789), UDP-pushed libpcap packet datagrams (port 8790), and optional conntrack flow deltas; SSH is only used for one-time setup (legacy SSH stream mode is also supported).
2. **Mac collector → dashboard** local JSON HTTP API, backed by SQLite.

This document defines those interfaces so other router agents or alternate collectors can interoperate with RouterMonitor.

---

## 1. Transport and session model

RouterMonitor v1.2 uses a **router-pushed UDP protocol** as the primary transport. A one-time SSH session is used by `scripts/xiaomi_init.py` for uploading files and writing `/data/router-monitor/udp_target`; the running Mac collector opens **no SSH connections**. The router is kept deliberately lightweight: it only collects counters/logs/filtered metadata and forwards them as UDP datagrams; all parsing, classification, attribution, aggregation, compaction, and dashboard logic run on the Mac.

| Stream | Router process | UDP target | Content |
| --- | --- | --- | --- |
| Telemetry | `lua /data/router-monitor/agent.lua <mac-ip> <telemetry-port>` | Mac LAN IP, default `8789` | One UTF-8 JSON object per UDP datagram (terminated with `\n`) |
| Flow deltas (optional) | `/data/router-monitor/flow_agent_armv7 <mac-ip> <telemetry-port>` | Mac LAN IP, default `8789` | JSON `flow` event datagrams containing per-connection byte deltas (batched, ≤60 flows per datagram); disabled unless `/data/router-monitor/enable_flow_agent` exists |
| Capture | `lua /data/router-monitor/capture_udp.lua <mac-ip> <capture-port>` | Mac LAN IP, default `8790` | One pcap datagram per packet: 24-byte pcap global header + 16-byte record header + packet bytes |

Router-side daemons:

- `/data/router-monitor/udp_target` contains `<mac-ip> <telemetry-port> <capture-port>`.
- `init.sh` (run at boot via firewall include and every minute via `/etc/crontabs/root`) checks the daemon PID files and starts `agent.lua` and `capture_udp.lua` when the target file exists and the processes are missing or have stale target arguments. `flow_agent_armv7` is only started when `/data/router-monitor/enable_flow_agent` exists; otherwise `init.sh` stops any running flow agent. It also enables `/proc/sys/net/netfilter/nf_conntrack_acct`.
- `agent.lua` writes its PID to `/tmp/router-monitor-agent.pid`, `capture_udp.lua` to `/tmp/router-monitor-capture.pid`, and `flow_agent_armv7` to `/tmp/router-monitor-flow.pid`. Each daemon also holds an atomic `mkdir` lock directory (`/tmp/router-monitor-agent.lock`, `/tmp/router-monitor-capture.lock`, `/tmp/router-monitor-flow.lock`) and exits if another live instance owns the lock, preventing duplicate traffic deltas, flow deltas, or captured packets from concurrent daemons.
- `agent.lua` adds every `br-lan` client IP seen in DHCP leases/ARP to the `mon_up`/`mon_down` ipsets. DHCP-lease IPs take precedence over stale/incomplete ARP entries; all known client IPs are re-added to the ipsets every 30 seconds so membership failures recover automatically.
- The Mac collector binds UDP sockets to the configured bind host (usually the Mac LAN IP) and drops datagrams whose source address is not the configured router IP.
- UDP is best-effort; there is no acknowledgement/retransmission. Sequence numbers are not included. Packet loss on a typical home LAN is expected to be negligible.
- Legacy SSH stream mode (`transport: "ssh"`) is still supported by the collector and `agent.lua`/`capture.sh` when started manually over SSH; in that mode telemetry is written to stdout and capture is a continuous pcap stream.

Timestamps are Unix seconds from the router clock (synchronized with NTP).

## 2. Telemetry stream (NDJSON)

Every event is a JSON object with a `t` field (type) and `ts` (Unix seconds). Unknown fields must be ignored by consumers.

### 2.1 `hello`

Sent once at agent startup.

```json
{"t":"hello","ts":1798204301,"router":"XiaoQiang"}
```

### 2.2 `ping`

Keepalive; sent every 5 seconds so an orphaned agent detects a closed pipe.

```json
{"t":"ping","ts":1798204310}
```

### 2.3 `devices`

Device inventory snapshot, emitted at startup and every 5 seconds. Built from `/tmp/dhcp.leases`, `/proc/net/arp`, bridge port sysfs, and `brctl showmacs br-lan`.

```json
{
  "t": "devices",
  "ts": 1798204301,
  "items": [
    {
      "mac": "d0:11:e5:89:2c:56",
      "ip": "10.1.1.7",
      "hostname": "my-macbook",
      "iface": "br-lan",
      "link": "wifi",
      "arp": true
    }
  ]
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `mac` | string | Lowercase MAC address |
| `ip` | string | IPv4 address |
| `hostname` | string? | DHCP-learned hostname; omitted or `*` when unknown |
| `iface` | string | Bridge interface (`br-lan`, `br-miot`) |
| `link` | string? | `wired`, `wifi`, or `miot` when inferred |
| `arp` | bool? | Present and true when seen in the ARP table |

### 2.4 `traffic`

Per-device byte deltas since the previous poll (emitted every 1 second, only when at least one device changed). Counters come from two `ipset` sets with the `counters` extension (`mon_up` and `mon_down`), fed by two `FORWARD` jump rules matching `br-lan ↔ pppoe-wan`.

```json
{
  "t": "traffic",
  "ts": 1798204312,
  "items": [
    {
      "ip": "10.1.1.7",
      "mac": "d0:11:e5:89:2c:56",
      "up": 4096,
      "down": 18342,
      "up_total": 932696,
      "down_total": 133512
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `up` / `down` | Byte delta in this interval |
| `up_total` / `down_total` | Cumulative counters since the ipset members were added |
| `mac` | Device MAC when known from the current device map |

> Counters measure forwarded WAN traffic for `br-lan` clients. Local/LAN-only traffic is not counted. Accuracy requires NSS offload (`ecm`) to be unloaded. A client IP is counted only while it is a member of the ipsets; the agent adds new `br-lan` clients from DHCP leases/ARP and resyncs membership every 30 seconds.

### 2.5 `dns_query` and `dns_reply`

Parsed incrementally from dnsmasq's query log (`/tmp/dnsmasq-monitor.log`, configured with `log-queries=extra`). The agent skips existing log content at startup and handles truncation/rotation.

```json
{"t":"dns_query","ts":1798204303,"client":"10.1.1.7","domain":"www.example.com","qtype":"A"}
```

```json
{
  "t": "dns_reply",
  "ts": 1798204303,
  "client": "10.1.1.7",
  "qdomain": "www.example.com",
  "name": "www.example.com",
  "value": "172.66.147.243",
  "ip": "172.66.147.243"
}
```

| Field | Meaning |
| --- | --- |
| `qtype` | DNS RR type text from dnsmasq (`A`, `AAAA`, `type=65`, etc.) |
| `qdomain` | Original queried domain (before CNAME chain) |
| `name` / `value` | Raw reply owner name and value (`<CNAME>` for CNAME-only replies) |
| `ip` | Present only when `value` is an IPv4 address; used for IP→domain mapping |

### 2.6 `sys`

Router health snapshot, emitted every 2 seconds.

```json
{
  "t": "sys",
  "ts": 1798205060,
  "cpu": 3.32,
  "cores": 2,
  "mem_total_kb": 183076,
  "mem_avail_kb": 29836,
  "mem_free_kb": 33876,
  "mem_used_kb": 153240,
  "mem_pct": 83.7,
  "load1": 0.52,
  "load5": 0.48,
  "load15": 0.38,
  "uptime": 1072.66
}
```

- `cpu` is aggregate utilization percentage computed from `/proc/stat` deltas (100 × (1 − idle_delta / total_delta), idle includes iowait).
- Memory used is `MemTotal − MemAvailable` (fallback `MemFree + Buffers + Cached`).
- All fields are numeric except `boot_id`; `cores` is the CPU count detected from `/proc/stat`.
- `boot_id` is the value of `/proc/sys/kernel/random/boot_id` read by the agent. The collector uses it to detect router reboots exactly (even if the collector was offline during the reboot) and falls back to an uptime drop >30 s when `boot_id` is absent.

### 2.7 `syslog`

Error/warn lines filtered incrementally from `/tmp/messages` (syslog-ng). Noisy firmware lines are suppressed (`no mesh_version`, `miwifi-roam`, `wifi_log:`, `mimesh_info`, hostapd assoc/disassoc, normal dropbear auth lines). Severity is conservative keyword-based.

```json
{
  "t": "syslog",
  "ts": 1798205065,
  "level": "error",
  "source": "kernel",
  "message": "[ 1544.333856] wlan: [649:E:ANY] ieee80211dbg_ioctl_neighrpt: Number of reports cannot be zero"
}
```

| Field | Meaning |
| --- | --- |
| `level` | `error` or `warn` |
| `source` | Program name from the syslog line, or `kernel` |
| `message` | Message body, truncated to 500 characters |

### 2.8 `flow`

Per-connection byte deltas from Linux conntrack accounting (`nf_conntrack_acct=1`), emitted every second by `flow_agent_armv7` when at least one flow changed. The agent reads `/proc/net/nf_conntrack` and tracks IPv4 TCP/UDP flows where one endpoint is a `10.1.1.*`/`192.168.32.*` client (not the router) and the other endpoint is not a local LAN address. On the first poll existing counters are baselined silently; new flows report their current counters and existing flows report deltas. Items are batched (up to 60 per datagram) to stay within UDP limits.

```json
{
  "t": "flow",
  "ts": 1798213700,
  "items": [
    {
      "client": "10.1.1.7",
      "cport": 54826,
      "remote": "172.66.0.218",
      "rport": 443,
      "proto": "tcp",
      "up": 37183,
      "down": 1563261
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `client` / `cport` | LAN client IP and local source port of the connection |
| `remote` / `rport` | Remote IP and port |
| `proto` | `tcp` or `udp` |
| `up` / `down` | Byte deltas since the previous poll: client → remote (`up`) and remote → client (`down`) |

> Flow counters are best-effort and UDP-transported. Direction was verified against conntrack: outbound client original tuple bytes are upload; reply tuple bytes are download. Counting requires `nf_conntrack_acct=1`; the agent sets it at startup.

---

## 3. Packet capture stream

`capture_udp.lua` runs tcpdump (`-i br-lan -nn -s 2048 -U -w -`) with a single-instance PID guard (`/tmp/router-monitor-capture.pid`) and this BPF filter:

```text
((tcp port 443 and tcp[((tcp[12:1] & 0xf0) >> 2):2] = 0x1603)
 or (tcp port 80 and (
      tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x47455420   # GET 
   or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x504f5354   # POST
   or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x48454144   # HEAD
   or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x50555420   # PUT 
   or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x44454c45   # DELE
   or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x4f505449   # OPTI
   or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x50415443   # PATC
   or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x434f4e4e)) # CONN
 or (tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn))
```

This keeps capture volume low (TLS ClientHello packets, first HTTP request packets, and TCP SYNs) while never storing raw packet payloads on the Mac. The router forwards each captured record as a UDP datagram: the 24-byte pcap global header received from tcpdump, followed by the 16-byte record header `(ts_sec, ts_usec, incl_len, orig_len)` and `incl_len` packet bytes. The Mac parses each datagram independently using the same packet parser as the legacy stream mode.

The Mac-side parser (`collector.py`) emits normalized `visit` events with these fields:

```json
{
  "ts": 1798204408,
  "client_ip": "10.1.1.7",
  "domain": "www.example.com",
  "dst_ip": "104.20.23.154",
  "dst_port": 443,
  "client_port": 54826,
  "proto": "tcp",
  "source": "tls",
  "detail": ""
}
```

`client_port` is the client-side TCP/UDP source port; the collector combines `(client_ip, client_port, dst_ip, dst_port, proto)` with captured TLS SNI/HTTP to map conntrack `flow` deltas to the exact service.

| Source | Extraction | Notes |
| --- | --- | --- |
| `tls` | TLS record `0x16 0x03`, handshake type ClientHello → SNI extension (type 0) | SNI is lowercased; TLS 1.3 SNI is still plaintext unless ECH is used |
| `http` | HTTP method prefix on port 80 → request line path + `Host` header | `detail` is e.g. `GET /index.html` (max 300 chars) |
| `tcp` | TCP SYN without ACK, destination port not 80/443 | Used for non-web connections; domain resolved later via `ip_domains` when available |

Parser rules:

- Only IPv4, TCP, first fragment.
- Source must be `10.1.1.*` and not `10.1.1.1` (the router itself).
- Destination must not be a private IP.
- VLAN-tagged Ethernet (0x8100) is supported.
- TLS record and HTTP method filters mean each interesting packet is parsed independently; malformed or truncated payloads are ignored.

---

## 4. Device enrichment

Implemented in `enrich.py`:

- **Vendor**: MAC OUI lookup from `data/oui.txt` (9-hex MA-S prefix first, then 6-hex OUI). Locally administered MACs (bit 1 of first octet set) are labeled `随机 MAC` (random MAC) and skipped for OUI lookup.
- **Device type**: `phone`, `tablet`, `laptop`, `desktop`, `tv`, `speaker`, `watch`, `camera`, `game`, `iot`, `printer`, `router`, `unknown`.
  - Priority: alias overlay and DHCP hostname patterns → vendor category mapping → `unknown`.
  - A user-set `type_override` in the device profile replaces the inferred type.
- **Site service**: ordered suffix rules followed by keyword rules, then fallback to the registrable base domain (handling multi-part suffixes such as `.com.cn`, `.co.uk`, `.com.hk`).
  - Explicit brand rules include first-party CDN/static/image domains, e.g. Sina (`sina.com.cn`, `sinaimg.cn`, `sinajs.cn`, `sinaedge.com`), QQ/Tencent (`qq.com`, `gtimg.cn`, `qpic.cn`, `myqcloud.com`), ByteDance (`douyin*.com`, `byteimg.com`, `bytedns*.com`, `pstatp.com`, `feishu.cn`, `doubao.com`), Baidu (`baidu.com`, `bdstatic.com`, `bcebos.com`), Apple (`apple.com`, `mzstatic.com`, `icloud.com`), Microsoft (`microsoft.com`, `microsoftonline.com`, `hotmail.com`, …), and many more.
  - Site categories: `社交`, `社区`, `新闻资讯`, `视频`, `音乐`, `游戏`, `电商`, `支付金融`, `云服务`, `AI`, `办公协作`, `开发`, `科技数码`, `智能家居`, `运营商`, `本地生活`, `出行`, `搜索`, `工具`, `系统服务`, `教育`, `邮箱`, `其他`.

---

## 5. SQLite storage model

Database path: `data/monitor.db` (WAL mode, `synchronous=NORMAL`).

### 5.1 Durable tables

| Table | Purpose | Key columns |
| --- | --- | --- |
| `devices` | Device inventory & totals | `mac` PK, `ip`, `hostname`, `iface`, `link`, `arp`, `first_seen`, `last_seen`, `last_lease`, `up_total`, `down_total`, `model`, `notes`, `type_override` |
| `device_aliases` | User aliases | `mac` PK, `alias`, `updated_at` |
| `site_sessions` | Durable per-device site sessions (raw, 7 days) | `id` PK, `devkey`, `mac`, `client_ip`, `service`, `category`, `start_ts`, `end_ts`, `hits`, `domains` JSON map (top 3), `ips` JSON list, `sources` JSON list, `detail` |
| `site_stats_hourly` | Archived hourly site stats from raw sessions older than 7 days (`WITHOUT ROWID`) | `(hour_ts, mac, service)` PK, `category`, `sessions`, `hits`, `domains` JSON map (top 3) |
| `ip_domains` | Latest IP → domain mapping from DNS replies (`WITHOUT ROWID`, 30-day prune) | `ip` PK, `domain`, `ts` |
| `traffic_hourly` | Hourly per-device traffic (`WITHOUT ROWID`) | `(hour_ts, mac)` PK, `up`, `down` |
| `dns_hourly` | Hourly DNS counts by base domain (`WITHOUT ROWID`) | `(hour_ts, mac, domain)` PK, `count` |
| `metrics_hourly` | Hourly router health | `hour_ts` PK, `cpu_avg`, `cpu_max`, `mem_avg`, `mem_max`, `load1_avg`, `samples` |
| `sys_errors` | Deduplicated router/monitor errors (retained for diagnostics, not shown in UI) | `id` PK, `ts`, `last_ts`, `hits`, `level`, `source`, `message` |
| `router_reboots` | Detected router boot/restart history | `boot_ts` PK, `detected_ts`, `boot_id`, `uptime` |
| `online_minute` | Online device count per minute | `minute` PK, `count` |
| `device_online_ranges` | Contiguous per-device online intervals (`WITHOUT ROWID`) | `(mac, start_minute)` PK, `end_minute` |
| `meta` | Compaction/migration state | `key` PK, `value` (e.g. `last_compacted_hour`, `visits_migrated`) |

### 5.2 Site session semantics

A `site_sessions` row is created/updated by `merge_session_row()` for every normalized visit (from DNS queries and packet capture):

- Key: `devkey` = MAC address (falling back to client IP), `service` = classified site label.
- If the latest session for `(devkey, service)` has `end_ts >= new_event_start − 120s`, the event is merged: `start_ts = min`, `end_ts = max`, `hits += hits`, domain/IP/source sets are unioned.
- Otherwise a new session row is inserted.
- The UI computes `ongoing` dynamically: last activity within 60s for sessions with at least one of `tls/http/tcp` sources, or within 30s for DNS-only sessions.
- IP-literal domains and router loopback clients (`127.*`, `10.1.1.1`, `192.168.32.1`) are ignored for site sessions.
- Visits are window-clamped when rendered: `start = max(session.start, window_start)`, `end = min(session.end, window_end)`; ongoing sessions extend to the window end.

> A session therefore represents a contiguous activity interval. Gaps longer than 120 seconds start a separate session.

### 5.3 Raw tables and hourly compaction

Raw high-frequency tables:

| Table | Sample interval | Retention before pruning |
| --- | --- | --- |
| `system_metrics` | ~2 s from `sys` events | 2 hours |
| `traffic_10s` | 10 s buckets derived from `traffic` deltas | 2 hours |
| `site_traffic_10s` | 10 s attributed site/device byte buckets from optional `flow` events (`WITHOUT ROWID`) | 2 hours |
| `traffic_minute` | 1 min buckets (current hour, `WITHOUT ROWID`) | deleted after hourly compaction |
| `traffic_10s` | 10 s traffic buckets (`WITHOUT ROWID`) | 2 hours |
| `dns_queries` | one row per DNS query (current hour) | deleted after hourly compaction |
| `site_stats_hourly` | archived raw site sessions (hour/device/service, `WITHOUT ROWID`) | 365 days |

`run_compaction()` runs at startup and every 30 seconds:

1. For every completed hour since `meta.last_compacted_hour`, compact:
   - `system_metrics` → `metrics_hourly` (avg + max CPU/mem, avg load, sample count)
   - `traffic_minute` → `traffic_hourly`, then delete that hour's minute rows
   - `site_traffic_10s` → `site_traffic_hourly` (grouped by device and service; raw 10 s rows are kept for 2 hours for rolling windows)
   - `dns_queries` → `dns_hourly` (grouped by device and base domain), then delete that hour's raw rows
2. Delete raw `system_metrics`, `traffic_10s`, and `site_traffic_10s` older than 2 hours.
3. Update `meta.last_compacted_hour`.
4. Hourly `presence_loop` pruning: `metrics_hourly` 30 days, `traffic_hourly` 365 days, `dns_hourly` 90 days, raw `site_sessions` 7 days (older rows archived into `site_stats_hourly`, 365 days), `sys_errors` 30 days, `online_minute`/`device_online_ranges` 30 days, `ip_domains` 30 days, `router_reboots` 365 days.

Schema v2 notes: composite-key tables (`dns_hourly`, `device_online_ranges`, `traffic_10s`, `traffic_minute`, `traffic_hourly`, `site_traffic_10s`, `site_traffic_hourly`, `ip_domains`, `site_stats_hourly`) use `WITHOUT ROWID`; `idx_sessions_mac` was removed; `device_online_minute`, `flow_domains`, `ip_services`, and `visits` tables are removed. On opening an old DB the collector saves a `monitor.db.pre-optimization-*.bak` backup, migrates in a transaction (online-minute rows → ranges, DNS full domains → base domains, site session domains → top 3, table rebuilds), then runs `VACUUM`, enables `auto_vacuum=INCREMENTAL`, and truncates the WAL. Restore with `scripts/db_restore.py <backup>` while the collector is stopped.

`traffic_day_payload`, `traffic_series_payload`, and `downsample_metrics` transparently combine hourly aggregates with the still-raw current hour (and raw 10s/2s data for windows ≤ 2 hours).

Router reboot detection: on startup the collector backfills `router_reboots` from historical `system_metrics` by finding uptime drops, then records new boots from `sys.boot_id` changes (or uptime-drop fallback). Reboot history is retained for 365 days.

---

## 6. HTTP API

The collector serves a local HTTP server (default `127.0.0.1:8788`) and dashboard.

### `GET /api/dashboard`

Query parameters (all optional):

| Parameter | Meaning |
| --- | --- |
| `activity_window` | Rolling window in seconds (60–86400), default `3600` |
| `activity_mode=day` | Use calendar day mode with `activity_from` and `activity_to` (Unix seconds) |
| `activity_from`, `activity_to` | Range bounds for day mode; `to` is clamped to now |
| `device` | Device MAC to filter sessions, traffic series, top sites, and device window stats |
| `traffic_date` | `YYYY-MM-DD` for the “Today traffic” KPI summary; defaults today |

The same activity range is used for router metrics, online chart, site sessions, traffic series, and device ranking.

Response shape:

```json
{
  "now": 1798208096,
  "status": {
    "agent": true,
    "capture": true,
    "agent_age": 0,
    "capture_age": 1,
    "metrics_age": 1
  },
  "router": {
    "ts": 1798208090, "cpu": 8.1, "cores": 2, "mem_pct": 83.4,
    "mem_used_kb": 152000, "mem_total_kb": 183076, "mem_avail_kb": 30000,
    "mem_free_kb": 33000, "load1": 0.4, "load5": 0.45, "load15": 0.4, "uptime": 1200.5
  },
  "metrics": {
    "range": 3600, "from": 1798204496, "to": 1798208096,
    "points": [{"ts": 1798204500, "cpu": 12.3, "mem": 83.1, "load1": 0.4}]
  },
  "online": {
    "window": 3600, "from": 1798204496, "to": 1798208096,
    "current": 13, "peak": 14,
    "points": [{"ts": 1798204500, "count": 12}]
  },
  "traffic_series": {
    "mode": "rolling", "bucket": 30,
    "from": 1798204496, "to": 1798208096,
    "total_up": 320000000, "total_down": 1100000000,
    "points": [{"ts": 1798204500, "up": 100, "down": 2000}]
  },
  "traffic_day": {
    "date": "2026-12-25", "total_up": 0, "total_down": 0,
    "hours": [{"hour": 0, "up": 0, "down": 0}],
    "devices": [{"mac": "...", "up": 0, "down": 0}],
    "days": [{"ts": 1796947200, "date": "2026-12-12", "up": 0, "down": 0, "online_avg": 0, "online_peak": 0}]
  },
  "activity": {
    "mode": "rolling", "window": 3600,
    "from": 1798204496, "to": 1798208096, "device": null
  },
  "devices": [
    {
      "mac": "d0:11:e5:89:2c:56", "ip": "10.1.1.7",
      "hostname": "my-macbook", "raw_hostname": "my-macbook",
      "alias": "My Mac", "display": "My Mac",
      "model": "MacBook Pro 14", "notes": null,
      "type_override": null, "vendor": "Apple",
      "auto_type": "laptop", "device_type": "laptop",
      "iface": "br-lan", "link": "wifi", "online": true,
      "last_seen": 1798208093, "up_total": 0, "down_total": 0,
      "up_rate": 1234, "down_rate": 5678,
      "window_up": 100000, "window_down": 500000,
      "window_online_minutes": 60, "window_visits": 12
    }
  ],
  "sessions": [
    {
      "key": "session:12", "mac": "d0:11:e5:89:2c:56", "client_ip": "10.1.1.7",
      "service": "QQ", "category": "社交",
      "start_ts": 1798205642, "end_ts": 1798208096,
      "ongoing": true, "hits": 12,
      "sources": ["dns", "tls"], "domains": ["www.qq.com"],
      "ips": ["14.17.0.1"], "detail": "",
      "duration": 2454
    }
  ],
  "top_domains": [{"domain": "QQ", "hits": 12, "category": "社交"}],
  "errors": [
    {"id": 1, "ts": 1798205600, "last_ts": 1798205600, "hits": 1,
     "level": "error", "source": "kernel", "message": "..."}
  ]
}
```

Notes:

- `metrics`/`online`/`traffic_series` all use the unified activity range. For rolling windows ≤ 2 hours, raw 2 s metrics and 10 s traffic buckets are used; longer windows and day mode use hourly aggregates. `traffic_series.bucket` is 10–720 seconds for rolling windows and 3600 for day mode.
- `devices` contains all devices active in the selected window: currently online, or with non-zero window traffic, site visits, or recorded online minutes. Inactive devices are omitted; each device reports `online` separately. The list is sorted by `window_down + window_up` descending, then online, then current rate.
- `sessions` are sorted ongoing-first then latest activity descending, returned up to 2000 rows. The dashboard groups sessions by service into compact rows, ranks those rows by `site_traffic` total descending, and draws each session segment as a separate bar on the shared time axis.
- `site_traffic` maps each service to `{up, down, total}` attributed traffic. When the flow agent has data in the window, values start from conntrack per-flow byte deltas attributed to services using exact client-port TLS SNI/HTTP mappings, destination-IP service mappings from recent site sessions, and DNS IP/domain mappings. Unmatched flow traffic (per device, per direction) is then blended with the time-overlap split: the residual between the time-overlap total and the flow-attributed total is distributed across concurrently active site sessions in proportion to their time-split shares, so only periods with no active site sessions remain unattributed. If no flow data is available, the collector falls back entirely to the time-overlap split. Attributed values are normalised against the window traffic totals; a synthetic `__other__` entry holds the remaining traffic (traffic from buckets with no active sessions or accounting differences), and the sum of all `site_traffic` entries equals the selected window traffic total exactly. The dashboard renders `__other__` as a non-clickable "Unattributed traffic" row.
- `sys_errors` deduplicates identical `source` + `message` within 6 hours by incrementing `hits` and updating `last_ts`. It is retained for diagnostics but is no longer shown in the dashboard.
- `traffic_day.days` contains 14 daily entries ending at the selected `traffic_date` (today by default), each with `ts` (local midnight epoch), `date`, `up`, `down`, `online_avg` (average online device count per recorded minute), and `online_peak`; the dashboard renders up/down and `online_peak` (secondary axis) in the merged "Daily traffic / Online devices" chart beside router resources.
- `reboots` lists recent detected router boots (newest first, up to 30): `boot_ts` is the estimated boot timestamp (`sys.ts - uptime`), `detected_ts` is when it was observed, `uptime` is the observed uptime at detection. `router.boot_ts` is the current boot timestamp. The dashboard panel is titled "Router reboots" and shows the current uptime alongside the recorded reboot history.


### `GET /api/site`

Per-device breakdown for one site/service over a time range. Accepts `service` plus the same activity parameters as `/api/dashboard` (`activity_window`, or `activity_mode=day` with `activity_from`/`activity_to`).

Response:

```json
{
  "now": 1798208096,
  "service": "WeChat",
  "category": "Social",
  "activity": {"mode": "rolling", "window": 3600, "from": 1798204496, "to": 1798208096},
  "device_count": 2,
  "session_count": 3,
  "total_hits": 42,
  "traffic_note": "Site traffic is estimated ...",
  "devices": [
    {
      "devkey": "d0:11:e5:89:2c:56",
      "mac": "d0:11:e5:89:2c:56",
      "client_ip": "10.1.1.7",
      "ip": "10.1.1.7",
      "display": "My Mac",
      "alias": "My Mac",
      "vendor": "Apple",
      "device_type": "laptop",
      "online": true,
      "site_traffic": {"QQ": {"up": 100000, "down": 500000, "total": 600000}},
      "sessions": [
        {"start_ts": 1798205642, "end_ts": 1798208096, "ongoing": true, "hits": 12}
      ],
      "session_count": 1,
      "hits": 12,
      "estimated_up": 100000,
      "estimated_down": 500000,
      "window_up": 120000,
      "window_down": 700000,
      "domains": ["extshort.weixin.qq.com", "minorshort.weixin.qq.com"]
    }
  ]
}
```

Traffic attribution:

- Per-connection byte deltas from `flow` events are stored in `site_traffic_10s` (bucket timestamps; 2-hour retention) and compacted hourly into `site_traffic_hourly` (365-day retention). Each flow is attributed to `(device MAC, service)` using exact TLS SNI/HTTP client-port flow mappings first, then destination-IP service mappings learned from recent sessions, then DNS destination-IP → domain mappings; flows whose client device or service cannot be resolved are skipped at ingestion and treated as part of the unattributed residual.
- When flow data exists in the window, `/api/site` blends those attributed bytes with the time-overlap split: for each device, `residual = max(0, time_split_total - flow_attributed_total)` is distributed across that device's active services in proportion to their time-split up/down bytes; the flow-attributed bytes are then added. Only buckets with no active sessions remain unattributed. When no flow data exists, the collector falls back entirely to the time-overlap split. Values are capped against each device's window traffic, so `window_up`/`window_down` remain the authoritative device totals; internal `site_traffic["__other__"]` appears only in `/api/dashboard`.
- SNI/hardcoded IP/CDN limitations can still cause misattributions; e.g. TLS 1.3 ECH or QUIC without DNS/IP mapping is spread across active site sessions or remains unattributed when no session is active. Long-lived connections that started before flow mapping was recorded may lack exact flow bytes but are still covered by the blended time-overlap allocation.

### `GET /api/health`

Returns `{"ok": true}`.

### `POST /api/alias`

Legacy alias endpoint. Body: `{"mac": "...", "alias": "..."}`. Empty alias deletes.

### `POST /api/device_profile`

Update device metadata. Body:

```json
{
  "mac": "d0:11:e5:89:2c:56",
  "alias": "My Mac",
  "model": "MacBook Pro 14",
  "device_type": "laptop",
  "notes": "Office machine"
}
```

- `device_type` must be one of `""` (auto), `phone`, `tablet`, `laptop`, `desktop`, `tv`, `speaker`, `watch`, `camera`, `game`, `iot`, `printer`, `router`, `unknown`.
- Empty `alias` removes the alias; empty `device_type` clears the type override; `model`/`notes` are stored on `devices`.

---

## 7. Router-side layout (`/data/router-monitor`)

| File | Role |
| --- | --- |
| `agent.lua` | Lua 5.1 telemetry agent (uses `cjson`, `socket`, `posix`); PID guard `/tmp/router-monitor-agent.pid`; adds LAN clients to ipsets and emits NDJSON |
| `flow_agent.go` | Go source for the conntrack per-flow byte delta agent (stdlib only) |
| `flow_agent_armv7` | Optional prebuilt static ARMv7 binary of `flow_agent.go` (not deployed/started by default; opt in via `enable_flow_agent`, disabled on 183 MB routers to avoid OOM); PID/lock guard `/tmp/router-monitor-flow.{pid,lock}` |
| `capture_udp.lua` | Spawns tcpdump with the BPF filter, reads pcap records, sends one UDP datagram per packet to the Mac; PID guard `/tmp/router-monitor-capture.pid` |
| `capture.sh` | Legacy single-instance tcpdump wrapper for SSH stream mode |
| `init.sh` | Idempotent persistent boot setup, UDP daemon watchdog, also run from firewall include and cron every minute |
| `authorized_keys` | Public key copied to `/etc/dropbear/authorized_keys` by `init.sh` |
| `udp_target` | `<mac-ip> <telemetry-port> <capture-port>` written by the initializer |

`init.sh` responsibilities on stock Xiaomi AX3000 firmware:

- Unloads Qualcomm NSS offload (`rmmod ecm`) when present, so `ipset`/iptables counters and `br-lan` capture see forwarded traffic.
- Enables root SSH key login and patches dropbear's release-channel check; persists via `/etc/crontabs/root` and a firewall include (`firewall.router_monitor`).
- Enables `/proc/sys/net/netfilter/nf_conntrack_acct=1` only when `/data/router-monitor/enable_flow_agent` exists; otherwise keeps it at `0` so the default collection path has no conntrack accounting overhead.
- Enables dnsmasq query logging (`dhcp.@dnsmasq[0].logqueries=1`, `logfacility=/tmp/dnsmasq-monitor.log`) and restarts dnsmasq only when config changes.
- Truncates the DNS log at 5 MB.

The agent itself creates the `ipset` sets (`mon_up`, `mon_down`), the `MON_UP`/`MON_DOWN` chains, and inserts the `FORWARD` jump rules; it re-asserts them every 30 seconds.

### Xiaomi AX3000 (RA80) compatibility notes

- Tested on stock CN firmware `1.0.58` (upstream xmir-patcher test unit) and `1.0.61` (development router).
- Linux 4.4.60, armv7l; `lua` already ships with `cjson`, `socket`, `posix`.
- NSS offload (`ecm`) is the main obstacle to packet/accounting visibility; unloading it reduces peak routing throughput to software forwarding speeds.
- `dnsmasq` runs as root and writes `/tmp/dnsmasq-monitor.log`; the log is in tmpfs and truncated/rotated by `init.sh`.

---

## 8. Implementing another router agent

A compatible agent needs to:

1. Emit NDJSON events on stdout with the schemas above (at minimum `hello`, `devices`, `traffic`, `dns_query`, `sys`; capture is optional).
2. Provide a packet capture stream matching the pcap format and filter semantics (or send enriched `visit` events via another transport).
3. Persist itself on reboot and restart SSH connectivity.
4. Ensure traffic counters see all forwarded LAN/WAN packets (disable hardware offload or use a compatible accounting hook).
5. Keep the agent lightweight: emit deltas, never store raw packets on the router, and exit on broken stdout.

The Mac collector is intentionally router-agnostic; only `scripts/xiaomi_init.py`, `router/capture.sh` (interface names/BPF), and `router/init.sh` are Xiaomi-specific.
