# RouterMonitor

A local-first household network monitor for rooted Xiaomi routers. RouterMonitor runs lightweight daemons on the router that push device presence, traffic volume, DNS queries, site visits, system health, and router errors as UDP datagrams to your Mac (no long-lived SSH connection). The router only collects and forwards data; all classification, attribution, aggregation, compaction, and UI logic runs on the Mac. The Mac collector stores and enriches the data and turns it into a clean, behavior timeline in a local web dashboard.

**Version 1.5** · December 2026

No cloud services. No account required. Everything stays on your LAN and your computer.

![RouterMonitor dashboard (dark theme)](docs/screenshots/dashboard-dark.png)

## Features

- **UDP push transport** — the router actively sends telemetry to `Mac-IP:8201` and filtered packet metadata to `Mac-IP:8202`. SSH is only needed once for setup; after that the router daemons keep running and push independently.
- **Unified sliding time window** — one global control (presets + slider + calendar day mode) drives every panel: router CPU/memory, online devices, traffic charts, site sessions, and device rankings.
- **Router health & reboots** — CPU/memory curves, load average, uptime, and router reboot history recorded from the kernel boot ID (with uptime-drop fallback and historical backfill).
- **Online devices** — presence history and device ranking by traffic in the selected window.
- **Daily traffic & online devices** — a 14-day upload/download line chart with a daily peak online-device line on a secondary axis, shown alongside the router resources chart.
- **Per-device traffic** — upload/download totals and rates, measured on the router with `ipset` counters (no full packet mirroring).
- **Site sessions** — TLS SNI, HTTP host/URL, DNS, and TCP connection metadata merged into compact per-device, per-site start/end session bars aligned with the traffic graph.
- **Site detail dialog** — click any site row to see every device that visited that site in the current window, each device's visit time segments, session counts, and attributed/estimated traffic for that site.
- **Site grouping and categories** — CDN/static/subdomains are folded into the brand site (e.g. QQ, WeChat, Sina, Baidu, Douyin, Apple, Microsoft) and tagged with categories such as Social, News, Video, Music, Gaming, Shopping, Cloud, AI, Smart Home, and more.
- **Game recognition** — mainstream Chinese game domains and game-specific CDNs are mapped directly to game names (Honor of Kings, Peacekeeper Elite, League of Legends, Genshin Impact, Identity V, Naraka: Bladepoint, etc.) and tagged Gaming.
- **Device enrichment** — MAC OUI vendor lookup, device-type inference, editable alias, model, type, and notes from a device detail dialog.
- **Hourly compaction** — raw high-frequency samples are aggregated into hourly tables automatically and pruned, so long-running use does not create unbounded raw data.
- **Compact storage (schema v2)** — `WITHOUT ROWID` tables, online-presence ranges, base-domain DNS aggregation, 7-day raw site sessions with hourly archive, automatic pre-migration backups, and `scripts/db_restore.py` for safe restore.
- **Local reports** — `report.py` prints a daily per-device behavior report using the compacted data.
- **Native macOS desktop widget** — an optional WidgetKit medium widget shows online device count/peak, live throughput, today's traffic, the top site, and error count. It participates in the system widget grid, drag order, and avoids overlap with other native widgets. It builds with the Command Line Tools only (no full Xcode required) and refreshes on the system widget schedule (about once a minute).
- **Chinese and English UI** — built-in language toggle with Chinese as the default; preference is persisted in browser storage.
- **Dark and light themes** — responsive UI with smooth charts and a device detail dialog.

| Light theme | Device details |
| --- | --- |
| ![Light theme](docs/screenshots/dashboard-light.png) | ![Device dialog](docs/screenshots/device-details.png) |

![Site detail dialog](docs/screenshots/site-details.png)

![RouterMonitor native desktop widget](docs/screenshots/widget.png)

## Supported routers

| Model | Hardware ID | Status | Tested firmware |
| --- | --- | --- | --- |
| Xiaomi AX3000 | `RA80` | Supported (reference device) | Stock CN `1.0.58` / `1.0.61` |

The router needs:

- Root SSH access once (stock firmware does not expose SSH by default; see below).
- `lua` with `cjson`, `socket`, `posix` (present on the tested Xiaomi firmware).
- `tcpdump`, `ipset`, `iptables`, `dnsmasq` (present on the tested firmware).

The initialization script disables Qualcomm NSS offload (`ecm`) because NSS bypasses Linux packet accounting and capture. On the tested device this had negligible impact at ~20–40 Mbps WAN speeds; at multi-hundred-Mbps or gigabit speeds software forwarding will lower peak throughput.

Other devices can be added by implementing the same wire protocol — see [docs/protocol.md](docs/protocol.md).

## Architecture

```text
┌──────────────────────────── Xiaomi router (daemons, root) ────────────────────────┐
│                                                                                    │
│  agent.lua  ── UDP / 8201 ──┐  devices, traffic counters, DNS queries,             │
│  flow_agent_armv7 ──────────┤  per-connection byte deltas (conntrack accounting),  │
│                             │  CPU/memory, syslog, capture heartbeat               │
│  capture_udp.lua / tcpdump ─┴─ UDP / 8202 ── filtered pcap datagrams (SNI/HTTP/SYN)│
│                                                                                    │
│  /data/router-monitor/init.sh ── persistent boot setup + cron watchdog:            │
│                                   SSH key, DNS logging, NSS offload off,            │
│                                   conntrack accounting, starts all three daemons    │
└────────────────────────────────────────────────────────────────────────────────────┘
                                          │ UDP datagrams (router → Mac)
                                          ▼
┌──────────────────────────── Mac (RouterMonitor) ───────────────────────────────────┐
│  collector.py                                                                      │
│   ├─ UDP :8201 telemetry → normalize → SQLite (data/monitor.db)                    │
│   ├─ UDP :8202 pcap datagrams → parse SNI/HTTP/TCP → site_sessions                 │
│   ├─ device enrichment (OUI vendor + type inference + aliases)                     │
│   ├─ hourly compaction + retention pruning                                         │
│   └─ local HTTP server + JSON API → http://127.0.0.1:8200                          │
│                                                                                    │
│  web/index.html  — dashboard (dark/light, slider window, charts, sessions, dialog)  │
│  report.py       — daily behavior report from SQLite                               │
└────────────────────────────────────────────────────────────────────────────────────┘
```

SSH is used only during `scripts/xiaomi_init.py` to upload the router scripts and write the UDP target file; the running collector does not open any SSH connection.

## Requirements

- macOS (automatic launchd service) or Linux (run `collector.py` manually / with your own service manager).
- Python 3.10+.
- Router with root SSH enabled once.
- Network access is only needed during project setup to install Python packages and optionally download the MAC OUI vendor list.

## Quick start

### 1. Clone and install

```bash
git clone https://github.com/yongsoft/open-router-monitor.git
cd open-router-monitor
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### 2. Enable root SSH on the Xiaomi router (one-time)

Stock Xiaomi firmware closes SSH. Use the open-source [xmir-patcher](https://github.com/openwrt-xiaomi/xmir-patcher) on the same LAN with the router web admin password to enable root SSH, then confirm:

```bash
ssh -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa root@10.1.1.1
```

RouterMonitor's initializer can optionally run xmir-patcher for you:

```bash
.venv/bin/python scripts/xiaomi_init.py --xmir-patcher /path/to/xmir-patcher
```

### 3. Run the initialization script

```bash
.venv/bin/python scripts/xiaomi_init.py
```

The script asks for your Xiaomi router admin account and password (default username `admin`), then:

1. Logs in through the router's local web API with your credentials.
2. Checks the detected model and firmware and confirms support.
3. Connects to the router over SSH (generating `secrets/router_monitor_rsa` if needed).
4. Uploads `router/agent.lua`, `router/capture_udp.lua`, `router/capture.sh`, and `router/init.sh` to `/data/router-monitor/`. The heavier optional `flow_agent_armv7` is not deployed by default; the router only performs lightweight collection and forwarding.
5. Writes `/data/router-monitor/udp_target` with this computer's LAN IP and UDP ports, runs the persistent router setup (SSH key login, DNS query logging, NSS offload disabled, cron/firewall boot hooks), and starts the UDP telemetry/capture daemons.
6. Writes `config.json` (UDP listener on your LAN IP, ports 8201/8202) and downloads the MAC OUI database into `data/oui.txt` (optional).
7. On macOS, installs and starts a launchd service `com.routermonitor`.
8. Opens the dashboard at **http://127.0.0.1:8200**.

Useful options:

```text
--host 10.1.1.1             Router IP address
--username admin            Router web username
--password ...              Router web admin password (otherwise prompted)
--root-password ...         Router root SSH password if key auth is not yet installed
--http-port 8200            Local dashboard port
--transport udp|ssh         Router-to-Mac transport, default udp
--udp-host 10.1.1.7         This computer's LAN IP (auto-detected)
--udp-telemetry-port 8201   UDP port for NDJSON telemetry
--udp-capture-port 8202     UDP port for pcap datagrams
--xmir-patcher PATH         Run xmir-patcher to enable SSH when port 22 is closed
--check-only                Only log in, detect model/firmware, print support status
--skip-router-deploy        Configure local side only
--no-service                Do not install the macOS launchd service
--update-oui                Force refresh of the MAC OUI vendor database
--force                     Continue on an unsupported model
```

Without the macOS service, run the collector directly:

```bash
.venv/bin/python collector.py
```

### 4. Open the dashboard

Open [http://127.0.0.1:8200](http://127.0.0.1:8200).

### 5. Optional: native macOS desktop widget

![RouterMonitor native desktop widget](docs/screenshots/widget.png)

The widget is a real WidgetKit extension, so it snaps to the desktop widget grid, reorders with other widgets, and never overlaps them. It reads the collector API at `http://127.0.0.1:8200` and refreshes on the system schedule (~60 s). Build and install with the Command Line Tools only:

```bash
cd native
./build_clt.sh
cp -R build/RouterMonitor.app /Applications/
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f /Applications/RouterMonitor.app
pluginkit -a /Applications/RouterMonitor.app/Contents/PlugIns/RouterMonitorWidgetExtension.appex
open -a /Applications/RouterMonitor.app
```

Then right-click the desktop, choose **Edit Widgets**, search for **RouterMonitor**, and add the medium widget. The collector must be running on port 8200. (If full Xcode is installed, `native/build.sh` can build the same project via xcodegen/xcodebuild.)

## Using the dashboard

- **Global time window** — choose 10 min / 1 hour / 6 hours / 24 hours, drag the slider for intermediate windows (10 min to 24 h), or pick a date to view a calendar day. Every panel follows the same window.
- **Devices** — shows all devices active in the selected time window (traffic, site visits, or online presence), including devices that are currently offline but were active during that window. Each row shows an explicit online/offline status, and the list is ranked by total traffic in the window. Click a row to select/filter that device; click the arrow button on the right to open the device detail dialog.
- **Device detail dialog** — edit name (alias), model, device type, and notes; inspect rates, window traffic, lifetime traffic, active time, recent sites, or jump to filtering that device.
- **Router resources** — CPU, memory, load average; raw data for short windows and hourly aggregates for longer windows.
- **Online devices** — connected device count over the selected window with peak count.
- **Daily traffic & online devices** — 14-day upload/download totals plus daily peak online-device count (secondary axis), displayed next to router resources.
- **Sites & traffic** — upload/download curves overlaid with compact site session bars. Rows are grouped by site and ranked by attributed site traffic (highest traffic first, not by visit count); each discontinuous visit segment is drawn as its own bar, with the attributed traffic shown next to the site name. Hover a bar for full details (time range, duration, hits, domains, protocols, device). Click a site row to open the **site detail dialog** showing every device that accessed the site, its visit time ranges, and attributed traffic during those visits. Selecting a device filters the whole panel. Traffic that cannot be attributed to a site is shown as an **Unattributed traffic** row so the rows always sum to the window total.
- **Router reboots** — records each router boot/restart time using the kernel boot ID (plus uptime-drop fallback), shows the current uptime, and backfills the most recent reboot from existing metrics.
- **Theme** — toggle dark/light in the header; the choice is stored in browser `localStorage`.
- **Reset/alias APIs** — see [docs/protocol.md](docs/protocol.md#http-api).

### Daily report

```bash
.venv/bin/python report.py                 # today
.venv/bin/python report.py --date 2026-12-25
.venv/bin/python report.py --date 2026-12-25 --json
```

## Configuration

`config.json` is generated by `scripts/xiaomi_init.py` and ignored by git. See `config.example.json`:

| Key | Default | Environment override |
| --- | --- | --- |
| `host` | `10.1.1.1` | `ROUTERMONITOR_HOST` |
| `ssh_port` | `22` | `ROUTERMONITOR_SSH_PORT` |
| `ssh_user` | `root` | `ROUTERMONITOR_SSH_USER` |
| `ssh_key` | `secrets/router_monitor_rsa` | `ROUTERMONITOR_SSH_KEY` |
| `http_host` | `127.0.0.1` | `ROUTERMONITOR_HTTP_HOST` |
| `http_port` | `8200` | `ROUTERMONITOR_HTTP_PORT` |
| `data_dir` | `data` | `ROUTERMONITOR_DATA_DIR` |
| `transport` | `udp` | `ROUTERMONITOR_TRANSPORT` |
| `udp_bind_host` | `0.0.0.0` (init sets LAN IP) | `ROUTERMONITOR_UDP_BIND_HOST` |
| `udp_telemetry_port` | `8201` | `ROUTERMONITOR_UDP_TELEMETRY_PORT` |
| `udp_capture_port` | `8202` | `ROUTERMONITOR_UDP_CAPTURE_PORT` |

The router pushes UDP packets to your Mac's LAN IP. If your Mac's IP changes, re-run `scripts/xiaomi_init.py` (or update `/data/router-monitor/udp_target` on the router). On macOS, allow incoming UDP for Python on ports 8201/8202 if the firewall prompts; the initializer binds the collector to your detected LAN IP. UDP is best-effort: occasional metadata loss is possible, though loss on a normal LAN is negligible. The legacy SSH stream transport remains available by setting `"transport": "ssh"`.

Secrets, data, logs and the local virtualenv are ignored by git.

## Wire protocol and data model

RouterMonitor is designed so other router agents can be implemented independently. The full protocol is documented in **[docs/protocol.md](docs/protocol.md)** and covers:

- Router-to-Mac NDJSON event stream (`hello`, `ping`, `devices`, `traffic`, `dns_query`, `dns_reply`, `sys`, `syslog`).
- Router-to-Mac pcap stream (TLS ClientHello, HTTP request, TCP SYN capture).
- Enrichment rules (site grouping, categories, OUI vendors, device types).
- SQLite storage schema, hourly compaction, and retention.
- HTTP JSON API for building alternate frontends.

## Data collection, compaction and retention

- **Site sessions** (`site_sessions`) are durable records per device + site, updated in place with start/end time, hit count, domains (top 3 kept per session), destination IPs, protocols, and category. Visits within 120 seconds are merged into the same session; larger gaps create a new session. Raw sessions are kept for **7 days**; older sessions are aggregated into `site_stats_hourly` (per hour/device/service: sessions, hits, top domains) before deletion.
- **Site traffic attribution** uses the time-overlap allocation below. The optional conntrack flow agent is not deployed or enabled on 183 MB routers (its Go heap growth triggered OOM); the collector no longer writes/retains `flow_domains` or `ip_services` mapping tables. Site traffic rows are normalized so they never exceed window traffic totals; traffic from periods with no active site sessions remains in the **Unattributed traffic** row, and site rows always add up to the window total exactly.
- **Online presence** stores contiguous per-device intervals in `device_online_ranges(mac, start_minute, end_minute)` (instead of one row per device per minute); `online_minute` keeps the aggregate count per minute for the online device chart.
- **Hourly compaction** runs every 30 seconds and compacts completed hours into:
  - `metrics_hourly` — CPU/memory average and peak, average load.
  - `traffic_hourly` — upload/download bytes per device per hour.
  - `site_traffic_hourly` — optional flow-attributed upload/download bytes per device and service per hour.
  - `dns_hourly` — DNS query counts per device and **base/registrable domain** per hour (subdomains folded with `enrich.base_domain`).
- Raw data is pruned after compaction: 2 hours for 2-second system metrics, 10-second traffic buckets, and 10-second site-attributed traffic buckets; current hour for minute traffic and raw DNS queries.
- **Router reboot history** (`router_reboots`) records each detected boot (`boot_ts`, detection time, boot ID, and observed uptime). The agent includes `/proc/sys/kernel/random/boot_id` in `sys` events; the collector records a reboot when the boot ID changes (or uptime drops sharply for older agents) and backfills past uptime-reset events from existing `system_metrics`.
- **Storage optimization (schema v2)** uses `WITHOUT ROWID` for composite-key tables (`dns_hourly`, `device_online_ranges`, `traffic_*`, `site_traffic_*`, `ip_domains`), drops unused `idx_sessions_mac`, enables incremental auto-vacuum and caps the WAL size. On first startup with an old database, the collector automatically saves a `monitor.db.pre-optimization-YYYYmmdd-HHMMSS.bak` backup beside the DB, migrates in a transaction, and runs VACUUM.
- Aggregate retention: system metrics 30 days, traffic 365 days, DNS hourly 90 days, raw site sessions 7 days, archived site stats 365 days, system errors 30 days, online minute/ranges 30 days, IP-domain cache 30 days, router reboot history 365 days.
- **Backup / restore**: backups are SQLite files such as `data/monitor.db.pre-optimization-20261229-211246.bak`. Stop the collector (`launchctl bootout gui/$(id -u)/com.routermonitor`), restore with `python3 scripts/db_restore.py <backup-file>`, then start the collector again (`launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.routermonitor.plist`).
- Raw packets are never stored; only parsed metadata is decoded on the Mac. HTTPS payloads and URLs are not decrypted.

## Privacy and limitations

RouterMonitor observes network metadata for devices on your LAN. Use it only on networks and devices you are authorized to monitor, and tell household members if appropriate.

- **HTTPS content is not decrypted.** You see the domain (TLS SNI), destination IP/port, rates, bytes, and timing — not URL paths or payload contents.
- **QUIC/UDP sites** are identified through DNS lookups and destination-IP mappings; TLS SNI is unavailable for UDP, so UDP traffic attribution is best-effort. Traffic not matched to a service is spread across active site sessions rather than discarded.
- **Long-lived connections** opened before the flow agent/collector started may lack an exact flow mapping; their traffic is spread across concurrently active site sessions, or reported as Unattributed when no site session was active.
- **DoH/DoT/private relay** bypasses router DNS logging; SNI and traffic totals still apply.
- The capture parser targets the primary `br-lan` subnet and IPv4; guest/IoT bridge traffic and full IPv6 per-site attribution are not currently modeled.
- The router must keep NSS offload (`ecm`) disabled for accurate per-device traffic counters and packet visibility.
- System error capture filters noisy firmware logs; it reports error/warn lines from `/tmp/messages`.

## Project structure

```text
.
├── collector.py              # Mac-side ingestion, enrichment, storage, HTTP API
├── settings.py               # Local configuration and path resolution
├── enrich.py                 # Site grouping, categories, OUI vendor & device type inference
├── report.py                 # Daily behavior report CLI
├── config.example.json       # Example config.json
├── requirements.txt          # Init-script dependency (paramiko)
├── web/
│   └── index.html            # Dashboard (vanilla HTML/CSS/JS, dark + light)
├── router/
│   ├── agent.lua             # Router-side NDJSON telemetry agent (UDP push or stdout)
│   ├── flow_agent.go         # Go source for per-connection conntrack byte delta agent
│   ├── flow_agent_armv7      # Prebuilt static armv7 binary deployed to the router
│   ├── capture_udp.lua       # tcpdump → pcap datagrams over UDP to Mac
│   ├── capture.sh            # Legacy tcpdump stream wrapper for SSH mode
│   └── init.sh               # Persistent router setup + daemon/cron watchdog
├── scripts/
│   ├── xiaomi_init.py        # Xiaomi router check + deploy + local service setup
│   └── update_oui.py         # Download/update MAC OUI vendor database
├── native/
│   ├── RouterMonitorWidgetApp/       # Host app (opens dashboard, hosts the extension)
│   ├── RouterMonitorWidgetExtension/ # WidgetKit medium widget (SwiftUI)
│   ├── build_clt.sh                  # Build/install with Command Line Tools only
│   ├── prepare_overlay.py            # CLT Swift SDK overlay helper
│   ├── build.sh                      # Alternative build via xcodegen/xcodebuild
│   └── project.yml                   # XcodeGen project definition
├── docs/
│   ├── protocol.md           # Open wire protocol and data model
│   └── screenshots/
└── LICENSE                   # MIT
```

## Development

The Mac collector and dashboard use only the Python standard library. `paramiko` is required only by the one-time Xiaomi initializer.

```bash
python3 -m py_compile collector.py enrich.py report.py settings.py scripts/*.py
.venv/bin/python collector.py
```

To refresh vendor data:

```bash
.venv/bin/python scripts/update_oui.py --force
```

## Credits

- Icons: [Lucide](https://lucide.dev/) (ISC License) and [Phosphor Icons](https://phosphoricons.com/) (MIT License), inlined in the dashboard.
- OUI hardware prefix data: fetched at setup time from the nmap `nmap-mac-prefixes` dataset (not bundled in this repository).
- Root SSH enablement on stock Xiaomi firmware: [xmir-patcher](https://github.com/openwrt-xiaomi/xmir-patcher) (separate project; not bundled or affiliated).
- RouterMonitor is an independent project and is not affiliated with Xiaomi.

## License

MIT — see [LICENSE](LICENSE).
