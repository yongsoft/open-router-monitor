# RouterMonitor

A local-first household network monitor for rooted Xiaomi routers. RouterMonitor collects device presence, traffic volume, DNS queries, site visits, system health, and router errors in real time, streams them to a Mac over SSH, and turns them into a clean, searchable behavior timeline in a local web dashboard.

No cloud services. No account required. Everything stays on your LAN and your computer.

![RouterMonitor dashboard (dark theme)](docs/screenshots/dashboard-dark.png)

## Features

- **Unified sliding time window** — one global control (presets + slider + calendar day mode) drives every panel: router CPU/memory, online devices, traffic charts, site sessions, and device rankings.
- **Router health** — CPU and memory curves, load average, uptime, and deduplicated system errors from the router log.
- **Online devices** — presence history and device ranking by traffic in the selected window.
- **Per-device traffic** — upload/download totals and rates, measured on the router with `ipset` counters (no full packet mirroring).
- **Site sessions** — TLS SNI, HTTP host/URL, DNS, and TCP connection metadata merged into compact per-device, per-site start/end session bars aligned with the traffic graph.
- **Site detail dialog** — click any site row to see every device that visited that site in the current window, each device's visit time segments, session counts, and estimated traffic during those visit intervals.
- **Site grouping and categories** — CDN/static/subdomains are folded into the brand site (e.g. QQ, WeChat, Sina, Baidu, Douyin, Apple, Microsoft) and tagged with categories such as Social, News, Video, Music, Gaming, Shopping, Cloud, AI, Smart Home, and more.
- **Device enrichment** — MAC OUI vendor lookup, device-type inference, editable alias, model, type, and notes from a device detail dialog.
- **Hourly compaction** — raw high-frequency samples are aggregated into hourly tables automatically and pruned, so long-running use does not create unbounded raw data.
- **Local reports** — `report.py` prints a daily per-device behavior report using the compacted data.
- **Dark and light themes** — responsive UI with smooth charts and a device detail dialog.

| Light theme | Device details |
| --- | --- |
| ![Light theme](docs/screenshots/dashboard-light.png) | ![Device dialog](docs/screenshots/device-details.png) |

![Site detail dialog](docs/screenshots/site-details.png)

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
┌──────────────────────────── Xiaomi router (root SSH) ────────────────────────────┐
│                                                                                    │
│  agent.lua  ── NDJSON over SSH stdout ──┐   devices, traffic counters,            │
│                                         │   DNS queries, CPU/memory, syslog       │
│  capture.sh / tcpdump ── pcap over SSH ─┤   TLS SNI, HTTP Host, TCP SYN           │
│                                         │                                         │
│  /data/router-monitor/init.sh ── persistent boot setup: SSH key,                  │
│                                    DNS logging, NSS offload off, iptables/ipset    │
└─────────────────────────────────────────┼──────────────────────────────────────────┘
                                          │ SSH (key auth)
                                          ▼
┌──────────────────────────── Mac (RouterMonitor) ───────────────────────────────────┐
│  collector.py                                                                      │
│   ├─ SSH agent stream → normalize → SQLite (data/monitor.db)                       │
│   ├─ SSH pcap stream  → parse SNI/HTTP/TCP → site_sessions                         │
│   ├─ device enrichment (OUI vendor + type inference + aliases)                     │
│   ├─ hourly compaction + retention pruning                                         │
│   └─ local HTTP server + JSON API → http://127.0.0.1:8788                          │
│                                                                                    │
│  web/index.html  — dashboard (dark/light, slider window, charts, sessions, dialog)  │
│  report.py       — daily behavior report from SQLite                               │
└────────────────────────────────────────────────────────────────────────────────────┘
```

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
4. Uploads `router/agent.lua`, `router/capture.sh`, and `router/init.sh` to `/data/router-monitor/`.
5. Runs the persistent router setup (SSH key login, DNS query logging, NSS offload disabled, cron/firewall boot hooks).
6. Writes `config.json` and downloads the MAC OUI database into `data/oui.txt` (optional).
7. On macOS, installs and starts a launchd service `com.routermonitor`.
8. Opens the dashboard at **http://127.0.0.1:8788**.

Useful options:

```text
--host 10.1.1.1             Router IP address
--username admin            Router web username
--password ...              Router web admin password (otherwise prompted)
--root-password ...         Router root SSH password if key auth is not yet installed
--http-port 8788            Local dashboard port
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

Open [http://127.0.0.1:8788](http://127.0.0.1:8788).

## Using the dashboard

- **Global time window** — choose 10 min / 1 hour / 6 hours / 24 hours, drag the slider for intermediate windows (10 min to 24 h), or pick a date to view a calendar day. Every panel follows the same window.
- **Devices** — shows all devices active in the selected time window (traffic, site visits, or online presence), including devices that are currently offline but were active during that window. Each row shows an explicit online/offline status, and the list is ranked by total traffic in the window. Click a row to select/filter that device; click the arrow button on the right to open the device detail dialog.
- **Device detail dialog** — edit name (alias), model, device type, and notes; inspect rates, window traffic, lifetime traffic, active time, recent sites, or jump to filtering that device.
- **Router resources** — CPU, memory, load average; raw data for short windows and hourly aggregates for longer windows.
- **Online devices** — connected device count over the selected window with peak count.
- **Sites & traffic** — upload/download curves overlaid with compact site session bars. Rows are grouped by site and ranked by estimated site traffic (highest traffic first, not by visit count); each discontinuous visit segment is drawn as its own bar, with the estimated traffic shown next to the site name. Hover a bar for full details (time range, duration, hits, domains, protocols, device). Click a site row to open the **site detail dialog** showing every device that accessed the site, its visit time ranges, and estimated traffic during those visits. Selecting a device filters the whole panel.
- **System errors** — deduplicated router kernel/service errors with occurrence counts.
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
| `http_port` | `8788` | `ROUTERMONITOR_HTTP_PORT` |
| `data_dir` | `data` | `ROUTERMONITOR_DATA_DIR` |

Secrets, data, logs and the local virtualenv are ignored by git.

## Wire protocol and data model

RouterMonitor is designed so other router agents can be implemented independently. The full protocol is documented in **[docs/protocol.md](docs/protocol.md)** and covers:

- Router-to-Mac NDJSON event stream (`hello`, `ping`, `devices`, `traffic`, `dns_query`, `dns_reply`, `sys`, `syslog`).
- Router-to-Mac pcap stream (TLS ClientHello, HTTP request, TCP SYN capture).
- Enrichment rules (site grouping, categories, OUI vendors, device types).
- SQLite storage schema, hourly compaction, and retention.
- HTTP JSON API for building alternate frontends.

## Data collection, compaction and retention

- **Site sessions** (`site_sessions`) are durable records per device + site, updated in place with start/end time, hit count, domains, destination IPs, protocols, and category. Visits within 120 seconds are merged into the same session; larger gaps create a new session.
- **Site traffic is estimated** from each device's total traffic during the intervals it visited that site (exact per-site byte accounting is not available on this router platform). The dialog labels the value as an estimate and also shows the device's total traffic for the selected window.
- **Hourly compaction** runs every 30 seconds and compacts completed hours into:
  - `metrics_hourly` — CPU/memory average and peak, average load.
  - `traffic_hourly` — upload/download bytes per device per hour.
  - `dns_hourly` — DNS query counts per device and domain per hour.
- Raw data is pruned after compaction: 2 hours for 2-second system metrics and 10-second traffic buckets, current hour for minute traffic and raw DNS queries.
- Aggregate retention: system metrics 30 days, traffic 365 days, DNS and site sessions 90 days, system errors 30 days.
- Raw packets are never stored; only parsed metadata is decoded on the Mac. HTTPS payloads and URLs are not decrypted.

## Privacy and limitations

RouterMonitor observes network metadata for devices on your LAN. Use it only on networks and devices you are authorized to monitor, and tell household members if appropriate.

- **HTTPS content is not decrypted.** You see the domain (TLS SNI), destination IP/port, rates, bytes, and timing — not URL paths or payload contents.
- **QUIC/UDP sites** are identified through DNS lookups; only per-device traffic totals are available for UDP.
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
│   ├── agent.lua             # Router-side NDJSON telemetry agent
│   ├── capture.sh            # tcpdump capture wrapper with single-instance guard
│   └── init.sh               # Persistent router setup (SSH, DNS logs, NSS off, cron)
├── scripts/
│   ├── xiaomi_init.py        # Xiaomi router check + deploy + local service setup
│   └── update_oui.py         # Download/update MAC OUI vendor database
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

- Icons: [Lucide](https://lucide.dev/) (ISC License), inlined in the dashboard.
- OUI hardware prefix data: fetched at setup time from the nmap `nmap-mac-prefixes` dataset (not bundled in this repository).
- Root SSH enablement on stock Xiaomi firmware: [xmir-patcher](https://github.com/openwrt-xiaomi/xmir-patcher) (separate project; not bundled or affiliated).
- RouterMonitor is an independent project and is not affiliated with Xiaomi.

## License

MIT — see [LICENSE](LICENSE).
