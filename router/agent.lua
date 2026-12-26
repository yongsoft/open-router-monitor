local cjson = require("cjson")
local socket = require("socket")
local posix = require("posix")

local UDP_HOST = arg and arg[1] or nil
local UDP_PORT = arg and tonumber(arg[2]) or nil
local udp_sock = nil
if UDP_HOST and UDP_PORT then
  local ok, err = pcall(function()
    local s = socket.udp()
    s:setpeername(UDP_HOST, UDP_PORT)
    udp_sock = s
  end)
  if not ok then
    io.stderr:write("udp init failed: " .. tostring(err) .. "\n")
    os.exit(1)
  end
end

local DNS_LOG = "/tmp/dnsmasq-monitor.log"
local LEASES = "/tmp/dhcp.leases"
local ARP = "/proc/net/arp"

io.stdout:setvbuf("line")

local function emit(obj)
  local payload = cjson.encode(obj)
  if udp_sock then
    if #payload < 60000 then
      udp_sock:send(payload .. "\n")
    end
    return
  end
  local ok = io.stdout:write(payload, "\n")
  if not ok then os.exit(0) end
end

local function capture_alive()
  local f = io.open("/tmp/router-monitor-capture.pid", "r")
  if not f then return false end
  local pid = tonumber(f:read("*l") or "")
  f:close()
  if not pid then return false end
  local cf = io.open("/proc/" .. pid .. "/cmdline", "r")
  if not cf then return false end
  local cmd = cf:read("*a") or ""
  cf:close()
  return cmd:find("capture", 1, true) ~= nil
end

local function sh(cmd)
  local f = io.popen(cmd)
  if not f then return "" end
  local s = f:read("*a") or ""
  f:close()
  return s
end

local function pid_is_script(pid, needle)
  if not pid then return false end
  local f = io.open("/proc/" .. pid .. "/cmdline", "r")
  if not f then return false end
  local cmd = f:read("*a") or ""
  f:close()
  return cmd:find(needle, 1, true) ~= nil
end

local function acquire_lock(lockdir)
  local mypid_local = posix.getpid()
  for attempt = 1, 3 do
    local rc = os.execute("mkdir '" .. lockdir .. "' 2>/dev/null")
    if rc == 0 or rc == true then
      local w = io.open(lockdir .. "/pid", "w")
      if w then
        w:write(tostring(mypid_local))
        w:close()
      end
      return true
    end
    local f = io.open(lockdir .. "/pid", "r")
    local old = nil
    if f then
      old = tonumber(f:read("*l") or "")
      f:close()
    end
    if not old then
      socket.sleep(0.2)
      f = io.open(lockdir .. "/pid", "r")
      if f then
        old = tonumber(f:read("*l") or "")
        f:close()
      end
    end
    if old and old ~= mypid_local and pid_is_script(old, "agent.lua") then
      return false
    else
      os.execute("rm -rf '" .. lockdir .. "' 2>/dev/null")
    end
  end
  return false
end

local mypid = posix.getpid()
local lockdir = "/tmp/router-monitor-agent.lock"
local pidfile = "/tmp/router-monitor-agent.pid"
if not acquire_lock(lockdir) then
  os.exit(0)
end
do
  local f = io.open(pidfile, "r")
  if f then
    local old = tonumber(f:read("*l") or "")
    f:close()
    if old and old ~= mypid and pid_is_script(old, "agent.lua") then
      sh("kill -9 " .. old .. " 2>/dev/null")
    end
  end
  local w = io.open(pidfile, "w")
  if w then
    w:write(tostring(mypid))
    w:close()
  end
end

local port_iface = {}
local ip_mac = {}

local function norm_mac(mac)
  if not mac then return nil end
  mac = mac:lower()
  if mac == "00:00:00:00:00:00" then return nil end
  if not mac:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") then return nil end
  return mac
end

local function refresh_ports()
  port_iface = {}
  for _, iface in ipairs({ "eth1", "wl0", "wl1", "wl5" }) do
    local f = io.open("/sys/class/net/br-lan/brif/" .. iface .. "/port_no", "r")
    if f then
      local v = f:read("*l")
      f:close()
      if v then
        local n = tonumber(v:gsub("0x", ""), 16)
        if n then port_iface[n] = iface end
      end
    end
  end
end

local function ensure_rules()
  sh("ipset create mon_up hash:ip counters -exist; ipset create mon_down hash:ip counters -exist")
  sh("iptables -N MON_UP 2>/dev/null; iptables -N MON_DOWN 2>/dev/null")
  local ok1 = sh("iptables -C FORWARD -i br-lan -o pppoe-wan -m set --match-set mon_up src -j MON_UP >/dev/null 2>&1 && echo 1")
  if ok1:match("1") == nil then
    sh("iptables -I FORWARD 1 -i br-lan -o pppoe-wan -m set --match-set mon_up src -j MON_UP")
  end
  local ok2 = sh("iptables -C FORWARD -i pppoe-wan -o br-lan -m set --match-set mon_down dst -j MON_DOWN >/dev/null 2>&1 && echo 1")
  if ok2:match("1") == nil then
    sh("iptables -I FORWARD 1 -i pppoe-wan -o br-lan -m set --match-set mon_down dst -j MON_DOWN")
  end
end

local known_ips = {}
local synced_ips = {}

local function resync_ipsets()
  local cmds = {}
  for ip in pairs(synced_ips) do
    cmds[#cmds + 1] = "ipset add mon_up " .. ip .. " -exist; ipset add mon_down " .. ip .. " -exist"
  end
  if #cmds > 0 then sh(table.concat(cmds, "; ")) end
end

local function collect_devices()
  local by_mac = {}
  local ok = pcall(function()
    for line in io.lines(LEASES) do
      local expire, mac, ip, host = line:match("^(%d+)%s+(%S+)%s+(%S+)%s+(%S+)")
      mac = norm_mac(mac)
      if mac and ip and ip:match("^%d+%.%d+%.%d+%.%d+$") and ip ~= "0.0.0.0" then
        if host == "*" or host == "" then host = nil end
        by_mac[mac] = { mac = mac, ip = ip, hostname = host, iface = "br-lan", from_lease = true }
      end
    end
  end)
  pcall(function()
    for line in io.lines(ARP) do
      local ip, flags, mac, iface = line:match("^(%S+)%s+%S+%s+(%S+)%s+(%S+)%s+%S+%s+(%S+)")
      mac = norm_mac(mac)
      if mac and ip and ip:match("^%d+%.%d+%.%d+%.%d+$") then
        local item = by_mac[mac]
        if not item then
          item = { mac = mac, ip = ip }
          by_mac[mac] = item
        elseif not item.from_lease then
          if flags == "0x2" then
            item.ip = ip
          end
        end
        if iface and iface ~= "" then item.iface = iface end
        item.arp = item.arp or (flags == "0x2")
      end
    end
  end)
  local mac_port = {}
  local br = sh("brctl showmacs br-lan 2>/dev/null")
  for line in br:gmatch("[^\n]+") do
    local port, mac, local_flag = line:match("^%s*(%d+)%s+([%x:]+)%s+(%S+)")
    mac = norm_mac(mac)
    if mac and local_flag == "no" then mac_port[mac] = tonumber(port) end
  end
  local devices = {}
  local ipset_cmds = {}
  ip_mac = {}
  for mac, item in pairs(by_mac) do
    if item.iface == "br-lan" then
      local port = mac_port[mac]
      local iface = port and port_iface[port]
      if iface == "eth1" then
        item.link = "wired"
      elseif iface then
        item.link = "wifi"
      end
      if item.ip then
        ip_mac[item.ip] = mac
        known_ips[item.ip] = true
        if not synced_ips[item.ip] then
          synced_ips[item.ip] = true
          ipset_cmds[#ipset_cmds + 1] = "ipset add mon_up " .. item.ip .. " -exist; ipset add mon_down " .. item.ip .. " -exist"
        end
      end
    elseif item.iface == "br-miot" then
      item.link = "miot"
    end
    devices[#devices + 1] = item
  end
  if #ipset_cmds > 0 then sh(table.concat(ipset_cmds, "; ")) end
  table.sort(devices, function(a, b)
    return (a.ip or "") < (b.ip or "")
  end)
  return devices
end

local function emit_devices()
  local devices = collect_devices()
  emit({ t = "devices", ts = os.time(), items = devices })
end

local function parse_ipset(name)
  local out = {}
  local text = sh("ipset list " .. name .. " 2>/dev/null")
  local members = text:match("Members:\n(.*)$") or ""
  for line in members:gmatch("[^\n]+") do
    local ip, packets, bytes = line:match("^(%d+%.%d+%.%d+%.%d+)%s+packets%s+(%d+)%s+bytes%s+(%d+)")
    if ip then
      out[ip] = { packets = tonumber(packets) or 0, bytes = tonumber(bytes) or 0 }
    end
  end
  return out
end

local traffic_base = {}
local traffic_first = true

local function poll_traffic()
  local up = parse_ipset("mon_up")
  local down = parse_ipset("mon_down")
  local ts = os.time()
  local items = {}
  local ips = {}
  for ip in pairs(up) do ips[ip] = true end
  for ip in pairs(down) do ips[ip] = true end
  for ip in pairs(ips) do
    local u = up[ip] and up[ip].bytes or 0
    local d = down[ip] and down[ip].bytes or 0
    local base = traffic_base[ip]
    if not base then
      base = { up = u, down = d }
      traffic_base[ip] = base
    end
    local du = u - base.up
    local dd = d - base.down
    if du < 0 then du = 0 end
    if dd < 0 then dd = 0 end
    base.up = u
    base.down = d
    if not traffic_first and (du > 0 or dd > 0) then
      items[#items + 1] = {
        ip = ip,
        mac = ip_mac[ip],
        up = du,
        down = dd,
        up_total = u,
        down_total = d,
      }
    end
  end
  traffic_first = false
  if #items > 0 then
    emit({ t = "traffic", ts = ts, items = items })
  end
end

local dns_offset = nil
local dns_partial = ""
local qmap = {}

local function purge_qmap(ts)
  for qid, v in pairs(qmap) do
    if ts - v.ts > 120 then qmap[qid] = nil end
  end
end

local function parse_dns_line(line, ts)
  local body = line:match("dnsmasq%[%d+%]:%s*(.*)$")
  if not body then return end
  local qid, client, rest = body:match("^(%d+)%s+([%d%.]+)/%d+%s+(.*)$")
  if qid then
    local qtype, domain = rest:match("^query%[([^%]]+)%]%s+(%S+)")
    if qtype and domain then
      qmap[qid] = { ts = ts, client = client, domain = domain, qtype = qtype }
      emit({ t = "dns_query", ts = ts, client = client, domain = domain, qtype = qtype })
      return
    end
    local name, val = rest:match("^reply%s+(%S+)%s+is%s+(%S+)")
    if not name then name, val = rest:match("^cached%s+(%S+)%s+is%s+(%S+)") end
    if name and val then
      local info = qmap[qid]
      local ip = val:match("^(%d+%.%d+%.%d+%.%d+)$")
      emit({
        t = "dns_reply",
        ts = ts,
        client = client,
        qid = qid,
        qdomain = info and info.domain or name,
        name = name,
        value = val,
        ip = ip,
      })
    end
    return
  end
  local qtype, domain, from = body:match("^query%[([^%]]+)%]%s+(%S+)%s+from%s+([%d%.]+)")
  if qtype and domain then
    emit({ t = "dns_query", ts = ts, client = from, domain = domain, qtype = qtype })
  end
end

local function poll_dns()
  local probe = io.open(DNS_LOG, "r")
  if not probe then return end
  local size = probe:seek("end")
  probe:close()
  if dns_offset == nil then
    dns_offset = size
    return
  end
  if size < dns_offset then
    dns_offset = 0
    dns_partial = ""
  end
  if size == dns_offset then return end
  local f = io.open(DNS_LOG, "r")
  if not f then return end
  f:seek("set", dns_offset)
  local data = f:read("*a") or ""
  f:close()
  dns_offset = dns_offset + #data
  local text = dns_partial .. data
  local ts = os.time()
  local start = 1
  while true do
    local nl = text:find("\n", start, true)
    if not nl then break end
    local line = text:sub(start, nl - 1)
    parse_dns_line(line, ts)
    start = nl + 1
  end
  dns_partial = text:sub(start)
  if #dns_partial > 4096 then dns_partial = "" end
  purge_qmap(ts)
end


local SYSLOG_FILE = "/tmp/messages"
local CPU_CORES = 2
local cpu_prev_total = nil
local cpu_prev_idle = nil

local function round2(v)
  return math.floor(v * 100 + 0.5) / 100
end

local function read_boot_id()
  local f = io.open("/proc/sys/kernel/random/boot_id", "r")
  if not f then return "" end
  local v = f:read("*l") or ""
  f:close()
  return v:match("^%s*(%S+)") or ""
end

local ROUTER_BOOT_ID = read_boot_id()

local function poll_sys()
  local total, idle, cores
  local f = io.open("/proc/stat", "r")
  if f then
    for line in f:lines() do
      if line:match("^cpu%s") then
        local nums = {}
        for n in line:gmatch("%d+") do nums[#nums + 1] = tonumber(n) end
        local id = (nums[4] or 0) + (nums[5] or 0)
        local tot = 0
        for i = 1, #nums do tot = tot + nums[i] end
        total, idle = tot, id
      elseif line:match("^cpu%d+%s") then
        cores = (cores or 0) + 1
      end
    end
    f:close()
  end
  if cores and cores > 0 then CPU_CORES = cores end
  local cpu_pct = nil
  if total and cpu_prev_total and total > cpu_prev_total then
    local dt = total - cpu_prev_total
    local di = idle - cpu_prev_idle
    if di < 0 then di = 0 end
    if di > dt then di = dt end
    cpu_pct = round2(100 * (1 - di / dt))
    if cpu_pct < 0 then cpu_pct = 0 end
    if cpu_pct > 100 then cpu_pct = 100 end
  end
  if total then
    cpu_prev_total = total
    cpu_prev_idle = idle
  end
  local mem = {}
  local mf = io.open("/proc/meminfo", "r")
  if mf then
    for line in mf:lines() do
      local k, v = line:match("^([%w_%(]+):%s*(%d+)")
      if k then mem[k] = tonumber(v) end
    end
    mf:close()
  end
  local total_kb = mem["MemTotal"] or 0
  local avail_kb = mem["MemAvailable"]
  if not avail_kb then
    avail_kb = (mem["MemFree"] or 0) + (mem["Buffers"] or 0) + (mem["Cached"] or 0)
  end
  local free_kb = mem["MemFree"] or 0
  local used_kb = total_kb - avail_kb
  if used_kb < 0 then used_kb = 0 end
  local mem_pct = total_kb > 0 and round2(100 * used_kb / total_kb) or 0
  local load1, load5, load15 = 0, 0, 0
  local lf = io.open("/proc/loadavg", "r")
  if lf then
    local line = lf:read("*l") or ""
    lf:close()
    local a, b, c = line:match("^([%d%.]+)%s+([%d%.]+)%s+([%d%.]+)")
    load1 = tonumber(a) or 0
    load5 = tonumber(b) or 0
    load15 = tonumber(c) or 0
  end
  local uptime = 0
  local uf = io.open("/proc/uptime", "r")
  if uf then
    local line = uf:read("*l") or ""
    uf:close()
    uptime = tonumber(line:match("^([%d%.]+)")) or 0
  end
  if cpu_pct then
    emit({
      t = "sys",
      ts = os.time(),
      cpu = cpu_pct,
      cores = CPU_CORES,
      mem_total_kb = total_kb,
      mem_avail_kb = avail_kb,
      mem_free_kb = free_kb,
      mem_used_kb = used_kb,
      mem_pct = mem_pct,
      load1 = load1,
      load5 = load5,
      load15 = load15,
      uptime = round2(uptime),
      boot_id = ROUTER_BOOT_ID,
    })
  end
end

local err_offset = nil
local err_partial = ""

local error_patterns = {
  "panic", "oom%-killer", "out of memory", "killed process", "segfault",
  "general protection", "unable to handle", "call trace", "fatal", "crash",
  "corrupt", "i/o error", "no space left", "watchdog", "timed out", "timeout",
  "failed", "failure", " error", "error:", "error ",
  "denied", "refused", "hardware error", "link is down", "reset timeout",
  "reset failed", "unable to", "cannot",
}

local warn_patterns = {
  "warn", "retry", "reset", "deauth", "low memory", "weak",
}

local ignore_patterns = {
  "no mesh_version", "miwifi%-roam", "wifi_log:", "mimesh_info", "cap_whc_des",
  "dropbear%[%d+%]: child connection", "dropbear%[%d+%]: pubkey auth",
  "dropbear%[%d+%]: exit", "dropbear%[%d+%]: password auth",
  "hostapd:.*disassociated", "hostapd:.*associated", "hostapd:.*deauthenticated",
}

local function match_any(text, patterns)
  for _, pat in ipairs(patterns) do
    if text:find(pat) then return true end
  end
  return false
end

local function parse_syslog_line(line, ts)
  local lower = line:lower()
  if match_any(lower, ignore_patterns) then return end
  local level = nil
  if match_any(lower, error_patterns) then
    level = "error"
  elseif match_any(lower, warn_patterns) then
    level = "warn"
  end
  if not level then return end
  local prog, msg = line:match("^%S+%s+%S+%s+([^:]+):%s*(.*)$")
  local source = "syslog"
  local message = line
  if prog then
    source = prog:match("^([^%[]+)") or prog
    message = msg or ""
  end
  if #message > 500 then message = message:sub(1, 500) end
  emit({ t = "syslog", ts = ts, level = level, source = source, message = message })
end

local function poll_syslog()
  local probe = io.open(SYSLOG_FILE, "r")
  if not probe then return end
  local size = probe:seek("end")
  probe:close()
  if err_offset == nil then
    err_offset = size
    return
  end
  if size < err_offset then
    err_offset = 0
    err_partial = ""
  end
  if size == err_offset then return end
  local f = io.open(SYSLOG_FILE, "r")
  if not f then return end
  f:seek("set", err_offset)
  local data = f:read("*a") or ""
  f:close()
  err_offset = err_offset + #data
  local text = err_partial .. data
  local ts = os.time()
  local start = 1
  while true do
    local nl = text:find("\n", start, true)
    if not nl then break end
    local line = text:sub(start, nl - 1)
    parse_syslog_line(line, ts)
    start = nl + 1
  end
  err_partial = text:sub(start)
  if #err_partial > 4096 then err_partial = "" end
end

refresh_ports()
ensure_rules()
emit({ t = "hello", ts = os.time(), router = "XiaoQiang" })
emit_devices()
poll_traffic()
poll_sys()
poll_syslog()
dns_offset = nil
local last_traffic = 0
local last_sys = socket.gettime()
local last_syslog = socket.gettime()
local last_dev = socket.gettime()
local last_rules = socket.gettime()
local last_ports = socket.gettime()
local last_ping = socket.gettime()

while true do
  poll_dns()
  local t = socket.gettime()
  if t - last_syslog >= 1 then
    last_syslog = t
    poll_syslog()
  end
  if t - last_sys >= 2 then
    last_sys = t
    poll_sys()
  end
  if t - last_ping >= 5 then
    last_ping = t
    emit({ t = "ping", ts = os.time(), capture = capture_alive() })
  end
  if t - last_traffic >= 1 then
    last_traffic = t
    poll_traffic()
  end
  if t - last_dev >= 5 then
    last_dev = t
    emit_devices()
  end
  if t - last_rules >= 30 then
    last_rules = t
    ensure_rules()
    resync_ipsets()
  end
  if t - last_ports >= 60 then
    last_ports = t
    refresh_ports()
  end
  socket.sleep(0.25)
end
