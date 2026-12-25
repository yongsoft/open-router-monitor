local socket = require("socket")
local posix = require("posix")

local HOST = arg and arg[1] or nil
local PORT = arg and tonumber(arg[2]) or nil
if not HOST or not PORT then
  io.stderr:write("usage: lua capture_udp.lua <mac-ip> <udp-port>\n")
  os.exit(1)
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
    if old and old ~= mypid_local and pid_is_script(old, "capture_udp") then
      return false
    else
      os.execute("rm -rf '" .. lockdir .. "' 2>/dev/null")
    end
  end
  return false
end

local mypid = posix.getpid()
local lockdir = "/tmp/router-monitor-capture.lock"
local pidfile = "/tmp/router-monitor-capture.pid"
if not acquire_lock(lockdir) then
  os.exit(0)
end
do
  local f = io.open(pidfile, "r")
  if f then
    local old = tonumber(f:read("*l") or "")
    f:close()
    if old and old ~= mypid and pid_is_script(old, "capture") then
      os.execute("kill -9 " .. old .. " 2>/dev/null")
    end
  end
  local w = io.open(pidfile, "w")
  if w then
    w:write(tostring(mypid))
    w:close()
  end
end

local udp = socket.udp()
udp:setpeername(HOST, PORT)

local filter = [[((tcp port 443 and tcp[((tcp[12:1] & 0xf0) >> 2):2] = 0x1603) or (tcp port 80 and (tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x47455420 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x504f5354 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x48454144 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x50555420 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x44454c45 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x4f505449 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x50415443 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x434f4e4e)) or (tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn))]]
local cmd = "tcpdump -i br-lan -nn -s 2048 -U -w - '" .. filter .. "' 2>/dev/null"
local pipe = io.popen(cmd, "r")
if not pipe then
  io.stderr:write("failed to start tcpdump\n")
  os.execute("rm -rf '" .. lockdir .. "' 2>/dev/null")
  os.exit(1)
end

local function readn(n)
  local parts = {}
  local remain = n
  while remain > 0 do
    local chunk = pipe:read(remain)
    if not chunk or #chunk == 0 then
      return nil
    end
    parts[#parts + 1] = chunk
    remain = remain - #chunk
  end
  return table.concat(parts)
end

local global_header = readn(24)
if not global_header then
  pipe:close()
  os.exit(0)
end

while true do
  local rec_header = readn(16)
  if not rec_header then break end
  local b9, b10, b11, b12 = rec_header:byte(9, 12)
  local incl_len = b9 + b10 * 256 + b11 * 65536 + b12 * 16777216
  if incl_len > 65000 then break end
  local pkt = readn(incl_len)
  if not pkt then break end
  local datagram = global_header .. rec_header .. pkt
  if #datagram <= 65000 then
    udp:send(datagram)
  end
end
pipe:close()
os.execute("rm -rf '" .. lockdir .. "' 2>/dev/null")
