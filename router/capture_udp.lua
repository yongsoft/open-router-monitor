local socket = require("socket")
local posix = require("posix")

local HOST = arg and arg[1] or nil
local PORT = arg and tonumber(arg[2]) or nil
if not HOST or not PORT then
  io.stderr:write("usage: lua capture_udp.lua <mac-ip> <udp-port>\n")
  os.exit(1)
end

local mypid = posix.getpid()
local pidfile = "/tmp/router-monitor-capture.pid"
do
  local f = io.open(pidfile, "r")
  if f then
    local old = tonumber(f:read("*l") or "")
    f:close()
    if old and old ~= mypid then
      local cf = io.open("/proc/" .. old .. "/cmdline", "r")
      if cf then
        local cmd = cf:read("*a") or ""
        cf:close()
        if cmd:find("capture", 1, true) then
          os.execute("kill -9 " .. old .. " 2>/dev/null")
        end
      end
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
