#!/bin/sh
PIDFILE=/tmp/router-monitor-capture.pid
if [ -f "$PIDFILE" ]; then
  OLD=$(cat "$PIDFILE" 2>/dev/null)
  if [ -n "$OLD" ] && [ -d "/proc/$OLD" ]; then
    CMD=$(tr '\0' ' ' < "/proc/$OLD/cmdline" 2>/dev/null)
    case "$CMD" in
      *tcpdump*) kill "$OLD" 2>/dev/null ;;
    esac
  fi
fi
echo $$ > "$PIDFILE"
exec tcpdump -i br-lan -nn -s 0 -U -w - '((tcp port 443 and tcp[((tcp[12:1] & 0xf0) >> 2):2] = 0x1603) or (tcp port 80 and (tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x47455420 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x504f5354 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x48454144 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x50555420 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x44454c45 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x4f505449 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x50415443 or tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x434f4e4e)) or (tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn))'
