#!/bin/sh

MON_DIR=/data/router-monitor
DNS_LOG=/tmp/dnsmasq-monitor.log
CRON_FILE=/etc/crontabs/root
CRON_LINE="* * * * * $MON_DIR/init.sh >/dev/null 2>&1"

mkdir -p /tmp/router-monitor

if [ -f "$MON_DIR/enable_flow_agent" ]; then
  [ -w /proc/sys/net/netfilter/nf_conntrack_acct ] && echo 1 > /proc/sys/net/netfilter/nf_conntrack_acct 2>/dev/null
else
  [ -w /proc/sys/net/netfilter/nf_conntrack_acct ] && echo 0 > /proc/sys/net/netfilter/nf_conntrack_acct 2>/dev/null
fi

if lsmod 2>/dev/null | grep -q '^ecm '; then
  rmmod ecm 2>/dev/null
fi

if [ "$(nvram get ssh_en 2>/dev/null)" != "1" ]; then
  nvram set ssh_en=1 2>/dev/null
  nvram commit 2>/dev/null
fi
if grep -q '= "release"' /etc/init.d/dropbear 2>/dev/null; then
  sed -i 's/= "release"/= "XXXXXX"/g' /etc/init.d/dropbear 2>/dev/null
fi
mkdir -p /etc/dropbear
chmod 700 /etc/dropbear
if [ -f "$MON_DIR/authorized_keys" ]; then
  cp "$MON_DIR/authorized_keys" /etc/dropbear/authorized_keys
  chmod 600 /etc/dropbear/authorized_keys
fi
if ! pidof dropbear >/dev/null 2>&1; then
  /etc/init.d/dropbear enable >/dev/null 2>&1
  /etc/init.d/dropbear restart >/dev/null 2>&1
fi

CURQ=$(uci -q get dhcp.@dnsmasq[0].logqueries 2>/dev/null)
CURF=$(uci -q get dhcp.@dnsmasq[0].logfacility 2>/dev/null)
if [ "$CURQ" != "1" ] || [ "$CURF" != "$DNS_LOG" ]; then
  uci set dhcp.@dnsmasq[0].logqueries='1' 2>/dev/null
  uci set dhcp.@dnsmasq[0].logfacility="$DNS_LOG" 2>/dev/null
  uci commit dhcp 2>/dev/null
  /etc/init.d/dnsmasq restart >/dev/null 2>&1
fi

if [ -f "$DNS_LOG" ] && [ "$(wc -c < "$DNS_LOG" 2>/dev/null)" -gt 5242880 ]; then
  : > "$DNS_LOG"
fi

if ! grep -q "$MON_DIR/init.sh" "$CRON_FILE" 2>/dev/null; then
  echo "$CRON_LINE" >> "$CRON_FILE"
  /etc/init.d/cron restart >/dev/null 2>&1
fi

if ! uci -q get firewall.router_monitor >/dev/null 2>&1; then
  uci set firewall.router_monitor=include
  uci set firewall.router_monitor.type='script'
  uci set firewall.router_monitor.path="$MON_DIR/init.sh"
  uci set firewall.router_monitor.enabled='1'
  uci commit firewall
fi


ensure_daemon() {
  SCRIPT="$1"
  PIDFILE="$2"
  ARG1="$3"
  ARG2="$4"
  OLD=$(cat "$PIDFILE" 2>/dev/null)
  if [ -n "$OLD" ] && [ -r "/proc/$OLD/cmdline" ]; then
    CMD=$(tr '\0' ' ' < "/proc/$OLD/cmdline" 2>/dev/null)
    case "$CMD" in
      *"$SCRIPT"*"$ARG1"*"$ARG2"*) return 0 ;;
    esac
    kill -9 "$OLD" 2>/dev/null
  fi
  if command -v nohup >/dev/null 2>&1; then
    nohup lua "$MON_DIR/$SCRIPT" "$ARG1" "$ARG2" >/dev/null 2>&1 &
  else
    lua "$MON_DIR/$SCRIPT" "$ARG1" "$ARG2" >/dev/null 2>&1 &
  fi
}

ensure_bin_daemon() {
  BIN="$1"
  PIDFILE="$2"
  ARG1="$3"
  ARG2="$4"
  [ -x "$MON_DIR/$BIN" ] || return 0
  OLD=$(cat "$PIDFILE" 2>/dev/null)
  if [ -n "$OLD" ] && [ -r "/proc/$OLD/cmdline" ]; then
    CMD=$(tr '\0' ' ' < "/proc/$OLD/cmdline" 2>/dev/null)
    case "$CMD" in
      *"$BIN"*"$ARG1"*"$ARG2"*) return 0 ;;
    esac
    kill -9 "$OLD" 2>/dev/null
  fi
  "$MON_DIR/$BIN" "$ARG1" "$ARG2" >/dev/null 2>&1 &
}

UDP_TARGET_FILE="$MON_DIR/udp_target"
if [ -f "$UDP_TARGET_FILE" ]; then
  read UDP_HOST UDP_TPORT UDP_CPORT < "$UDP_TARGET_FILE" 2>/dev/null
  if [ -n "$UDP_HOST" ] && [ -n "$UDP_TPORT" ] && [ -n "$UDP_CPORT" ]; then
    ensure_daemon agent.lua /tmp/router-monitor-agent.pid "$UDP_HOST" "$UDP_TPORT"
    ensure_daemon capture_udp.lua /tmp/router-monitor-capture.pid "$UDP_HOST" "$UDP_CPORT"
    if [ -f "$MON_DIR/enable_flow_agent" ]; then
      ensure_bin_daemon flow_agent_armv7 /tmp/router-monitor-flow.pid "$UDP_HOST" "$UDP_TPORT"
    else
      FLOW_PID=$(cat /tmp/router-monitor-flow.pid 2>/dev/null)
      if [ -n "$FLOW_PID" ] && [ -r "/proc/$FLOW_PID/cmdline" ]; then
        CMD=$(tr '\0' ' ' < "/proc/$FLOW_PID/cmdline" 2>/dev/null)
        case "$CMD" in
          *flow_agent_armv7*) kill -9 "$FLOW_PID" 2>/dev/null ;;
        esac
      fi
    fi
  fi
fi

exit 0
