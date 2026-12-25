#!/bin/sh

MON_DIR=/data/router-monitor
DNS_LOG=/tmp/dnsmasq-monitor.log
CRON_FILE=/etc/crontabs/root
CRON_LINE="* * * * * $MON_DIR/init.sh >/dev/null 2>&1"

mkdir -p /tmp/router-monitor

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

exit 0
