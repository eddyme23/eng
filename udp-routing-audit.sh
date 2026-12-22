#!/usr/bin/env bash
set -euo pipefail

[[ "${EUID}" -eq 0 ]] || { echo 'Run as root.' >&2; exit 1; }

echo '===== v6 UDP routing audit (read-only) ====='
echo
state_dir="${V6_STATE_DIR:-/etc/frimps-v6}"
socksip_range='1195-3999'
udpx_reserved=0
fastdns_port=""
udpx_port=""
if [[ -s "$state_dir/udpx-1707-reservation.json" ]] && command -v jq >/dev/null && jq -e '.schema == 1 and .owner == "eng-udpx-1707" and .port == 1707' "$state_dir/udpx-1707-reservation.json" >/dev/null; then
  udpx_reserved=1
  socksip_range='1195-1706,1708-3999'
fi
echo '[expected dedicated public UDP routes]'
cat <<'EOF'
53                SlowDNS
443               Hysteria 2
1194              OpenVPN
4000              WireGuard
6000-19999        ZiVPN public range
20000-50000       Hysteria 1 public range
50001-65535       UDP Custom
EOF
printf '%-18s SocksIP UDP (isolated network)\n' "$socksip_range"
((udpx_reserved == 0)) || echo '1707              UDPx -> OpenVPN UDP1194'
for config in fastdns udpx; do
  if [[ -s "$state_dir/$config.json" ]] && command -v jq >/dev/null; then
    value="$(jq -r '.port // empty' "$state_dir/$config.json")"
    if [[ $value =~ ^[0-9]+$ ]]; then
      printf -v "${config}_port" '%s' "$value"
      printf '%s UDP             %s configured public listener\n' "$value" "$config"
    fi
  fi
done
echo
echo '[dedicated UDP listeners]'
# Filter in ss itself: BadVPN creates many ephemeral outbound UDP sockets.
ss -lunp '( sport = :1707 or sport = :5454 or sport = :53 or sport = :443 or sport = :1194 or sport = :4000 or sport = :5667 or sport = :36712 or sport = :36717 )' || true
echo '[BadVPN UDP socket count, including outbound sockets]'
ss -Hlunp 2>/dev/null | awk '/badvpn-udpgw/ {n++} END {print n+0}' || true
echo
echo '[nftables rules mentioning UDP, DNAT, or redirect]'
if command -v nft >/dev/null 2>&1; then
  nft list ruleset 2>/dev/null | grep -Ei 'udp|dnat|redirect' || true
else
  echo 'nft is not installed.'
fi
echo
echo '[legacy iptables rules (migration diagnostics only)]'
if command -v iptables-save >/dev/null 2>&1; then
  iptables-save -t nat 2>/dev/null | grep -Ei 'udp|DNAT|REDIRECT' || true
else
  echo 'iptables-save is not installed.'
fi
echo
echo '[review rule]'
echo 'The managed policy reserves UDP Custom exclusively:'
echo "50001-65535; SocksIP uses $socksip_range."
echo 'Dedicated direct listeners must have an earlier nat ACCEPT exception so a legacy catch-all DNAT cannot capture them.'
echo 'This audit does not alter OpenVPN, Hysteria 1, Hysteria 2, or any firewall rule.'

port="${1:-53000}"
[[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && ((port <= 65535)) || { echo 'public port must be 1-65535' >&2; exit 1; }
echo
printf '[selected public UDP port: %s]\n' "$port"
if [[ -n $fastdns_port && $port == "$fastdns_port" ]]; then echo 'This port belongs to FastDNS.'
elif [[ -n $udpx_port && $port == "$udpx_port" ]]; then echo 'This port belongs to UDPx.'
elif ((port == 53)); then echo 'This port belongs to SlowDNS.'
elif ((port == 443)); then echo 'This port belongs to Hysteria 2.'
elif ((port == 1194)); then echo 'This port belongs to OpenVPN.'
elif ((port == 1707 && udpx_reserved)); then echo 'This port belongs to UDPx.'
elif ((port == 4000)); then echo 'This port belongs to WireGuard.'
elif ((port >= 6000 && port <= 19999)); then echo 'This port belongs to ZiVPN.'
elif ((port >= 20000 && port <= 50000)); then echo 'This port belongs to Hysteria 1.'
elif ((port >= 1195 && port <= 3999)); then echo 'This port belongs to SocksIP UDP.'
elif ((port >= 50001)); then echo 'This port routes to UDP Custom backend 36717.'
else echo 'This port is unallocated by Frimps.'
fi
printf 'For a UDP Custom test use the VPS IPv4 address, public UDP 53000, and a valid SSH account.\n'
echo
for unit in frimps-udp-custom frimps-badvpn frimps-v6-udp-routing frimps-socksip-network frimps-socksip; do
  printf '%s: ' "$unit"
  systemctl is-active "$unit" || true
done
if command -v jq >/dev/null && [[ -r /etc/frimps-udp-custom/config.json ]]; then
  jq '{listen, authMode: .auth.mode}' /etc/frimps-udp-custom/config.json
fi
journalctl -u frimps-udp-custom -u frimps-badvpn --no-pager -n 30 || true
