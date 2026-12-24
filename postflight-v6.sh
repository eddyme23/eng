#!/usr/bin/env bash
# Verify service state and the listeners that make Frimps usable. This is
# intentionally read-only, except that it prints the relevant diagnostics.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

failed=0
service_check() {
  if systemctl is-active --quiet "$1"; then printf '[ok] service %s\n' "$1"
  else printf '[fail] service %s\n' "$1" >&2; systemctl --no-pager -l status "$1" 2>&1 | tail -n 12 >&2 || true; failed=1
  fi
}
listener_check() {
  local proto="$1" port="$2"
  if { [[ "$proto" == tcp ]] && ss -H -ltn "( sport = :$port )" | grep -q .; } || { [[ "$proto" == udp ]] && ss -H -lun "( sport = :$port )" | grep -q .; }; then
    printf '[ok] %s listener %s\n' "$proto" "$port"
  else printf '[fail] %s listener %s\n' "$proto" "$port" >&2; failed=1
  fi
}
config_check() {
  if "$@"; then printf '[ok] %s\n' "$*"
  else printf '[fail] %s\n' "$*" >&2; failed=1
  fi
}

for unit in \
  frimps-v6-dropbear frimps-v6-sshws \
  frimps-v6-payloadgate frimps-v6-tlsmux \
  frimps-v6-udp-routing \
  frimps-v6-wireguard-nat frimps-openvpn-nat \
  frimps-openvpn-udp frimps-openvpn-tcp frimps-openvpn-gateway \
  frimps-openvpn-stunnel frimps-openvpn-bshield hysteria1-server \
  hysteria2-server wg-quick@wg0 frimps-slowdns zivpn frimps-badvpn \
  frimps-udp-custom nginx haproxy; do
  service_check "$unit"
done
for port in 80 443 8080 8880 2082 2086 1194 11940 8433 10081; do listener_check tcp "$port"; done
for port in 53 443 1194 4000 5667 36712 36717; do listener_check udp "$port"; done
config_check grep -Eq '^[a-fA-F0-9]{64}$' /etc/slowdns/server.pub
if [[ -s ${V6_STATE_DIR:-/etc/frimps-v6}/dns-dispatch-state.json ]]; then
  config_check bash "$script_dir/dns-dispatch.sh" audit
else
  config_check grep -Eq -- '-udp ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)?:53 .* 127\.0\.0\.1:22' /etc/systemd/system/frimps-slowdns.service
fi
config_check grep -qx 'dev tun-ovpn-tcp' /etc/openvpn/server/frimps-tcp.conf
config_check grep -qx 'server 10.8.0.0 255.255.255.0' /etc/openvpn/server/frimps-tcp.conf
config_check grep -qx 'dev tun-ovpn-udp' /etc/openvpn/server/frimps-udp.conf
config_check grep -qx 'server 10.9.0.0 255.255.255.0' /etc/openvpn/server/frimps-udp.conf
config_check grep -qx 'push "dhcp-option DNS 1.1.1.1"' /etc/openvpn/server/frimps-tcp.conf
config_check grep -qx 'push "dhcp-option DNS 1.0.0.1"' /etc/openvpn/server/frimps-tcp.conf
if compgen -G '/etc/wireguard/clients/*.conf' >/dev/null; then
  config_check grep -Rqx 'DNS = 1.1.1.1, 1.0.0.1' /etc/wireguard/clients
fi
config_check grep -qx 'TIMEOUTclose = 0' /etc/openvpn/frimps-stunnel.conf
config_check test "$(sysctl -n net.ipv4.ip_forward 2>/dev/null || true)" = 1
config_check nft list table ip frimps_v6_ovpn
# A listening UDP socket can still be shadowed by another NAT base chain.
# Include the routing/key/backend audit before declaring installation healthy.
config_check bash "$script_dir/slowdns-audit.sh" --local
if [[ -s ${V6_STATE_DIR:-/etc/frimps-v6}/xray-settings.json ]]; then
  config_check bash "$script_dir/xray-audit.sh"
fi
if [[ -s ${V6_STATE_DIR:-/etc/frimps-v6}/udpx.json ]]; then
  config_check bash "$script_dir/udpx-1707.sh" audit
fi

if [[ -s ${V6_STATE_DIR:-/etc/frimps-v6}/openvpn-certificate-service.json ]]; then
  config_check bash "$script_dir/openvpn-certificates.sh" audit
fi

domain="$(jq -r '.primaryDomain // empty' /etc/frimps-v6/routes.json 2>/dev/null || true)"
if [[ -n "$domain" ]] && getent ahostsv6 "$domain" 2>/dev/null | grep -q .; then
  printf '[warn] %s publishes IPv6; keep UDP range protocol clients on its IPv4 A record until IPv6 UDP routing is configured.\n' "$domain" >&2
fi
runtime_env="${V6_STATE_DIR:-/etc/frimps-v6}/runtime.env"
[[ ! -r "$runtime_env" ]] || source "$runtime_env"
cert_file="${V6_CERT_FILE:-${V6_STORED_CERT_FILE:-}}"
if [[ "$cert_file" == /etc/frimps-v6/self-signed/*/fullchain.pem ]]; then
  printf '[ok] self-signed TLS selected; ACME renewal timer is optional\n'
else
  service_check certbot.timer
fi
[[ $failed -eq 0 ]] || exit 1
printf 'Frimps post-install verification passed.\n'
