#!/usr/bin/env bash
# Explicit live-VPS activation; existing transport/account identities are reused.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
state_dir="${V6_STATE_DIR:-/etc/frimps-v6}"
[[ -s "$state_dir/routes.json" ]] || { echo 'Install ENG first; routes.json is missing.' >&2; exit 1; }
primary="$(jq -er '.primaryDomain' "$state_dir/routes.json")"
[[ ! -r "$state_dir/service-options.env" ]] || source "$state_dir/service-options.env"
slowdns="${V6_SLOWDNS_NS:-}"
[[ -n "$slowdns" ]] || { echo 'Configure the existing SlowDNS domain first.' >&2; exit 1; }
if [[ ! -s "$state_dir/bhttp.env" ]]; then bash "$script_dir/bhttp-install.sh"; fi
bash "$script_dir/offer-bhttp2.sh"
bash "$script_dir/offer-slipstream.sh" "$primary" "$slowdns" "${1:-}"
bash "$script_dir/fastdns-manage.sh" install --adopt-test
apt-get install -y python3-cryptography
bash "$script_dir/udpx-manage.sh" install
# Reserve1707 from SocksIP and retire the legacy5455 listener; preserve identity.
bash "$script_dir/udpx-1707.sh" activate
for unit in frimps-bhttp frimps-bhttp2 frimps-bhttp-mux frimps-slowdns frimps-slipstream frimps-dns-dispatch frimps-fastdns frimps-udpx; do
  systemctl enable --now "$unit"
  systemctl is-active --quiet "$unit"
  systemctl is-enabled --quiet "$unit"
done
echo 'BHTTP v1/v2, SlowDNS/Slipstream FAST DNS and UDPx are active and enabled for boot.'
echo 'Verify the separate Slipstream NS delegation and actual app browsing.'
