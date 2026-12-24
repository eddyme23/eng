#!/usr/bin/env bash
set -euo pipefail

state_dir="${V6_STATE_DIR:-/etc/frimps-v6}"
domain="${V6_DOMAIN:-}"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
backup_root="/var/backups/frimps-v6"

die() { echo "v6 bootstrap: $*" >&2; exit 1; }

[[ "${EUID}" -eq 0 ]] || die "run as root"
[[ -n "$domain" ]] || die "set V6_DOMAIN to the primary TLS hostname"
[[ "$domain" =~ ^[A-Za-z0-9.-]+$ ]] || die "V6_DOMAIN is not a hostname"
command -v jq >/dev/null 2>&1 || die "install jq before running the bootstrap"
reservation="$state_dir/udpx-1707-reservation.json"
if [[ -e "$reservation" ]]; then
  jq -e '.schema == 1 and .owner == "eng-udpx-1707" and .port == 1707' "$reservation" >/dev/null || die 'invalid UDPx reservation'
fi

install -d -m 700 "$state_dir" "$backup_root"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup_dir="$backup_root/$stamp"
install -d -m 700 "$backup_dir"

for source_path in /etc/nginx /etc/haproxy /etc/systemd/system; do
  if [[ -e "$source_path" ]]; then
    tar -C / -czf "$backup_dir/$(basename "$source_path").tgz" "${source_path#/}" 2>/dev/null || true
  fi
done

cat > "$state_dir/routes.json" <<EOF
{
  "schema": 1,
  "primaryDomain": "$domain",
  "protocols": ["ssh", "slowdns", "udp-custom", "socksip", "openvpn", "wireguard", "zivpn", "hysteria1", "hysteria2"],
  "ssh": {"payloadPorts": [80, 8080, 8880], "wsNtlsPorts": [80, 8080, 8880, 2082, 2086], "tlsPort": 443},
  "udpPriority": ["slowdns", "hysteria2", "openvpn", "wireguard", "zivpn", "hysteria1", "socksip", "udp-custom"],
  "udpCustomRanges": ["50001-65535"],
  "socksipRanges": ["1195-3999"]
}
EOF
chmod 600 "$state_dir/routes.json"
if [[ -e "$reservation" ]]; then
  routes_tmp="$(mktemp "$state_dir/.routes.json.XXXXXX")"
  jq '.socksipRanges = ["1195-1706", "1708-3999"]' "$state_dir/routes.json" > "$routes_tmp"
  chmod 600 "$routes_tmp"
  mv "$routes_tmp" "$state_dir/routes.json"
fi

# Persist the selected TLS certificate paths.
umask 077
{
  printf 'V6_STORED_CERT_FILE=%q\n' "${V6_CERT_FILE:-/etc/certificates/main.crt}"
  printf 'V6_STORED_KEY_FILE=%q\n' "${V6_KEY_FILE:-/etc/certificates/main.key}"
} > "$state_dir/runtime.env"
chmod 600 "$state_dir/runtime.env"


cat > "$state_dir/ROLLBACK.md" <<EOF
# v6 bootstrap rollback

Backup created: $backup_dir

The bootstrap deliberately does not stop, restart, or replace existing services.
Restore is a manual, reviewed operation: extract only the required archive from
$backup_dir after stopping the relevant replacement service.
EOF

printf 'v6 bootstrap completed. State: %s\nBackup: %s\n' "$state_dir" "$backup_dir"
