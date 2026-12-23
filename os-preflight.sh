#!/usr/bin/env bash
# Inspect a candidate VPS without updating APT or changing the host.
set -uo pipefail

if [[ ! -r /etc/os-release ]]; then
  printf 'Cannot read /etc/os-release\n' >&2
  exit 1
fi
source /etc/os-release
printf 'OS: %s %s\nArchitecture: %s\n' "${ID:-unknown}" "${VERSION_ID:-unknown}" "$(uname -m)"
printf 'PID 1: %s\n' "$(ps -p 1 -o comm= 2>/dev/null || printf unknown)"
if [[ "${ID:-}:${VERSION_ID:-}" == debian:12 ]]; then
  printf 'ENG installer status: existing Debian 12 target\n'
else
  printf 'ENG installer status: compatibility assessment only\n'
fi

packages=(
  ca-certificates curl wget git jq openssl unzip tar
  iproute2 nftables net-tools procps bind9-dnsutils cron libcrypt1
  nginx haproxy dropbear-bin openssh-server openvpn easy-rsa stunnel4
  nodejs npm golang-go wireguard-tools python3 python3-cryptography
  certbot python3-certbot-dns-cloudflare
)
if command -v apt-cache >/dev/null; then
  printf '\nCandidates from local APT metadata (may be stale)\n'
  for package in "${packages[@]}"; do
    candidate="$(LC_ALL=C apt-cache policy "$package" 2>/dev/null |
      awk '$1 == "Candidate:" {print $2; exit}')"
    printf '%-31s %s\n' "$package" "${candidate:-no cached candidate}"
  done
else
  printf 'apt-cache unavailable\n'
fi

printf '\nInstalled Python capabilities\n'
if command -v python3 >/dev/null; then
  python3 - <<'PY'
import importlib.util
import ctypes
import sys

print(sys.version.split()[0])
print("cryptography: " + ("available" if importlib.util.find_spec("cryptography") else "missing"))
try:
    ctypes.CDLL("libcrypt.so.1").crypt
except (OSError, AttributeError):
    print("libcrypt password verifier: unavailable")
else:
    print("libcrypt password verifier: available")
PY
else
  printf 'python3 unavailable\n'
fi
printf '\nTunnel device: '
if [[ -c /dev/net/tun ]]; then
  printf 'present\n'
else
  printf 'missing\n'
fi
