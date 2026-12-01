#!/usr/bin/env bash
# Optional final step; never make the completed VPN install depend on this choice.
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
primary="${1:-}"
slowdns="${2:-}"
answer=''
read -r -p 'Install Slipstream alongside SlowDNS? [y/N]: ' answer || answer=''
case "$answer" in
  y|Y|yes|YES|Yes) ;;
  *) echo 'Slipstream setup skipped. Existing protocols remain available.'; exit 0 ;;
esac
default_domain=''
if [[ -n "$primary" ]]; then default_domain="slip-$primary"; fi
while true; do
  value=''
  read -r -p "Slipstream tunnel domain${default_domain:+ [$default_domain]} (0 = skip): " value || {
    echo 'Slipstream setup skipped; no domain supplied.'; exit 0;
  }
  [[ "$value" != 0 ]] || { echo 'Slipstream setup skipped.'; exit 0; }
  value="${value:-$default_domain}"
  if python3 "$script_dir/slipstream-install.py" --check-domain --domain "$value" --slowdns-domain "$slowdns"; then break; fi
  echo 'Enter a separate valid tunnel domain, or 0 to skip.'
done
echo 'Setting up Slipstream with verified prebuilt binaries; no Rust compilation.'
echo 'Its domain needs an NS record pointing to a DNS-only hostname for this VPS.'
if bash "$script_dir/slipstream-install.sh" --domain "$value" --slowdns-domain "$slowdns"; then
  echo 'Slipstream is active and enabled for boot alongside SlowDNS.'
else
  echo 'Optional Slipstream setup did not complete. The completed VPN installation remains available.' >&2
  echo 'Inspect the error above; any failed listener migration attempts automatic SlowDNS rollback.' >&2
  printf 'Retry: bash ./slipstream-install.sh --domain %q --slowdns-domain %q\n' "$value" "$slowdns" >&2
fi
