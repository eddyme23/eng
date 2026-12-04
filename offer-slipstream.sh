#!/usr/bin/env bash
# Compatibility entry point: configure the default Slipstream service.
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
primary="${1:-}"
slowdns="${2:-}"
value="${3:-${V6_SLIPSTREAM_DOMAIN:-}}"
state="${V6_STATE_DIR:-/etc/frimps-v6}/dns-dispatch-state.json"
if [[ -s "$state" ]]; then
  existing="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["slipDomain"])' "$state")"
  if [[ -n "$value" && "$value" != "$existing" ]]; then
    echo 'Existing Slipstream domain differs; refusing to replace its identity.' >&2; exit 1
  fi
  value="$existing"
fi
default_domain="${primary:+slip-$primary}"
while true; do
  if [[ -z "$value" ]]; then
    read -r -p "Slipstream tunnel domain${default_domain:+ [$default_domain]}: " value || {
      echo 'Slipstream domain is required. Supply V6_SLIPSTREAM_DOMAIN for unattended setup.' >&2; exit 1;
    }
    value="${value:-$default_domain}"
  fi
  if python3 "$script_dir/slipstream-install.py" --check-domain --domain "$value" --slowdns-domain "$slowdns"; then break; fi
  echo 'Enter a separate valid Slipstream tunnel domain.' >&2
  value=''
done
echo 'Setting up Slipstream alongside SlowDNS using verified prebuilts.'
echo 'Delegate its domain with an NS record pointing to a DNS-only hostname for this VPS.'
bash "$script_dir/slipstream-install.sh" --domain "$value" --slowdns-domain "$slowdns"
bash "$script_dir/dns-dispatch.sh" audit
echo 'Slipstream and the DNS dispatcher are active and enabled for boot.'
