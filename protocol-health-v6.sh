#!/usr/bin/env bash
set -euo pipefail

state_dir="${V6_STATE_DIR:-/etc/frimps-v6}"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
mode="${1:---staged}"

ok=0
bad=0
pass() { printf '[OK] %s\n' "$1"; ok=$((ok + 1)); }
fail() { printf '[FAIL] %s\n' "$1"; bad=$((bad + 1)); }
check_cmd() { if "$@" >/dev/null 2>&1; then pass "$*"; else fail "$*"; fi; }
check_listener() {
  if ss -ltn "( sport = :$1 )" | tail -n +2 | grep -q .; then pass "TCP $1 is listening"; else fail "TCP $1 is listening"; fi
}

[[ "${EUID}" -eq 0 ]] || { echo 'Run as root.' >&2; exit 1; }
case "$mode" in --staged|--live) ;; *) echo 'Use --staged or --live.' >&2; exit 1 ;; esac

if validation_output="$(bash "$script_dir/validate-v6.sh" 2>&1)"; then
  pass 'v6 generated-state validation'
else
  fail 'v6 generated-state validation'
  printf '%s\n' "$validation_output"
fi
for file in backends.json haproxy-443.cfg nginx-main-tls.conf nginx-plain.conf nginx-ssh-only.conf tlsmux.service payloadgate.service; do
  [[ -s "$state_dir/$file" ]] && pass "$file exists" || fail "$file exists"
done

if [[ "$mode" == '--live' ]]; then
  if [[ -s /etc/frimps-v6/dns-dispatch-state.json ]]; then check_cmd bash "$script_dir/dns-dispatch.sh" audit; fi
  if [[ -s "$state_dir/xray-settings.json" ]]; then check_cmd bash "$script_dir/xray-audit.sh"; fi
  domain="$(jq -r '.primaryDomain' "$state_dir/routes.json")"
  [[ ! -r "$state_dir/runtime.env" ]] || source "$state_dir/runtime.env"
  cert_file="${V6_CERT_FILE:-${V6_STORED_CERT_FILE:-/etc/certificates/main.crt}}"
  for unit in nginx haproxy frimps-v6-dropbear frimps-v6-sshws frimps-v6-tlsmux frimps-v6-payloadgate; do
    check_cmd systemctl is-active --quiet "$unit"
  done
  if systemctl cat frimps-slowdns.service >/dev/null 2>&1; then
    if slowdns_output="$(bash "$script_dir/slowdns-audit.sh" --local 2>&1)"; then
      pass 'SlowDNS service, UDP listener, key pair and SSH backend'
    else
      fail 'SlowDNS local health'
      printf '%s\n' "$slowdns_output"
    fi
  fi
  if [[ -s "$state_dir/ssh-capacity.env" ]]; then
    check_cmd systemctl is-active --quiet frimps-v6-ssh-backend
    check_listener 2222
  fi
  for port in 443 80 8080 8880 2082 2086; do
    check_listener "$port"
  done
  if [[ -s "$state_dir/bhttp.env" ]]; then
    if [[ -s /etc/frimps-v6/bhttp2-state.json ]]; then check_cmd bash "$script_dir/bhttp2-manage.sh" audit; fi
    source "$state_dir/bhttp.env"
    check_cmd systemctl is-active --quiet frimps-bhttp
    for bhttp_port in ${BHTTP_PORTS:-$BHTTP_PORT}; do check_listener "$bhttp_port"; done
    if [[ ${BHTTP_ENGINE:-} != crisdev && -n ${BHTTP_PORTS:-} ]]; then check_cmd systemctl is-active --quiet frimps-bhttp-alt.socket; fi
  fi
  if [[ -s "$state_dir/hcr.env" ]]; then
    source "$state_dir/hcr.env"
    check_cmd systemctl is-active --quiet frimps-hcr
    check_listener "$HCR_PORT"
  fi
  if [[ -s "$state_dir/hcr-tls.env" ]]; then
    source "$state_dir/hcr-tls.env"
    check_cmd systemctl is-active --quiet frimps-hcr-tls
    check_listener "$HCR_TLS_PORT"
    check_cmd timeout 10 openssl s_client -connect "127.0.0.1:$HCR_TLS_PORT" -servername "$domain" -verify_hostname "$domain" -verify_return_error -CAfile "$cert_file" -CApath /etc/ssl/certs -brief </dev/null
  fi
  check_cmd timeout 10 openssl s_client -connect "127.0.0.1:443" -servername "$domain" -brief </dev/null
  if [[ -s "$state_dir/fastdns.json" ]]; then check_cmd bash "$script_dir/fastdns-manage.sh" audit; fi
  if [[ -s "$state_dir/masterdns.json" ]]; then check_cmd bash "$script_dir/masterdns-manage.sh" audit; fi
  if [[ -s "$state_dir/udpx.json" ]]; then check_cmd bash "$script_dir/udpx-1707.sh" audit; fi

fi

printf '\nResult: %s passed, %s failed\n' "$ok" "$bad"
[[ "$bad" -eq 0 ]]
