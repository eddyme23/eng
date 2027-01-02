#!/usr/bin/env bash
# This is an interactive UI: a rejected username, missing account, or cancelled
# action must return to the current menu rather than terminate the whole UI.
set -uo pipefail

# The stable command is a symlink in /usr/local/bin, so resolve it before
# locating the companion account-management scripts.
script_path="$(readlink -f -- "${BASH_SOURCE[0]}")"
script_dir="$(cd -- "$(dirname -- "$script_path")" && pwd)"
state_dir="${V6_STATE_DIR:-/etc/frimps-v6}"
source "$script_dir/fresh-transport-options.sh"

# GF visual language, kept terminal-safe: colour is disabled when output is
# redirected so account links and scripts remain clean plain text.
if [[ -t 1 && "${TERM:-dumb}" != dumb ]]; then
  RED=$'\033[1;31m'; GREEN=$'\033[1;32m'; YELLOW=$'\033[1;33m'; BLUE=$'\033[1;34m'; CYAN=$'\033[1;36m'; WHITE=$'\033[1;37m'; BOLD=$'\033[1m'; NC=$'\033[0m'
else
  RED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=
fi

line() { printf '%b══════════════════════════════════════════════════════════════════════════════%b\n' "$CYAN" "$NC"; }
menu_title() { line; printf '                 %b%s%b\n' "$BOLD" "$1" "$NC"; line; }
item() { printf '  [%b%02d%b] %s\n' "$YELLOW" "$1" "$NC" "$2"; }
# Normalize displayed two-digit choices without Bash octal interpretation.
read_menu_option() {
  local value
  read -r -p "$2" value || return 1
  if [[ $value =~ ^[0-9]{1,9}$ ]]; then value=$((10#$value)); fi
  printf -v "$1" '%s' "$value"
}
back_item() { printf '  [%b00%b] Back\n' "$YELLOW" "$NC"; }
port_row() { printf '  %b• %-12s%b %b%-22s%b %b• %-12s%b %b%s%b\n' "$WHITE" "$1" "$NC" "$GREEN" "$2" "$NC" "$WHITE" "$3" "$NC" "$GREEN" "$4" "$NC"; }
pause() { echo; read -r -p 'Press Enter to continue... ' _; }
ask_account() { read -r -p 'Username: ' account; read -r -p 'Validity (days): ' validity; }
primary_domain() { jq -r '.primaryDomain' "$state_dir/routes.json"; }
load_service_options() { [[ -r "$state_dir/service-options.env" ]] && source "$state_dir/service-options.env"; }
load_runtime() { [[ -r "$state_dir/runtime.env" ]] && source "$state_dir/runtime.env"; export V6_CERT_FILE="${V6_CERT_FILE:-${V6_STORED_CERT_FILE:-}}" V6_KEY_FILE="${V6_KEY_FILE:-${V6_STORED_KEY_FILE:-}}"; }
pick_account_rows() {
  local rows="$1" label="$2" choice count i
  account= identity= selected_local=
  count="$(jq -er 'length' <<<"$rows")" || { echo 'Cannot read account list.'; return 1; }
  ((count > 0)) || { echo "No $label accounts available."; pause; return 1; }
  menu_title "SELECT $label ACCOUNT"
  for ((i=0; i<count; i++)); do item "$((i+1))" "$(jq -r --argjson i "$i" '.[$i].label' <<<"$rows")"; done
  back_item
  read_menu_option choice '  ► Select account: ' || return 1
  [[ $choice != 0 ]] || return 1
  if [[ ! $choice =~ ^[0-9]{1,9}$ ]] || ((choice < 1 || choice > count)); then
    echo 'Invalid selection. Returning to account menu.'; return 1
  fi
  account="$(jq -r --argjson i "$((choice-1))" '.[$i].account' <<<"$rows")"
  identity="$(jq -r --argjson i "$((choice-1))" '.[$i].identity // empty' <<<"$rows")"
  selected_local="$(jq -r --argjson i "$((choice-1))" '.[$i].local // false' <<<"$rows")"
}
pick_account_store() {
  local rows
  rows="$(jq -c --arg field "${2:-name}" '[.[] | {account:.[$field],label:.[$field]}]' "$1")" || { echo 'Cannot read account list.'; return 1; }
  pick_account_rows "$rows" "${3:-Account}"
}
pick_ssh_account() {
  local rows
  rows="$(python3 "$script_dir/ssh-account-types.py" "$state_dir/ssh-users.json" | jq -c --arg kind "$1" '[.[] | select(.accountType == $kind) | {account:.name,label:(.name + " | expires " + .expiresAt)}]')" || { echo 'Cannot read SSH account list.'; return 1; }
  pick_account_rows "$rows" "$1"
}
pick_certificate() {
  local rows count
  if ! rows="$(bash "$script_dir/app-ssh-auth.sh" choices "$1")"; then
    echo 'Could not load certificate accounts. See the error above.'; pause; return 1
  fi
  count="$(jq -er 'if type == "array" then length else error("invalid account list") end' <<<"$rows")" || { echo 'Invalid certificate account list.'; pause; return 1; }
  if ((count == 0)); then
    case "$1" in
      renew) echo 'No locally issued certificate bundles are available to renew.'
        echo 'Shared authorizations must be renewed on the VPS that issued the original certificate.'
        echo 'If this VPS issued it, its private bundle may be missing or its account may have been deleted.' ;;
      gen) echo 'No active locally issued certificate bundles are available to export. Export on the issuing VPS.' ;;
      shared-revoke) echo 'No active shared certificate authorizations are available to remove.' ;;
      *) echo 'No matching certificate identities are available.' ;;
    esac
    pause; return 1
  fi
  pick_account_rows "$rows" Certificate
}


show_dns_transport_ports() {
  local slipstream_display='Not installed' masterdns_display='Not installed' icmp_display='Not installed'
  if [[ -s "$state_dir/dns-dispatch-state.json" ]] &&
     jq -e '.phase == "active" and (.slipDomain | type == "string" and length > 0)' "$state_dir/dns-dispatch-state.json" >/dev/null 2>&1; then
    slipstream_display='53 UDP (shared)'
  fi
  if [[ -s "$state_dir/masterdns.json" ]] &&
     jq -e '.owner == "eng-masterdns" and .phase == "active"' "$state_dir/masterdns.json" >/dev/null 2>&1; then
    masterdns_display='53 UDP (shared)'
  fi
  if [[ -s "$state_dir/icmp.json" ]] &&
     jq -e '.owner == "eng-eic1"' "$state_dir/icmp.json" >/dev/null 2>&1; then
    icmp_display='ICMP Echo (no port)'
  fi
  port_row 'VayDNS:' '53 UDP backend' 'Slipstream:' "$slipstream_display"
  port_row 'MasterDNS:' "$masterdns_display" 'ICMP + SSH:' "$icmp_display"
}

show_ports() {
  local server_ip os_name arch cores now ram cpu buffer idle idle2 total total2 work
  server_ip="$(PATH="$PATH:/usr/sbin:/sbin" detected_vps_ipv4 2>/dev/null)" || server_ip=''
  if [[ -z $server_ip ]]; then
    server_ip="$(hostname -I 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $i !~ /^127\./) {print $i; exit}}')"
  fi
  server_ip="${server_ip:-Not detected}"
  os_name="$(. /etc/os-release 2>/dev/null; printf '%s %s' "${ID:-Linux}" "${VERSION_ID:-}")"
  os_name="${os_name^^}"; arch="$(uname -m)"; cores="$(nproc 2>/dev/null || echo '?')"; now="$(date -u '+%H:%M GMT')"
  ram="$(free 2>/dev/null | awk '/^Mem:/ {printf "%.1f%%", ($3/$2)*100}' || echo n/a)"
  buffer="$(free -m 2>/dev/null | awk '/^Mem:/ {print ($6+$7) "M"}' || echo n/a)"
  # A short second sample avoids top-format and locale dependencies.
  read -r total idle < <(awk '/^cpu / {t=0; for(i=2;i<=NF;i++) t+=$i; print t,$5; exit}' /proc/stat)
  sleep 0.16
  read -r total2 idle2 < <(awk '/^cpu / {t=0; for(i=2;i<=NF;i++) t+=$i; print t,$5; exit}' /proc/stat)
  work=$((total2-total)); ((work>0)) && cpu="$(awk -v i="$idle2" -v p="$idle" -v t="$work" 'BEGIN {printf "%.1f%%", 100-(i-p)*100/t}')" || cpu='n/a'
  line
  printf '              %b>>>>  🐉  GURUZ  ★  SCRIPT  🐉  <<<<%b\n' "$YELLOW" "$NC"
  line
  printf '  %b%-7s%b %-18s  %b%-6s%b %-12s  %b%-7s%b %s\n' "$WHITE" "OS:" "$NC" "$os_name" "$WHITE" "Arch:" "$NC" "$arch" "$WHITE" "Cores:" "$NC" "$cores"
  printf '  %b%-7s%b %-18s  %b%-6s%b %-12s  %b%-7s%b %bONLINE%b\n' "$WHITE" "IP:" "$NC" "$server_ip" "$WHITE" "Time:" "$NC" "$now" "$WHITE" "Status:" "$NC" "$GREEN" "$NC"
  printf '%b------------------------------- PROTOCOL PORTS -------------------------------%b\n' "$RED" "$NC"
  port_row 'SSH:' '22 , 143' 'DNSTT:' '53 UDP'
  port_row 'SSL:' '443' 'SSH WS TLS:' '443'
  port_row 'SSH Payload:' '80, 8080, 8880' 'Hysteria 2:' '443 UDP'
  port_row 'SSH WS:' '80,8080,8880,2082,2086' 'BadVPN:' '7300 TCP'
  port_row 'Hysteria 1:' '20000-50000' 'ZiVPN:' '6000-19999'
  local socksip_display='1195-3999 UDP'
  if [[ -s "$state_dir/udpx-1707-reservation.json" ]] && jq -e '.schema == 1 and .owner == "eng-udpx-1707" and .port == 1707' "$state_dir/udpx-1707-reservation.json" >/dev/null 2>&1; then
    socksip_display='1195-1706,1708-3999 UDP'
  fi
  port_row 'UDPCustom:' '50001-65535 UDP' 'SocksIP:' "$socksip_display"
  port_row 'OpenVPN:' '1194 TCP/UDP' 'OVPN SSL:' '443, 8433'
  local fastdns_port='' udpx_port='' fastdns_display='Not installed' udpx_display='Not installed'
  if [[ -s "$state_dir/fastdns.json" ]]; then
    fastdns_port="$(jq -r '.port // empty' "$state_dir/fastdns.json")"
    [[ $fastdns_port =~ ^[0-9]+$ ]] && fastdns_display="$fastdns_port UDP"
  fi
  if [[ -s "$state_dir/udpx.json" ]]; then
    udpx_port="$(jq -r '.port // empty' "$state_dir/udpx.json")"
    [[ $udpx_port =~ ^[0-9]+$ ]] && udpx_display="$udpx_port UDP"
  fi
  if [[ -n $fastdns_port || -n $udpx_port ]]; then
    port_row 'FAST DNS:' "$fastdns_display" 'UDPx:' "$udpx_display"
  fi
  port_row 'OVPN WS:' '80,8080,8880,443 TLS' 'WireGuard:' '4000 UDP'
  local bhttp_label='BHTTP:'
  [[ ! -s "$state_dir/bhttp2-state.json" ]] || bhttp_label='BHTTP v1/v2:'
  local hcr_display hcr_ntls='Not installed' hcr_tls='Not installed'
  if [[ -r "$state_dir/hcr.env" ]]; then
    hcr_ntls="$(source "$state_dir/hcr.env"; printf '%s NTLS' "${HCR_PORT:-8881}")"
  fi
  if [[ -r "$state_dir/hcr-tls.env" ]]; then
    hcr_tls="$(source "$state_dir/hcr-tls.env"; printf '%s TLS' "${HCR_TLS_PORT:-8444}")"
  fi
  if [[ $hcr_ntls == 'Not installed' ]]; then
    hcr_display="$hcr_tls"
  elif [[ $hcr_tls == 'Not installed' ]]; then
    hcr_display="$hcr_ntls"
  else
    hcr_display="$hcr_ntls / $hcr_tls"
  fi
  port_row "$bhttp_label" "$(if [[ -r "$state_dir/bhttp.env" ]]; then source "$state_dir/bhttp.env"; ports="${BHTTP_PORTS:-$BHTTP_PORT}"; printf '%s TCP' "${ports// /, }"; else printf 'not installed'; fi)" 'HCR:' "$hcr_display"
  show_dns_transport_ports
  printf '%b------------------------------ SYSTEM RESOURCES ------------------------------%b\n' "$RED" "$NC"
  printf '  %bRAM Used:%b  %-15s  %bCPU Used:%b  %-13s  %bBuffer:%b  %s\n' "$WHITE" "$NC" "$ram" "$WHITE" "$NC" "$cpu" "$WHITE" "$NC" "$buffer"
  line
}

wireguard_menu() {
  while true; do
    clear; menu_title 'WIREGUARD ACCOUNT MANAGEMENT'
    item 1 'Create WireGuard account'; item 2 'Renew WireGuard account'; item 3 'Delete WireGuard account'; item 4 'List WireGuard accounts'; item 5 'Show WireGuard link'; item 6 'Show WireGuard client config'; item 7 'Remove expired accounts'; back_item
    read_menu_option x '  ► Option: ' || return
    case "$x" in
      1) ask_account; bash "$script_dir/wireguard-accounts.sh" create "$account" "$validity"; pause ;;
      2) if pick_account_store "$state_dir/wireguard-users.json" name WireGuard; then read -r -p 'Validity (days): ' validity; bash "$script_dir/wireguard-accounts.sh" renew "$account" "$validity"; pause; fi ;;
      3) if pick_account_store "$state_dir/wireguard-users.json" name WireGuard; then bash "$script_dir/wireguard-accounts.sh" delete "$account"; pause; fi ;;
      4) bash "$script_dir/wireguard-accounts.sh" list; pause ;;
      5) if pick_account_store "$state_dir/wireguard-users.json" name WireGuard; then bash "$script_dir/wireguard-accounts.sh" link "$account"; pause; fi ;;
      6) if pick_account_store "$state_dir/wireguard-users.json" name WireGuard; then bash "$script_dir/wireguard-accounts.sh" config "$account"; pause; fi ;;
      7) bash "$script_dir/wireguard-accounts.sh" cleanup; pause ;;
      0) return ;; *) echo 'Invalid option.'; sleep 1 ;;
    esac
  done
}

pick_openvpn_certificate() {
  local rows
  rows="$(jq -c '[.certificates[] | {account:.id,label:(.label + " | " + .id + " | " + .status + " | " + .notAfter)}]' "$state_dir/openvpn-certificates.json")" || { echo 'Enable certificate support first.'; return 1; }
  pick_account_rows "$rows" 'OpenVPN certificate'
}

openvpn_certificate_menu() {
  while true; do
    clear; menu_title 'OPENVPN CERTIFICATE ACCOUNTS'
    item 1 'Create unique device certificate'
    item 2 'Renew certificate'
    item 3 'Revoke certificate and its active sessions'
    item 4 'List certificate account'
    item 5 'Export private certificate bundle for Gen'
    item 6 'Delete certificate account'
    back_item
    read_menu_option x '  ► Option: ' || return
    case "$x" in
      1) read -r -p 'Device/account label: ' account; read -r -p 'Validity (days): ' validity; bash "$script_dir/openvpn-certificates.sh" create "$account" "$validity"; pause ;;
      2) if pick_openvpn_certificate; then read -r -p 'New validity (days): ' validity; bash "$script_dir/openvpn-certificates.sh" renew "$account" "$validity"; pause; fi ;;
      3) if pick_openvpn_certificate; then bash "$script_dir/openvpn-certificates.sh" revoke "$account"; pause; fi ;;
      4) bash "$script_dir/openvpn-certificates.sh" list; pause ;;
      5) if pick_openvpn_certificate; then echo 'PRIVATE: this bundle includes the unique client private key. Copy only to your protected Gen.'; bash "$script_dir/openvpn-certificates.sh" export "$account"; pause; fi ;;
      6) if pick_openvpn_certificate; then read -r -p 'Revoke, disconnect and delete this certificate account? [y/N] ' confirm; [[ "$confirm" =~ ^[Yy]$ ]] && bash "$script_dir/openvpn-certificates.sh" delete "$account"; pause; fi ;;
      0) return ;; *) echo 'Invalid option.'; sleep 1 ;;
    esac
  done
}

openvpn_menu() {
  while true; do
    clear; menu_title 'OPENVPN ACCOUNT MANAGEMENT'
    item 1 'Create OpenVPN account'; item 2 'Renew OpenVPN account'; item 3 'Reset OpenVPN password'; item 4 'Delete OpenVPN account'; item 5 'List OpenVPN accounts'; item 6 'Show generator details'; item 7 'Show generic .ovpn profile'; item 8 'Remove expired OpenVPN accounts'; item 10 'Show UDPx Gen details'; item 11 'OpenVPN certificate accounts'; back_item
    read_menu_option x '  ► Option: ' || return
    case "$x" in
      1) ask_account; V6_DOMAIN="$(primary_domain)" bash "$script_dir/openvpn-accounts.sh" create "$account" "$validity"; pause ;;
      2) if pick_account_store "$state_dir/openvpn-users.json" name OpenVPN; then read -r -p 'Validity (days): ' validity; bash "$script_dir/openvpn-accounts.sh" renew "$account" "$validity"; pause; fi ;;
      3) if pick_account_store "$state_dir/openvpn-users.json" name OpenVPN; then bash "$script_dir/openvpn-accounts.sh" reset-password "$account"; pause; fi ;;
      4) if pick_account_store "$state_dir/openvpn-users.json" name OpenVPN; then bash "$script_dir/openvpn-accounts.sh" delete "$account"; pause; fi ;;
      5) bash "$script_dir/openvpn-accounts.sh" list; pause ;;
      6) bash "$script_dir/openvpn-accounts.sh" generator; pause ;;
      7) cat /etc/openvpn/client-template.ovpn 2>/dev/null || echo 'OpenVPN is not installed.'; pause ;;
      8) bash "$script_dir/openvpn-accounts.sh" cleanup; pause ;;
      9) echo 'UDPx setup / repair moved to main menu09 Service Controls ->12.'; pause ;;
      10) bash "$script_dir/udpx-manage.sh" details; pause ;;
      11) openvpn_certificate_menu ;;
      0) return ;; *) echo 'Invalid option.'; sleep 1 ;;
    esac
  done
}

hysteria1_menu() {
  while true; do
    clear; menu_title 'HYSTERIA 1 ACCOUNT MANAGEMENT'
    item 1 'Create Hysteria 1 account'
    item 2 'Renew Hysteria 1 account'
    item 3 'Delete Hysteria 1 account'
    item 4 'List Hysteria 1 accounts'
    item 5 'Edit Hysteria 1 speeds'
    back_item
    read_menu_option x '  ► Option: ' || return
    case "$x" in
      1) ask_account; load_service_options; read -r -p 'Account password (Enter for generated password): ' password; V6_DOMAIN="$(primary_domain)" bash "$script_dir/hysteria1-accounts.sh" create "$account" "$validity" "${password:-$(openssl rand -hex 12)}"; unset password; pause ;;
      2) if pick_account_store "$state_dir/hysteria1-users.json" name 'Hysteria 1'; then read -r -p 'Validity (days): ' validity; bash "$script_dir/hysteria1-accounts.sh" renew "$account" "$validity"; pause; fi ;;
      3) if pick_account_store "$state_dir/hysteria1-users.json" name 'Hysteria 1'; then bash "$script_dir/hysteria1-accounts.sh" delete "$account"; pause; fi ;;
      4) bash "$script_dir/hysteria1-accounts.sh" list; pause ;;
      5) read -r -p 'Upload Mbps: ' up; read -r -p 'Download Mbps: ' down; bash "$script_dir/hysteria1-accounts.sh" speed "$up" "$down"; pause ;;
      0) return ;;
      *) echo 'Invalid option.'; sleep 1 ;;
    esac
  done
}

hysteria2_menu() {
  while true; do
    clear; menu_title 'HYSTERIA 2 ACCOUNT MANAGEMENT'
    item 1 'Create Hysteria 2 account'; item 2 'Renew Hysteria 2 account'; item 3 'Delete Hysteria 2 account'; item 4 'List Hysteria 2 accounts'; item 5 'Show Hysteria 2 link'; back_item
    read_menu_option x '  ► Option: ' || return
    case "$x" in
      1) ask_account; load_service_options; V6_DOMAIN="$(primary_domain)" bash "$script_dir/hysteria2-accounts.sh" create "$account" "$validity"; pause ;;
      2) if pick_account_store "$state_dir/hysteria2-users.json" name 'Hysteria 2'; then read -r -p 'Validity (days): ' validity; bash "$script_dir/hysteria2-accounts.sh" renew "$account" "$validity"; pause; fi ;;
      3) if pick_account_store "$state_dir/hysteria2-users.json" name 'Hysteria 2'; then bash "$script_dir/hysteria2-accounts.sh" delete "$account"; pause; fi ;;
      4) bash "$script_dir/hysteria2-accounts.sh" list; pause ;;
      5) if pick_account_store "$state_dir/hysteria2-users.json" name 'Hysteria 2'; then bash "$script_dir/hysteria2-accounts.sh" uri "$account"; pause; fi ;;
      0) return ;; *) echo 'Invalid option.'; sleep 1 ;;
    esac
  done
}

settings_menu() {
  local choice domain address mode kind label current certdir cert key
  local cf_credentials=/etc/letsencrypt/cloudflare.ini cf_token
  local -a args
  while true; do
    clear
    menu_title 'DOMAIN AND NAMESERVER MANAGEMENT'
    item 1 'Change primary domain'
    item 2 'Change DNSTT / VayDNS nameserver'
    item 3 'Change Slipstream nameserver'
    item 4 'Change MasterDNS nameserver'
    item 5 'Select primary TLS certificate'
    item 6 'Audit current domains and certificates'
    item 7 'Obfuscation and service options'
    back_item
    read_menu_option choice ' ► Option: ' || return 0
    case "$choice" in
      0) return ;;
      1) kind=primary; label='primary domain' ;;
      2) kind=slow; label='DNSTT / VayDNS nameserver' ;;
      3) kind=slip; label='Slipstream nameserver' ;;
      4) kind=master; label='MasterDNS nameserver' ;;
      5) kind=certificate; label='primary domain' ;;
      6)
        printf 'Primary: %s\n' "$(primary_domain)"
        python3 "$script_dir/domain-manage.py" audit || true
        pause; continue ;;
      7) bash "$script_dir/service-options-v6.sh"; pause; continue ;;
      *) echo 'Invalid option.'; continue ;;
    esac
    case "$kind" in
      primary|certificate) current="$(primary_domain)" ;;
      slow)
        current="$(jq -r '.slowDomain // empty' "$state_dir/dns-dispatch-state.json" 2>/dev/null)"
        if [[ -z "$current" ]]; then
          current="$( (unset V6_SLOWDNS_NS; load_service_options; printf '%s' "${V6_SLOWDNS_NS:-}") )"
        fi ;;
      slip) current="$(jq -r '.slipDomain // empty' "$state_dir/dns-dispatch-state.json" 2>/dev/null)" ;;
      master) current="$(jq -r '.domain // empty' "$state_dir/masterdns.json" 2>/dev/null)" ;;
    esac
    if [[ -z "$current" || "$current" == null ]]; then
      printf '%s is not configured.\n' "$label"; pause; continue
    fi
    printf 'Current %s: %s\n' "$label" "$current"
    if [[ "$kind" == certificate ]]; then
      domain="$current"
      args=(apply)
    else
      read -r -p "New $label (blank to cancel): " domain || return 0
      [[ -n "$domain" ]] || continue
      domain="${domain,,}"
      domain="${domain%.}"
      if [[ ! "$domain" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ || "$domain" != *.* || "$domain" == *..* ]]; then
        echo 'Invalid DNS hostname.'; pause; continue
      fi
      address="$(PATH="$PATH:/usr/sbin:/sbin" detected_vps_ipv4 2>/dev/null)" || address=''
      if [[ -n "$address" ]] && python3 -c 'import ipaddress,sys; sys.exit(not ipaddress.IPv4Address(sys.argv[1]).is_global)' "$address"; then
        printf 'Detected VPS IPv4: %s\n' "$address"
      else
        printf 'Could not detect a public VPS IPv4 (local address: %s).\n' "${address:-unavailable}"
        read -r -p 'Public VPS IPv4 (blank to cancel): ' address || return 0
        [[ -n "$address" ]] || continue
      fi
      args=(apply "--$kind" "$domain" --ip "$address")
    fi
    cf_token=''
    if [[ "$kind" == primary || "$kind" == certificate ]]; then
      while true; do
        echo
        item 1 'Use existing TLS certificate'
        item 2 'Cloudflare DNS-01 (Recommended)'
        item 3 'Generate self-signed certificate'
        item 0 'Cancel'
        read_menu_option mode ' ► Select certificate method: ' || return 0
        case "$mode" in
          0) continue 2 ;;
          1)
            certdir="/etc/letsencrypt/live/$domain"
            if [[ ! -s "$certdir/fullchain.pem" || ! -s "$certdir/privkey.pem" ]]; then
              certdir="$state_dir/self-signed/$domain"
            fi
            cert="$certdir/fullchain.pem"; key="$certdir/privkey.pem"
            if [[ ( ! -s "$cert" || ! -s "$key" ) && "$domain" == "$current" ]]; then
              cert="$( (load_runtime; printf '%s' "$V6_CERT_FILE") )"
              key="$( (load_runtime; printf '%s' "$V6_KEY_FILE") )"
            fi
            if [[ ! -s "$cert" || ! -s "$key" ]]; then
              echo 'No existing certificate and key found for this hostname. Choose another method.'; continue
            fi
            args+=(--cert "$cert" --key "$key"); break ;;
          2)
            if [[ ! -s "$cf_credentials" ]]; then
              read -r -s -p 'Cloudflare DNS API token (blank to cancel): ' cf_token || return 0
              echo
              [[ -n "$cf_token" ]] || continue
              if [[ ! "$cf_token" =~ ^[A-Za-z0-9._-]{12,128}$ ]]; then
                echo 'Invalid Cloudflare API token.'; cf_token=''; continue
              fi
            fi
            args+=(--cloudflare-credentials "$cf_credentials"); break ;;
          3) args+=(--self-signed); break ;;
          *) echo 'Invalid certificate option.' ;;
        esac
      done
    fi
    echo 'Affected services may briefly restart. Existing accounts are preserved.'
    read -r -p 'Apply migration? [y/N]: ' choice || return 0
    if [[ "$choice" =~ ^[Yy]$ ]]; then
      if [[ -n "$cf_token" ]]; then
        if ! (umask 077; directory="$(dirname "$cf_credentials")"; [[ -d "$directory" ]] || install -d -m 700 "$directory" || exit 1; set -o noclobber; printf 'dns_cloudflare_api_token = %s\n' "$cf_token" > "$cf_credentials"); then
          unset cf_token; echo 'Cannot save Cloudflare credentials. Existing credentials were preserved.'; pause; continue
        fi
      fi
      unset cf_token
      python3 "$script_dir/domain-manage.py" "${args[@]}" || true
    fi
    unset cf_token
    pause
  done
}

zivpn_menu() {
  while true; do
    clear
    menu_title 'ZIVPN ACCOUNT MANAGEMENT'
    item 1 'Create account'
    item 2 'Renew account'
    item 3 'Delete account'
    item 4 'List accounts'
    back_item
    read_menu_option x '  ► Option: ' || return
    case "$x" in
      1) read -r -p 'Password / username: ' account; read -r -p 'Validity (days): ' validity; V6_DOMAIN="$(primary_domain)" bash "$script_dir/zivpn-accounts.sh" create "$account" "$validity"; pause ;;
      2) if pick_account_store "$state_dir/zivpn-users.json" password ZiVPN; then read -r -p 'Validity (days): ' validity; V6_DOMAIN="$(primary_domain)" bash "$script_dir/zivpn-accounts.sh" renew "$account" "$validity"; pause; fi ;;
      3) if pick_account_store "$state_dir/zivpn-users.json" password ZiVPN; then bash "$script_dir/zivpn-accounts.sh" delete "$account"; pause; fi ;;
      4) bash "$script_dir/zivpn-accounts.sh" list; pause ;;
      0) return ;;
      *) echo 'Invalid option.'; sleep 1 ;;
    esac
  done
}
utilities_menu() {
  while true; do
    clear; menu_title 'SYSTEM UTILITIES'
    item 1 'BBR status'; item 2 'Enable native kernel BBR'; item 3 'Netflix / streaming region check'; back_item
    read_menu_option x '  ► Option: ' || return
    case "$x" in 1) bash "$script_dir/utilities-v6.sh" status; pause;; 2) bash "$script_dir/utilities-v6.sh" enable-bbr; pause;; 3) bash "$script_dir/utilities-v6.sh" netflix; pause;; 0) return;; *) printf '%bInvalid option.%b\n' "$RED" "$NC"; sleep 1;; esac
  done
}
maintenance_menu() {
  while true; do
    clear; menu_title 'SERVICE CONTROLS'
    item 1 'Restart SSH services'; item 2 'Restart UDP services'; item 3 'Restart OpenVPN services'; item 4 'Restart WireGuard'; item 5 'Restart all Frimps services'; item 6 'Create managed-state backup'; item 7 'Remove expired managed accounts'; item 8 'View protocol logs'; item 9 'Start service'; item 10 'Stop service'; item 11 'Service status'; item 12 'Install / verify UDPx transport'; back_item
    read_menu_option x '  ► Option: ' || return
    case "$x" in
      1) bash "$script_dir/maintenance-v6.sh" restart ssh; pause;; 2) bash "$script_dir/maintenance-v6.sh" restart udp; pause;; 3) bash "$script_dir/maintenance-v6.sh" restart openvpn; pause;; 4) bash "$script_dir/maintenance-v6.sh" restart wireguard; pause;; 5) read -r -p 'Restart all managed services? [y/N] ' confirm; [[ "$confirm" =~ ^[Yy]$ ]] && bash "$script_dir/maintenance-v6.sh" restart all; pause;; 6) bash "$script_dir/maintenance-v6.sh" backup; pause;; 7) read -r -p 'Remove expired managed accounts? [y/N] ' confirm; [[ "$confirm" =~ ^[Yy]$ ]] && bash "$script_dir/maintenance-v6.sh" cleanup; pause;; 8) protocol_logs_menu;; 9) service_state_menu start;; 10) service_state_menu stop;; 11) service_state_menu status;; 12) bash "$script_dir/udpx-manage.sh" install; pause;; 0) return;; *) printf '%bInvalid option.%b\n' "$RED" "$NC"; sleep 1;;
    esac
  done
}

service_state_menu() {
  local action="$1" selected group rows number label status
  while true; do
    clear; menu_title "SERVICE ${action^^}"
    if rows="$(python3 "$script_dir/service-control.py" menu-status)"; then
      while IFS=$'\t' read -r number label status; do
        [[ $number =~ ^[1-9]$ ]] && item "$number" "$label [$status]"
      done <<< "$rows"
    else
      item 1 'Hysteria 1 [Unknown]'; item 2 'Slipstream [Unknown]'; item 3 'ZiVPN [Unknown]'; item 4 'UDP Custom [Unknown]'
      item 5 'BHTTP v1 only [Unknown]'; item 6 'BHTTP v2 only [Unknown]'; item 7 'BHTTP v1/v2 and shared frontend [Unknown]'
      item 8 'FAST DNS [Unknown]'; item 9 'UDPx [Unknown]'; item 10 'MasterDNS [Unknown]'; item 11 'ICMP + SSH experimental [Unknown]'
    fi
    back_item
    read_menu_option selected '  ► Select service: ' || return
    case "$selected" in
      1) group=hysteria1;; 2) group=slipstream;; 3) group=zivpn;; 4) group=udpcustom;;
      5) group=bhttp1;; 6) group=bhttp2;; 7) group=bhttp;; 8) group=fastdns;; 9) group=udpx;; 10) group=masterdns;; 11) group=icmp;; 0) return;; *) echo 'Invalid option.'; continue;;
    esac
    if [[ $action == stop ]]; then echo 'Stopping disconnects this protocol. Accounts and settings are retained.'; fi
    python3 "$script_dir/service-control.py" "$action" "$group"
    pause
  done
}

protocol_logs_menu() {
  while true; do
    clear; menu_title 'PROTOCOL LOGS (LAST 100 LINES)'
    item 1 'SSH bridge'; item 2 'OpenVPN transports'; item 3 'Hysteria 1'; item 4 'Hysteria 2'; item 5 'WireGuard'; item 6 'ZiVPN'; item 7 'SlowDNS'; item 8 'UDP Custom / BadVPN'; item 9 'SocksIP UDP'; item 10 'HCR NTLS / TLS'; item 11 'BHTTP'; item 13 'FAST DNS'; item 14 'UDPx'; item 15 'MasterDNS'; item 16 'ICMP + SSH'; back_item
    read_menu_option x '  ► Option: ' || return
    case "$x" in
      1) bash "$script_dir/maintenance-v6.sh" logs ssh; pause;; 2) bash "$script_dir/maintenance-v6.sh" logs openvpn; pause;; 3) bash "$script_dir/maintenance-v6.sh" logs hysteria1; pause;; 4) bash "$script_dir/maintenance-v6.sh" logs hysteria2; pause;; 5) bash "$script_dir/maintenance-v6.sh" logs wireguard; pause;; 6) bash "$script_dir/maintenance-v6.sh" logs zivpn; pause;; 7) bash "$script_dir/maintenance-v6.sh" logs slowdns; pause;; 8) bash "$script_dir/maintenance-v6.sh" logs udpcustom; pause;; 9) bash "$script_dir/maintenance-v6.sh" logs socksip; pause;; 10) bash "$script_dir/maintenance-v6.sh" logs hcr; pause;; 11) bash "$script_dir/maintenance-v6.sh" logs bhttp; pause;; 13) bash "$script_dir/maintenance-v6.sh" logs fastdns; pause;; 14) bash "$script_dir/maintenance-v6.sh" logs udpx; pause;; 15) bash "$script_dir/maintenance-v6.sh" logs masterdns; pause;; 16) bash "$script_dir/maintenance-v6.sh" logs icmp; pause;; 0) return;; *) printf '%bInvalid option.%b\n' "$RED" "$NC"; sleep 1;;
    esac
  done
}

ssh_menu() {
  while true; do
    clear; menu_title 'SSH ACCOUNT MANAGEMENT'; item 1 'Create SSH account'; item 2 'Renew SSH account'; item 3 'Delete SSH account'; item 4 'List SSH accounts'; item 5 'App certificate accounts'; back_item
    read_menu_option x '  ► Option: ' || return
    case "$x" in 1) ask_account; bash "$script_dir/ssh-accounts.sh" create "$account" "$validity"; pause;; 2) if pick_ssh_account password; then read -r -p 'Validity (days): ' validity; bash "$script_dir/ssh-accounts.sh" renew "$account" "$validity"; pause; fi;; 3) if pick_ssh_account password; then bash "$script_dir/ssh-accounts.sh" delete "$account"; pause; fi;; 4) bash "$script_dir/ssh-accounts.sh" list; pause;; 5) app_cert_menu;; 0) return;; *) echo 'Invalid option.'; sleep 1;; esac
  done
}

app_cert_menu() {
  while true; do
    clear; menu_title 'APP CERTIFICATE ACCOUNTS'
    item 1 'Create certificate account'; item 2 'Renew certificate account'; item 3 'Revoke certificate account'; item 4 'List certificate accounts'; item 5 'Export certificate for Gen'; item 6 'Show certificate connection details'; item 7 'Export shared authorization for another VPS'; item 8 'Paste shared authorization JSON'; item 9 'Revoke one shared certificate identity'; item 10 'Delete certificate account and all its identities'; item 11 'Show this VPS proxy details (public JSON)'; item 12 'Save proxy details (paste public JSON)'; back_item
    read_menu_option x '  ► Option: ' || return
    case "$x" in
      1) ask_account; bash "$script_dir/certificate-accounts.sh" create "$account" "$validity"; pause ;;
      2) if pick_certificate renew; then read -r -p 'Validity (days): ' validity; bash "$script_dir/certificate-accounts.sh" renew "$account" "$validity"; pause; fi ;;
      3) if pick_certificate revoke; then bash "$script_dir/app-ssh-auth.sh" revoke "$account" certificate-account --identity "$identity"; pause; fi ;;
      4) bash "$script_dir/app-ssh-auth.sh" bundle-list; pause ;;
      5) if pick_certificate gen; then bash "$script_dir/app-ssh-auth.sh" bundle-export "$account"; pause; fi ;;
      6) if pick_certificate details; then if [[ $selected_local == true ]]; then bash "$script_dir/certificate-details.sh" "$account"; else bash "$script_dir/certificate-details.sh" "$account" "$identity"; fi; pause; fi ;;
      7) if pick_certificate share; then bash "$script_dir/app-ssh-auth.sh" shared-export "$account" --identity "$identity"; pause; fi ;;
      8) bash "$script_dir/app-ssh-auth.sh" shared-import --paste; pause ;;
      9) if pick_certificate shared-revoke; then bash "$script_dir/app-ssh-auth.sh" revoke "$account" certificate-account --identity "$identity"; pause; fi ;;
      10) if pick_ssh_account certificate; then read -r -p 'Delete this certificate account and ALL its identities on this VPS? [y/N] ' confirm; [[ $confirm =~ ^[Yy]$ ]] && bash "$script_dir/ssh-accounts.sh" delete-certificate "$account"; pause; fi ;;
      11) bash "$script_dir/app-ssh-auth.sh" proxy-export; pause ;;
      12) bash "$script_dir/app-ssh-auth.sh" proxy-save; pause ;;
      0) return ;; *) echo 'Invalid option.'; sleep 1 ;;
    esac
  done
}

masterdns_menu() {
  local action zone confirm
  while true; do
    clear; menu_title 'MASTERDNS (EXISTING SSH ACCOUNTS)'
    item 1 'Set up dedicated MasterDNS domain'; item 2 'Export private Gen details'
    item 3 'Audit MasterDNS and existing DNS tunnels'; back_item
    read_menu_option action '  ► Option: ' || return
    case "$action" in
      1) read -r -p 'Dedicated MasterDNS domain: ' zone
         echo 'Adds one dispatcher route; the frontend briefly restarts. Existing accounts and tunnel identities are retained.'
         read -r -p 'Apply now? [y/N] ' confirm
         [[ $confirm =~ ^[Yy]$ ]] && bash "$script_dir/masterdns-manage.sh" install --domain "$zone"; pause ;;
      2) bash "$script_dir/masterdns-manage.sh" export; pause ;;
      3) bash "$script_dir/masterdns-manage.sh" audit; pause ;;
      0) return ;; *) echo 'Invalid option.' ;;
    esac
  done
}

setup_slipstream_later() {
  local primary slow confirm
  primary="$(primary_domain)" || { echo 'Cannot read the installed primary domain.'; return 1; }
  load_service_options || true
  slow="${V6_SLOWDNS_NS:-}"
  if [[ -z $primary || $primary == null || -z $slow ]]; then
    echo 'Configure the existing primary domain and SlowDNS nameserver first.'; return 1
  fi
  echo 'Use a separate Slipstream NS delegation to this VPS DNS-only hostname.'
  echo 'Setup briefly restarts the shared DNS frontend. Existing account and tunnel identities are retained.'
  read -r -p 'Set up Slipstream now? [y/N] ' confirm || return
  [[ $confirm =~ ^[Yy]$ ]] || return 0
  bash "$script_dir/offer-slipstream.sh" "$primary" "$slow" ''
}

setup_icmp_later() {
  local address confirm
  address="$(icmp_setup_address "$state_dir")" || { echo 'Cannot determine the ICMP IPv4; no setup performed.'; return 1; }
  echo "ICMP will use this VPS IPv4 automatically: $address"
  echo 'ICMP uses existing SSH accounts. No domain or public TCP/UDP port is required.'
  read -r -p 'Set up ICMP + SSH now? [y/N] ' confirm || return
  [[ $confirm =~ ^[Yy]$ ]] || return 0
  bash "$script_dir/icmp-manage.sh" install --listen "$address"
}

optional_protocols_menu() {
  local action rows number label status slip_status master_status icmp_status
  while true; do
    slip_status=Unknown; master_status=Unknown; icmp_status=Unknown
    [[ -e "$state_dir/masterdns.json" ]] || master_status="Not installed"
    [[ -e "$state_dir/icmp.json" ]] || icmp_status="Not installed"
    if rows="$(python3 "$script_dir/service-control.py" menu-status)"; then
      while IFS=$'\t' read -r number label status; do
        case "$label" in
          Slipstream) slip_status="$status" ;;
          MasterDNS) master_status="$status" ;;
          'ICMP + SSH experimental') icmp_status="$status" ;;
        esac
      done <<< "$rows"
    fi
    clear; menu_title 'OPTIONAL PROTOCOL SETUP'
    item 1 "Set up Slipstream [$slip_status]"
    item 2 "MasterDNS setup / Gen details [$master_status]"
    item 3 "Set up ICMP + SSH [$icmp_status]"
    item 4 'Show Slipstream public certificate / Gen details'
    item 5 'Show ICMP Gen details'
    echo '  Already installed? Use Service Controls to start or stop it.'
    back_item
    read_menu_option action '  ► Option: ' || return
    case "$action" in
      1) setup_slipstream_later; pause ;;
      2) if [[ -s "$state_dir/dns-dispatch-state.json" ]]; then masterdns_menu
         else echo 'Set up Slipstream with option 01 first; MasterDNS needs its shared dispatcher.'; pause; fi ;;
      3) setup_icmp_later; pause ;;
      4) bash "$script_dir/dns-dispatch.sh" export; pause ;;
      5) bash "$script_dir/icmp-manage.sh" export; pause ;;
      0) return ;; *) echo 'Invalid option.' ;;
    esac
  done
}

while true; do
  load_runtime
  clear
  show_ports
  echo
  item 1 'SSH Account Management (SSH / SlowDNS / UDP Custom / SocksIP)'
  item 2 'Hysteria 1 Account Management (UDP)'
  item 3 'Hysteria 2 Account Management (UDP)'
  item 4 'WireGuard Account Management (UDP)'
  item 5 'OpenVPN Account Management (OpenVPN3)'
  item 6 'ZiVPN Account Management (UDP)'
  item 8 'Monitor Active Connections'
  item 9 'Service Controls (start / stop / restart)'
  item 10 'Create Frimps Backup'
  item 11 'System Utilities (BBR / Netflix)'
  item 12 'Advanced Settings (domain / obfuscation)'
  item 13 'Reboot Server'
  item 14 'Optional protocol setup (Slipstream / MasterDNS / ICMP)'
  printf '  [%b00%b] %bExit%b\n' "$RED" "$NC" "$BOLD" "$NC"
  echo
  read_menu_option choice '  ► Select an option: ' || exit 0
  case "$choice" in
    1) ssh_menu ;;
    2) hysteria1_menu ;;
    3) hysteria2_menu ;;
    4) wireguard_menu ;;
    5) openvpn_menu ;;
    6) zivpn_menu ;;
    8) bash "$script_dir/maintenance-v6.sh" monitor; pause ;;
    9) maintenance_menu ;;
    10) bash "$script_dir/maintenance-v6.sh" backup; pause ;;
    11) utilities_menu ;;
    12) settings_menu ;;
    13) read -r -p 'Reboot server now? [y/N] ' confirm; [[ "$confirm" =~ ^[Yy]$ ]] && reboot ;;
    14) optional_protocols_menu ;;
    0) exit 0 ;;
    *) echo 'Invalid option.'; sleep 1 ;;
  esac
done
