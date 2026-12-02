#!/usr/bin/env bash
set -euo pipefail

state_dir="${V6_STATE_DIR:-/etc/frimps-v6}"
# Serialize the complete read/modify/render transaction, including expiry jobs.
[[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }
install -d -m 700 "$state_dir"
exec 9>"$state_dir/.ssh-accounts.lock"
flock -w 30 9 || { echo 'Account store is busy; retry shortly.' >&2; exit 1; }

store="$state_dir/ssh-users.json"
action="${1:-}"
user="${2:-}"
days="${3:-}"

if [[ -t 1 && "${TERM:-dumb}" != dumb ]]; then
  RED=$'\033[1;31m'; GREEN=$'\033[1;32m'; YELLOW=$'\033[1;33m'; CYAN=$'\033[1;36m'; WHITE=$'\033[1;37m'; BOLD=$'\033[1m'; NC=$'\033[0m'
else
  RED= GREEN= YELLOW= CYAN= WHITE= BOLD= NC=
fi

die() { echo "v6 SSH accounts: $*" >&2; exit 1; }
[[ "${EUID}" -eq 0 ]] || die "run as root"
command -v jq >/dev/null 2>&1 || die "jq is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required"
install -d -m 700 "$state_dir"
[[ -s "$store" ]] || printf '[]\n' > "$store"
jq -e 'type == "array"' "$store" >/dev/null || die "invalid managed SSH account store"

valid_user() { [[ "$1" =~ ^[a-z0-9_][a-z0-9_-]{0,31}$ ]]; }
account_uid_by_name() {
  # Numeric login names must never fall back to a different account's UID.
  python3 - "$1" <<'PYUSER'
import pwd, sys
try:
    print(pwd.getpwnam(sys.argv[1]).pw_uid)
except KeyError:
    sys.exit(3)
PYUSER
}
create_system_account() {
  local name="$1"
  local -a flags=()
  valid_user "$name" || return 1
  [[ $name != [0-9]* ]] || flags+=(--badname)
  useradd "${flags[@]}" -m -s /bin/bash "$name"
}
valid_days() { [[ "$1" =~ ^[1-9][0-9]*$ ]]; }
valid_ipv4() {
  local value="$1" IFS=. octet
  read -r -a octets <<<"$value"
  [[ ${#octets[@]} -eq 4 ]] || return 1
  for octet in "${octets[@]}"; do
    [[ "$octet" =~ ^[0-9]{1,3}$ ]] && ((10#$octet <= 255)) || return 1
  done
}
slowdns_public_ipv4() {
  local candidate
  candidate="$(curl -4fsS --connect-timeout 3 --max-time 5 https://api.ipify.org 2>/dev/null || true)"
  if valid_ipv4 "$candidate"; then printf '%s' "$candidate"; return; fi
  candidate="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '/src/ {for (i=1;i<=NF;i++) if ($i == "src") {print $(i+1); exit}}')"
  if valid_ipv4 "$candidate"; then printf '%s' "$candidate"; return; fi
  printf 'Not detected'
}
commit() { local temp; temp="$(mktemp "$state_dir/.ssh-users.XXXXXX")"; printf '%s\n' "$1" > "$temp"; chmod 600 "$temp"; mv -f "$temp" "$store"; }
managed() { jq -e --arg name "$1" '.[] | select(.name == $name)' "$store" >/dev/null; }

retire_app_credentials() {
  [[ -s /etc/frimps-app-auth/devices.json || -e /etc/ssh/frimps-app-keys/"$1" ]] || return 0
  local helper
  helper="$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/app-ssh-auth.py"
  [[ -f "$helper" ]] || { echo 'App credential manager is missing; account deletion stopped.' >&2; return 1; }
  python3 "$helper" purge "$1" --from-account-manager
}
delete_system_account() {
  local name="$1" account_uid attempt
  valid_user "$name" || { echo 'Invalid managed username.' >&2; return 1; }
  account_uid="$(account_uid_by_name "$name")" || {
    local lookup_status=$?
    if [[ $lookup_status -eq 3 ]]; then retire_app_credentials "$name"; return $?; fi
    return 1
  }
  [[ $account_uid =~ ^[0-9]+$ ]] || return 1
  # Never terminate root or system-account processes, even if metadata is damaged.
  ((account_uid >= 1000 && account_uid != 65534)) || { echo 'Refusing to delete a system account.' >&2; return 1; }
  command -v pkill >/dev/null && command -v pgrep >/dev/null || { echo 'procps is required to close account sessions.' >&2; return 1; }
  # Disable new logins before closing this account's existing sessions.
  usermod -L "$name" || return 1
  chage -E 0 "$name" || return 1
  retire_app_credentials "$name" || return 1
  pkill -TERM -u "$account_uid" 2>/dev/null || true
  for attempt in {1..20}; do
    pgrep -u "$account_uid" >/dev/null || break
    sleep 0.1
  done
  if pgrep -u "$account_uid" >/dev/null; then
    pkill -KILL -u "$account_uid" 2>/dev/null || true
    sleep 0.1
  fi
  userdel -r "$name"
}

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# The account lock also serializes certificate metadata writers.
typed_store="$(python3 "$script_dir/ssh-account-types.py" "$store")" || die 'cannot safely determine account types'
certificate_account() { jq -e --arg name "$1" '.[] | select(.name == $name and .accountType == "certificate")' <<<"$typed_store" >/dev/null; }
account_rows() { jq --arg kind "$1" '[.[] | select(.accountType == $kind)]' <<<"$typed_store"; }

case "$action" in
  list) account_rows password | jq -r '.[] | [.name, .expiresAt] | @tsv'; exit 0 ;;
  list-certificate) account_rows certificate | jq -r '.[] | [.name, .expiresAt] | @tsv'; exit 0 ;;
  choose-delete|choose-delete-certificate)
    kind=password; delete_action=delete
    if [[ $action == choose-delete-certificate ]]; then kind=certificate; delete_action=delete-certificate; fi
    mapfile -t names < <(account_rows "$kind" | jq -r '.[].name')
    ((${#names[@]})) || die "no managed $kind accounts"
    for index in "${!names[@]}"; do printf '  [%02d] %s\n' "$((index+1))" "${names[$index]}"; done
    printf '  [00] Back\n'
    read -r -p '  ► Select account: ' selection || exit 0
    [[ $selection =~ ^[0-9]{1,9}$ ]] || { echo 'Invalid selection. Returning to SSH menu.'; exit 0; }
    selection=$((10#$selection))
    ((selection == 0)) && exit 0
    ((selection >= 1 && selection <= ${#names[@]})) || { echo 'Invalid selection. Returning to SSH menu.'; exit 0; }
    if [[ $delete_action == delete-certificate ]]; then
      read -r -p 'Delete certificate account and ALL its identities on this VPS? [y/N] ' confirm || exit 0
      [[ $confirm =~ ^[Yy]$ ]] || exit 0
    fi
    exec "$0" "$delete_action" "${names[$((selection-1))]}"
    ;;
  create|create-certificate|renew|renew-certificate|delete|delete-certificate|cleanup) ;;
  *) die "unsupported action (use create, renew, delete, list, choose-delete, certificate variants, or cleanup)" ;;
esac

if [[ "$action" == "cleanup" ]]; then
  today="$(date -u +%F)"
  while IFS= read -r expired; do
    if delete_system_account "$expired"; then
      commit "$(jq --arg name "$expired" '[.[] | select(.name != $name)]' "$store")"
    else
      echo "Could not delete expired account $expired; retained its managed record." >&2
    fi
  done < <(jq -r --arg today "$today" '.[] | select(.expiresAt < $today) | .name' "$store")
  exit 0
fi

valid_user "$user" || die "invalid username"
case "$action" in
  renew|delete) if certificate_account "$user"; then die 'certificate account: use App Certificate Accounts; ordinary SSH management cannot modify it'; fi ;;
  renew-certificate|delete-certificate) certificate_account "$user" || die 'not a certificate account; use SSH Account Management' ;;
esac
case "$action" in
  create|create-certificate)
    valid_days "$days" || die "days must be a positive integer"
    if [[ $action == create ]]; then
      reserved_kind="$(python3 "$script_dir/ssh-account-types.py" "$store" --name "$user")" || die 'cannot safely determine account type'
      [[ $reserved_kind != certificate ]] || die 'name belongs to a certificate identity; use App Certificate Accounts'
    fi
    managed "$user" && die "account already managed by v6"
    if account_uid_by_name "$user" >/dev/null; then
      die "a Linux user with this name already exists"
    else
      lookup_status=$?
      [[ $lookup_status -eq 3 ]] || die "Linux account lookup failed"
    fi
    if [[ $action == create-certificate ]]; then
      password="$(openssl rand -hex 48)"
    else
      read -r -p "Password for $user: " password
    fi
    [[ -n "$password" ]] || die "empty passwords are not allowed"
    expiry="$(date -u -d "+$days days" +%F)"
    hash="$(printf '%s' "$password" | openssl passwd -6 -stdin)"
    create_system_account "$user"
    if ! usermod -p "$hash" "$user" || ! chage -E "$expiry" "$user"; then
      userdel -r "$user" || true
      die "account creation failed and was rolled back"
    fi
    account_type=password; [[ $action != create-certificate ]] || account_type=certificate
    commit "$(jq --arg name "$user" --arg expiry "$expiry" --arg kind "$account_type" '. + [{name:$name,expiresAt:$expiry,accountType:$kind}]' "$store")"
    if [[ $action == create-certificate ]]; then
      unset password hash
      echo "Created certificate account identity: $user (no customer password)."
      exit 0
    fi
    domain="$(jq -r '.primaryDomain // empty' "$state_dir/routes.json")"
    slowdns_ns='Not configured'; [[ -r "$state_dir/service-options.env" ]] && source "$state_dir/service-options.env" && slowdns_ns="${V6_SLOWDNS_NS:-$slowdns_ns}"
    slowdns_ip="$(slowdns_public_ipv4)"
    slowdns_pubkey="$(cat /etc/slowdns/server.pub 2>/dev/null || printf '%s' 'Not configured')"
    printf '\n%b══════════════════════════════════════════════════════════════%b\n' "$GREEN" "$NC"
    printf '                   %bACCOUNT CREATED SUCCESSFULLY%b\n' "$BOLD" "$NC"
    printf '%b══════════════════════════════════════════════════════════════%b\n' "$GREEN" "$NC"
    printf '  %bDomain/Host%b: %b%s%b\n' "$WHITE" "$NC" "$YELLOW" "$domain" "$NC"
    printf '  %bUsername%b   : %b%s%b\n' "$WHITE" "$NC" "$YELLOW" "$user" "$NC"
    printf '  %bPassword%b   : %b%s%b\n' "$WHITE" "$NC" "$YELLOW" "$password" "$NC"
    printf '  %bExpiry%b     : %b%s%b\n' "$WHITE" "$NC" "$YELLOW" "$expiry" "$NC"
    printf '%b--------------------------------------------------------------%b\n' "$CYAN" "$NC"
    printf '  SSH Port   : 22, 143\n  Dropbear   : 143 (local)\n  SSL/TLS    : 443\n  SSL/WS     : 443\n  WebSocket  : 80, 8080, 8880, 2082, 2086\n  SlowDNS    : 53/UDP\n  UDP Custom : 50001-65535 (UDP)\n  SocksIP UDP: 1195-3999 (UDP)\n'
    if [[ -s "$state_dir/bhttp.env" ]] && systemctl is-active --quiet frimps-bhttp.service; then
      source "$state_dir/bhttp.env"
      bhttp_ports="${BHTTP_PORTS:-$BHTTP_PORT}"
      if [[ -s "$state_dir/bhttp2-state.json" ]]; then
        printf '  BHTTP      : %s:%s (BHTTP v1/v2 client)\n' "$slowdns_ip" "${bhttp_ports// /, }"
      else
        printf '  BHTTP      : %s:%s (BHTTP client)\n' "$slowdns_ip" "${bhttp_ports// /, }"
      fi
    fi
    if [[ -s "$state_dir/hcr.env" ]] || systemctl cat frimps-hcr.service >/dev/null 2>&1; then
      HCR_PORT=8881
      if [[ -s "$state_dir/hcr.env" ]]; then
        source "$state_dir/hcr.env"
      else
        detected_port="$(systemctl cat frimps-hcr.service 2>/dev/null | sed -nE 's/.*--listen :([0-9]+).*/\1/p' | head -n 1)"
        HCR_PORT="${detected_port:-8881}"
      fi
      printf '  HCR NTLS   : %s:%s (HTTP Custom HCR)\n' "$slowdns_ip" "$HCR_PORT"
    fi
    if [[ -s "$state_dir/hcr-tls.env" ]] || systemctl cat frimps-hcr-tls.service >/dev/null 2>&1; then
      HCR_TLS_PORT=8444
      if [[ -s "$state_dir/hcr-tls.env" ]]; then
        source "$state_dir/hcr-tls.env"
      else
        detected_port="$(systemctl cat frimps-hcr-tls.service 2>/dev/null | sed -nE 's/.*--listen :([0-9]+).*/\1/p' | head -n 1)"
        HCR_TLS_PORT="${detected_port:-8444}"
      fi
      printf '  HCR TLS    : %s:%s (HTTP Custom HCR)\n' "$domain" "$HCR_TLS_PORT"
    fi
    printf '%b--------------------------------------------------------------%b\n' "$CYAN" "$NC"
    printf '  %bPayload HTTP:%b\n  %bGET / HTTP/1.1[crlf]Host: %s[crlf]Connection: Upgrade[crlf]Upgrade: websocket[crlf][crlf]%b\n\n' "$BOLD" "$NC" "$YELLOW" "$domain" "$NC"
    printf '  %bPayload Enhanced:%b\n  %bGET / HTTP/1.1[crlf]Host: bug.com[crlf][crlf]PATCH / HTTP/1.1[crlf]Host: %s[crlf]Connection: Upgrade[crlf]Upgrade: websocket[crlf][crlf]%b\n' "$BOLD" "$NC" "$YELLOW" "$domain" "$NC"
    printf '%b--------------------------------------------------------------%b\n' "$CYAN" "$NC"
    printf '  %bSlowDNS Server%b : %b%s:53%b\n' "$WHITE" "$NC" "$YELLOW" "$slowdns_ip" "$NC"
    printf '  %bSlowDNS NS%b     : %b%s%b\n' "$WHITE" "$NC" "$YELLOW" "$slowdns_ns" "$NC"
    printf '  %bDNS PUB KEY%b    : %b%s%b\n' "$WHITE" "$NC" "$YELLOW" "$slowdns_pubkey" "$NC"
    printf '%b══════════════════════════════════════════════════════════════%b\n' "$GREEN" "$NC"
    unset password hash
    ;;
  renew|renew-certificate)
    valid_days "$days" || die "days must be a positive integer"
    managed "$user" || die "account is not v6-managed"
    today="$(date -u +%F)"; current="$(jq -r --arg name "$user" '.[] | select(.name == $name) | .expiresAt' "$store")"
    base="$today"; [[ "$current" > "$today" ]] && base="$current"
    expiry="$(date -u -d "$base +$days days" +%F)"
    chage -E "$expiry" "$user"
    commit "$(jq --arg name "$user" --arg expiry "$expiry" 'map(if .name == $name then .expiresAt=$expiry else . end)' "$store")"
    ;;
  delete|delete-certificate)
    managed "$user" || die "account is not v6-managed"
    delete_system_account "$user" || die "could not delete account; its managed record was retained"
    commit "$(jq --arg name "$user" '[.[] | select(.name != $name)]' "$store")"
    ;;
esac
case "$action" in
  renew-certificate|delete-certificate) echo "Certificate account ${action%-certificate} completed: $user" ;;
  create) ;;
  *) echo "SSH account $action completed: $user" ;;
esac
