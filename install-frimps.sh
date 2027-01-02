#!/usr/bin/env bash
# Fresh-server Frimps installer for the Debian and Ubuntu releases listed below.
# It installs prerequisites, configures TLS and the selected protocols,
# then enables all Frimps-managed services for boot.
set -euo pipefail

repo_url='https://github.com/eddyme23/eng.git'
repo_dir=/root/eng
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
state_dir=/etc/frimps-v6

die() { printf 'Frimps installer: %s\n' "$*" >&2; exit 1; }
note() { printf '\n==> %s\n' "$*"; }
valid_host() { [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]]; }
valid_token() { [[ "$1" =~ ^[A-Za-z0-9._-]{12,128}$ ]]; }
valid_zivpn_password() { [[ "$1" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; }
random_token() {
  if command -v openssl >/dev/null 2>&1; then openssl rand -hex 16
  elif [[ -r /proc/sys/kernel/random/uuid ]]; then tr -d -- '-\n' </proc/sys/kernel/random/uuid
  else od -An -N16 -tx1 /dev/urandom | tr -d ' \n'
  fi
}
ask() {
  local value
  if [[ -n "$2" ]]; then read -r -e -p "$1 [$2]: " -i "$2" value
  else read -r -p "$1: " value
  fi
  printf '%s' "${value:-$2}"
}

[[ $EUID -eq 0 ]] || die 'run as root'
# The full stack still includes upstream amd64-only SocksIP/HCR engines.
case "$(uname -m)" in
  x86_64|amd64) ;;
  aarch64|arm64) die 'Full ARM64 installation is not yet supported; DNSTT and FastDNS have standalone ARM64 support, but the complete protocol stack requires amd64' ;;
  *) die 'Full installation requires Linux amd64' ;;
esac

[[ -r /etc/os-release ]] || die 'cannot identify the operating system'
# shellcheck disable=SC1091
source /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
  debian:12|debian:13|ubuntu:22.04|ubuntu:24.04|ubuntu:25.04|ubuntu:25.10|ubuntu:26.04) ;;
  *) die 'supported installer targets are Debian 12/13 and Ubuntu 22.04/24.04/25.04/25.10/26.04' ;;
esac

# The one-line raw GitHub invocation runs a copy without the companion files.
# Bootstrap the complete, reviewable repository before doing any installation.
if [[ ! -f "$script_dir/install-v6.sh" ]]; then
  command -v apt-get >/dev/null || die 'apt-get is required'
  note 'Fetching the Frimps repository'
  apt-get -o APT::Update::Error-Mode=any update
  DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl git
  if [[ -d "$repo_dir/.git" ]]; then
    [[ "$(git -C "$repo_dir" remote get-url origin)" == "$repo_url" ]] || die "repository origin does not match $repo_url"
    git -C "$repo_dir" pull --ff-only origin main
  elif [[ -e "$repo_dir" ]]; then
    die "$repo_dir exists but is not a Frimps Git repository"
  else
    git clone --depth 1 "$repo_url" "$repo_dir"
  fi
  exec bash "$repo_dir/install-frimps.sh" --from-repository
fi

note 'Frimps fresh-server setup'
printf 'Cloudflare DNS-01 is recommended for a publicly trusted certificate. Leave the token blank to use a self-signed certificate.\n\n'
# A retry after an interrupted fresh installation must preserve generated UDP
# credentials when the corresponding prompt is left blank.
if [[ -r "$state_dir/service-options.env" ]]; then
  # shellcheck disable=SC1090
  source "$state_dir/service-options.env"
fi
previous_zivpn_password="${V6_ZIVPN_PASSWORD:-}"
previous_hy2_password="${V6_HYSTERIA2_OBFS:-}"
domain="$(ask 'Primary domain' '')"
valid_host "$domain" || die 'primary domain is invalid'
email="${FRIMPS_LETSENCRYPT_EMAIL:-edddxxxemma@gmail.com}"
read -r -s -p 'Cloudflare DNS API token (blank for self-signed): ' cf_token
printf '\n'
if [[ -n $cf_token ]]; then
  valid_token "$cf_token" || die 'Cloudflare API token is invalid'
  [[ "$email" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]] ||
    die 'Set FRIMPS_LETSENCRYPT_EMAIL to your ACME contact email for Cloudflare DNS-01'
fi

slowdns_ns="$(ask 'SlowDNS nameserver' "ns-$domain")"
valid_host "$slowdns_ns" || die 'SlowDNS nameserver is invalid'
# Optional DNS/ICMP transports use the same tested explicit managers as live VPS
# setup. DNSTT (and its VayDNS UDP/DoT/DoH compatibility) is always installed.
source "$script_dir/fresh-transport-options.sh"
fresh_transport_choices
slipstream_ns=''
masterdns_ns=''
icmp_ip=''
if [[ $install_slipstream == 1 ]]; then
slipstream_default="${V6_SLIPSTREAM_DOMAIN:-slip-$domain}"
if [[ -s "$state_dir/dns-dispatch-state.json" ]]; then
  slipstream_default="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["slipDomain"])' "$state_dir/dns-dispatch-state.json")"
fi
slipstream_ns="$(ask 'Slipstream nameserver (separate from SlowDNS)' "$slipstream_default")"
valid_host "$slipstream_ns" || die 'Slipstream nameserver is invalid'
[[ "$slipstream_ns" != "$slowdns_ns" && "$slipstream_ns" != *."$slowdns_ns" && "$slowdns_ns" != *."$slipstream_ns" ]] || die 'Slipstream and SlowDNS domains must not overlap'
fi
if [[ $install_masterdns == 1 ]]; then
  masterdns_default="${V6_MASTERDNS_DOMAIN:-master-$domain}"
  if [[ -s "$state_dir/masterdns.json" ]]; then
    masterdns_default="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["domain"])' "$state_dir/masterdns.json")"
  fi
  masterdns_ns="$(ask 'MasterDNS nameserver (separate delegated domain)' "$masterdns_default")"
  valid_host "$masterdns_ns" && [[ ${#masterdns_ns} -le 100 ]] || die 'MasterDNS nameserver is invalid'
  for existing_dns in "$slowdns_ns" "$slipstream_ns"; do
    [[ "$masterdns_ns" != "$existing_dns" && "$masterdns_ns" != *."$existing_dns" && "$existing_dns" != *."$masterdns_ns" ]] || die 'MasterDNS domain must not overlap SlowDNS or Slipstream'
  done
fi
shared_obfs="$(ask 'Shared Hysteria 1 / ZiVPN obfuscation' "${V6_HYSTERIA1_OBFS:-frimps-9d4a7f21}")"
[[ "$shared_obfs" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die 'obfuscation is invalid'
read -r -p 'ZiVPN / Hysteria 1 password (shown while typing; blank = securely generate): ' zivpn_password
if [[ -z "$zivpn_password" ]]; then zivpn_password="${previous_zivpn_password:-$(random_token)}"; fi
valid_zivpn_password "$zivpn_password" || die 'ZiVPN password must be 1-64 letters, digits, dot, underscore, or hyphen'
read -r -s -p 'Hysteria 2 Salamander password (blank = securely generate): ' hy2_password; printf '\n'
if [[ -z "$hy2_password" ]]; then hy2_password="${previous_hy2_password:-$(random_token)}"; fi
valid_token "$hy2_password" || die 'Hysteria 2 password must be 12-128 letters, digits, dot, underscore, or hyphen'
enable_bbr="$(ask 'Enable native kernel BBR when available (yes/no)' 'yes')"
[[ "$enable_bbr" =~ ^(yes|no)$ ]] || die 'answer yes or no for BBR'

note 'Installing system dependencies'
apt-get -o APT::Update::Error-Mode=any update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  ca-certificates curl wget git jq openssl unzip tar \
  iproute2 nftables net-tools procps bind9-dnsutils cron libcrypt1 \
  nginx haproxy dropbear-bin openssh-server openvpn easy-rsa stunnel4 \
  nodejs golang-go wireguard-tools python3 python3-cryptography \
  certbot python3-certbot-dns-cloudflare

if [[ $install_icmp == 1 ]]; then
  icmp_ip="$(icmp_setup_address "$state_dir")" || die 'Cannot select the local ICMP IPv4'
  [[ "$icmp_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'ICMP requires this VPS IPv4'
  printf 'ICMP will use this VPS IPv4 automatically: %s\n' "$icmp_ip"
fi

download_release_asset() {
  local owner="$1" repo="$2" tag="$3" asset="$4" digest="$5" destination="$6" actual
  curl -fL --retry 3 -o "$destination" "https://github.com/$owner/$repo/releases/download/$tag/$asset"
  actual="$(sha256sum "$destination" | awk '{print $1}')"
  [[ "$actual" == "$digest" ]] || die "SHA-256 verification failed for $asset"
}

install_hysteria2() {
  command -v hysteria >/dev/null 2>&1 && return
  note 'Installing verified Hysteria 2 release'
  local temp; temp="$(mktemp -d)"
  download_release_asset apernet hysteria app/v2.14.1 hysteria-linux-amd64 \
    365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115 "$temp/hysteria"
  install -m 755 "$temp/hysteria" /usr/local/bin/hysteria
  hysteria version >/dev/null
  rm -rf "$temp"
}

install_singbox() {
  command -v sing-box >/dev/null 2>&1 && return
  note 'Installing verified sing-box release'
  local temp; temp="$(mktemp -d)"
  download_release_asset SagerNet sing-box v1.14.11 sing-box_1.14.11_linux_amd64.deb \
    804509e76b4c4b5fe75cf17c016a2f9849233f0482811e86a99097be678653e6 "$temp/sing-box.deb"
  dpkg -i "$temp/sing-box.deb" || apt-get -f install -y
  sing-box version >/dev/null
  rm -rf "$temp"
}

install_hysteria2
install_singbox

if [[ "$enable_bbr" == yes ]]; then
  note 'Configuring BBR when the running kernel supports it'
  if sysctl net.ipv4.tcp_available_congestion_control | grep -qw bbr; then
    cat >/etc/sysctl.d/99-frimps-bbr.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
    sysctl -q -p /etc/sysctl.d/99-frimps-bbr.conf
  else
    printf 'BBR is unavailable in this kernel; continuing without it.\n' >&2
  fi
fi

note 'Configuring the primary-domain TLS certificate'
systemctl stop nginx haproxy 2>/dev/null || true
cert_file="/etc/letsencrypt/live/$domain/fullchain.pem"
key_file="/etc/letsencrypt/live/$domain/privkey.pem"
umask 077
if [[ -n $cf_token ]]; then
  install -d -m 700 /etc/letsencrypt
  cf_credentials=/etc/letsencrypt/cloudflare.ini
  printf 'dns_cloudflare_api_token = %s\n' "$cf_token" > "$cf_credentials"
  unset cf_token
  certbot certonly --non-interactive --agree-tos --email "$email" \
    --dns-cloudflare --dns-cloudflare-credentials "$cf_credentials" \
    --dns-cloudflare-propagation-seconds 60 --cert-name "$domain" \
    --renew-with-new-domains -d "$domain"
elif [[ ! -s $cert_file || ! -s $key_file ]]; then
  cert_dir="/etc/frimps-v6/self-signed/$domain"
  install -d -m 700 "$cert_dir"
  cert_file="$cert_dir/fullchain.pem"
  key_file="$cert_dir/privkey.pem"
  if [[ ! -e $cert_file && ! -e $key_file ]]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
      -subj "/CN=$domain" -addext "subjectAltName=DNS:$domain" \
      -keyout "$key_file" -out "$cert_file"
  fi
  printf 'Self-signed TLS certificate at %s. Clients must trust it explicitly.\n' "$cert_file"
fi
[[ -s "$cert_file" && -s "$key_file" ]] || die 'certificate issuance did not produce expected files'

export V6_DOMAIN="$domain" V6_CERT_FILE="$cert_file" V6_KEY_FILE="$key_file"
export V6_HYSTERIA1_OBFS="$shared_obfs" V6_HYSTERIA2_OBFS="$hy2_password"
export V6_ZIVPN_OBFS="$shared_obfs" V6_ZIVPN_PASSWORD="$zivpn_password"

note 'Configuring Frimps core services'
bash "$script_dir/install-v6.sh"
{
  printf 'V6_SLOWDNS_NS=%q\n' "$slowdns_ns"
  printf 'V6_INSTALL_SLIPSTREAM=%q\n' "$install_slipstream"
  printf 'V6_INSTALL_MASTERDNS=%q\n' "$install_masterdns"
  printf 'V6_INSTALL_ICMP=%q\n' "$install_icmp"
  printf 'V6_SLIPSTREAM_DOMAIN=%q\n' "$slipstream_ns"
  printf 'V6_MASTERDNS_DOMAIN=%q\n' "$masterdns_ns"
  printf 'V6_ICMP_IP=%q\n' "$icmp_ip"
  printf 'V6_HYSTERIA1_OBFS=%q\n' "$shared_obfs"
  printf 'V6_HYSTERIA2_OBFS=%q\n' "$hy2_password"
  printf 'V6_ZIVPN_OBFS=%q\n' "$shared_obfs"
  printf 'V6_ZIVPN_PASSWORD=%q\n' "$zivpn_password"
} > "$state_dir/service-options.env"
chmod 600 "$state_dir/service-options.env"
bash "$script_dir/render-backends.sh"
bash "$script_dir/render-routing.sh"
bash "$script_dir/validate-v6.sh"
bash "$script_dir/stage-services.sh"
V6_CONFIRM_TEST_VPS=YES V6_ALLOW_ACTIVE_V6=YES V6_FRESH_INSTALL=YES bash "$script_dir/activate-test-vps.sh"

note 'Configuring OpenVPN, WireGuard, UDP services, and Hysteria'
bash "$script_dir/install-remaining-services.sh"
# Hysteria 1 deliberately requires the ordered UDP routing unit.  Start that
# prerequisite immediately after staging it, before creating the first H1
# account (which enables and starts the H1 service).
systemctl enable --now frimps-v6-udp-routing.service
if [[ -e "$state_dir/openvpn-certificate-service.json" ]]; then
  # A previous install may have completed OpenVPN before a later step failed.
  # Its services may have been started but not enabled before a reboot.
  openvpn_units=(frimps-openvpn-udp.service frimps-openvpn-tcp.service frimps-openvpn-certificates.timer)
  for unit in "${openvpn_units[@]}"; do
    [[ ! -e "$state_dir/stopped-services/$unit" ]] || die "OpenVPN prerequisite $unit was stopped by the operator"
  done
  systemctl enable --now "${openvpn_units[@]}"
  bash "$script_dir/openvpn-certificates.sh" audit
else
  bash "$script_dir/openvpn-install.sh"
  bash "$script_dir/openvpn-certificates.sh" enable
fi
bash "$script_dir/hysteria1-install.sh"
bash "$script_dir/hysteria1-accounts.sh" speed 1000 1000
# Match the GF installation model: Hysteria 1's initial account identifier and
# its auth string are the same shared ZiVPN password. No separate test user is
# created during fresh installation.
if ! jq -e --arg name "$zivpn_password" '.[] | select(.name == $name)' "$state_dir/hysteria1-users.json" >/dev/null; then
  bash "$script_dir/hysteria1-accounts.sh" create "$zivpn_password" 365 "$zivpn_password"
else
  echo 'Initial Hysteria 1 account already exists; preserving it.'
fi
bash "$script_dir/hysteria2-install.sh"
if ! jq -e 'length > 0' "$state_dir/hysteria2-users.json" >/dev/null; then
  bash "$script_dir/hysteria2-accounts.sh" create default 365
fi
bash "$script_dir/slowdns-install.sh"
bash "$script_dir/zivpn-install.sh"
bash "$script_dir/udp-custom-install.sh"
bash "$script_dir/socksip-install.sh"
bash "$script_dir/bhttp-install.sh"
if [[ ${V6_INSTALL_HCR:-1} == 1 ]]; then bash "$script_dir/hcr-install.sh"; fi
if [[ ${V6_INSTALL_HCR_TLS:-1} == 1 ]]; then bash "$script_dir/hcr-tls-install.sh"; fi

# Use the same dedicated backend verified by repeated app reconnects.
# Preserve an already selected backend when resuming an interrupted install.
note 'Configuring the dedicated SSH gateway backend'
if [[ ! -s "$state_dir/ssh-capacity.env" ]]; then
  bash "$script_dir/apply-ssh-capacity-fix.sh"
fi
systemctl enable --now frimps-v6-ssh-backend.service

note 'Enabling BHTTP v1/v2 shared ports and selected optional transports'
bash "$script_dir/offer-bhttp2.sh"
fresh_transport_apply

note 'Enabling every installed Frimps service for this boot and future boots'
bash "$script_dir/refresh-menu-v6.sh"
if [[ $cert_file == /etc/letsencrypt/live/* ]]; then
  systemctl enable --now certbot.timer
fi
# UDP Custom may create legacy catch-all NAT rules when its backend starts.
# Retire them only after all native replacements and backends are running,
# and install the same ordered cleanup for subsequent boots.
note 'Removing conflicting legacy UDP rules after service startup'
bash "$script_dir/apply-legacy-udp-fix.sh"
bash "$script_dir/fastdns-manage.sh" install
bash "$script_dir/udpx-manage.sh" install
# Reserve1707 from SocksIP and retire the legacy5455 listener; preserve identity.
bash "$script_dir/udpx-1707.sh" activate
bash "$script_dir/postflight-v6.sh"

required_units='ssh cron frimps-health.timer frimps-account-cleanup.timer frimps-v6-ssh-backend frimps-v6-dropbear frimps-v6-sshws frimps-v6-payloadgate frimps-v6-tlsmux frimps-v6-udp-routing frimps-v6-wireguard-nat frimps-openvpn-nat frimps-openvpn-udp frimps-openvpn-tcp frimps-openvpn-gateway frimps-openvpn-stunnel frimps-openvpn-bshield hysteria1-server hysteria2-server wg-quick@wg0 frimps-slowdns zivpn frimps-badvpn frimps-udp-custom frimps-socksip-network frimps-socksip nginx haproxy'
[[ $cert_file != /etc/letsencrypt/live/* ]] || required_units+=' certbot.timer'
required_units+=' frimps-bhttp frimps-bhttp2 frimps-bhttp-mux'
required_units+=" $(fresh_transport_units)"
required_units+=' frimps-fastdns frimps-udpx frimps-openvpn-certificates.timer'
if [[ ${V6_INSTALL_HCR:-1} == 1 ]]; then required_units+=' frimps-hcr'; fi
if [[ ${V6_INSTALL_HCR_TLS:-1} == 1 ]]; then required_units+=' frimps-hcr-tls'; fi
failed_units=()
required_units+=' frimps-firewall-migration'
for unit in $required_units; do
  if ! systemctl is-active --quiet "$unit" || ! systemctl is-enabled --quiet "$unit"; then failed_units+=("$unit"); fi
done
[[ ${#failed_units[@]} -eq 0 ]] || die "services failed to start: ${failed_units[*]}"

printf '\nFrimps installation completed. Menu: frimps-v6-menu\n'
printf 'Primary domain: %s\nSlowDNS NS: %s (DNSTT / VayDNS UDP, DoT and DoH)\n' "$domain" "$slowdns_ns"
[[ $install_slipstream != 1 ]] || printf 'Slipstream NS: %s\n' "$slipstream_ns"
[[ $install_masterdns != 1 ]] || printf 'MasterDNS NS: %s\n' "$masterdns_ns"
[[ $install_icmp != 1 ]] || printf 'ICMP + SSH: %s\n' "$icmp_ip"

# Default is no. This optional standalone UI never pairs remote servers or
# enables central mode; it reuses the primary domain certificate issued above.
bash "$script_dir/offer-panel.sh"
