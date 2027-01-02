#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
case "$(uname -m)" in x86_64|amd64|aarch64|arm64) ;; *) echo 'The default DNSTT installer requires Linux amd64 or arm64.' >&2; exit 1;; esac
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -s /etc/frimps-v6/dns-dispatch-state.json ]]; then
  echo 'SlowDNS uses the managed DNS dispatcher; auditing without replacing its listener or identity.'
  exec bash "$script_dir/dns-dispatch.sh" audit
fi
state_dir="${V6_STATE_DIR:-/etc/frimps-v6}"; opts="$state_dir/service-options.env"
[[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }; [[ -r "$opts" ]] && source "$opts"
ns="${V6_SLOWDNS_NS:-}"; [[ "$ns" =~ ^[A-Za-z0-9.-]+$ ]] || { echo 'configure a SlowDNS nameserver first' >&2; exit 1; }
# Bind the ingress interface address, leaving systemd-resolved's loopback
# DNS stubs available for the server's own DNS lookups.
ingress_if="$(ip -4 route show default | awk 'NR == 1 {for (i=1;i<=NF;i++) if ($i == "dev") {print $(i+1); exit}}')"
[[ -n "$ingress_if" ]] || { echo 'cannot determine SlowDNS ingress interface' >&2; exit 1; }
listen_ip="$(ip -4 -o addr show dev "$ingress_if" scope global | awk 'NR == 1 {split($4,a,"/"); print a[1]}')"
[[ "$listen_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'cannot determine SlowDNS ingress IPv4 address' >&2; exit 1; }
python3 "$script_dir/slowdns-network.py" preflight "$listen_ip:53"
bash "$script_dir/slowdns-build.sh"
build=/var/cache/frimps-dnstt/upstream-20260501
# Existing servers use the tested transactional activation path, preserving
# effective listener, identity, SSH backend and response-size settings.
if [[ -s /etc/systemd/system/frimps-slowdns.service && -x /etc/slowdns/sldns-server ]]; then
  # Release the staging socket before optional DNS dispatcher setup. Leave
  # an operator's already-running test service alone.
  if ! systemctl is-active --quiet frimps-dnstt-ssh-test.service; then
    trap 'systemctl stop frimps-dnstt-ssh-test.service' EXIT
  fi
  bash "$script_dir/dnstt-ssh.sh" stage --implementation upstream-20260501 --backend ssh --build "$build"
  bash "$script_dir/dnstt-ssh.sh" activate --implementation upstream-20260501 --backend ssh
  exit 0
fi
install -d -m 700 /etc/slowdns
tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
install -m 700 "$build/dnstt-server" "$tmp"
# Generate a server-specific pair only on first installation. Reinstalls must
# preserve client identity; an incomplete pair needs recovery, not replacement.
chmod 700 "$tmp"
bash "$script_dir/slowdns-keys.sh" /etc/slowdns "$tmp"
install -m 700 "$tmp" /etc/slowdns/sldns-server
install -m 600 "$build/build.json" "$state_dir/dnstt-backend.json"
cat >/etc/systemd/system/frimps-slowdns.service <<EOF
[Unit]
Description=frimps SlowDNS to OpenSSH bridge
Wants=network-online.target
After=network-online.target ssh.service frimps-v6-udp-routing.service
Requires=ssh.service frimps-v6-udp-routing.service
[Service]
Environment=FRIMPS_SLOWDNS_MTU=1232
EnvironmentFile=-$state_dir/slowdns.env
ExecStart=/etc/slowdns/sldns-server -mtu \${FRIMPS_SLOWDNS_MTU} -udp $listen_ip:53 -privkey-file /etc/slowdns/server.key $ns 127.0.0.1:22
Restart=on-failure
RestartSec=2
LimitNOFILE=524288
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now frimps-slowdns.service
# --now does not reload a running service after its unit changes.
systemctl restart frimps-slowdns.service
systemctl is-active --quiet frimps-slowdns.service
for attempt in {1..20}; do
  ss -H -lunp 'sport = :53' | grep -q sldns-server && break
  sleep 0.25
done
bash "$script_dir/slowdns-audit.sh" --local
python3 "$script_dir/dnstt-probe.py" --client "$build/dnstt-client" \
  --keys /etc/slowdns --domain "$ns" --resolver "$listen_ip:53" \
  --transport udp --ssh-target 127.0.0.1:22
echo 'Upstream DNSTT SlowDNS configured on UDP 53 to OpenSSH TCP 22.'
echo "Nameserver: $ns"
echo "Public key: $(cat /etc/slowdns/server.pub)"
echo 'DNS requirement: delegate the tunnel nameserver domain with an NS record to a DNS-only hostname whose A record is this VPS IPv4.'
echo 'Server installation checks passed, including encrypted DNSTT to SSH. Client/carrier browsing is not measured.'
