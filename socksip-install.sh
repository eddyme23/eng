#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
[[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
case "$(uname -m)" in x86_64|amd64) ;; *) echo 'SocksIP upstream binary requires Linux x86_64' >&2; exit 1 ;; esac
apt-get update
apt-get install -y curl iproute2 nftables ca-certificates
install -d -m 700 /etc/frimps-socksip
binary=/etc/frimps-socksip/udpServer
digest=b5d5df81ebfcc331ac523fdaebd18d56b1bb52e40a4ff9f3dbe878cc3c451563
if ! printf '%s  %s\n' "$digest" "$binary" | sha256sum -c --status; then
  download="$(mktemp /etc/frimps-socksip/.udpServer.XXXXXX)"
  trap 'rm -f "$download"' EXIT
  if ! curl -fL --retry 3 -o "$download" 'https://bitbucket.org/iopmx/udprequestserver/downloads/udpServer'; then
    # The publisher's UDP Request image contains the same pinned binary.
    # Fetch only the pinned layer and read one file without running the image.
    echo 'Trying the publisher’s pinned UDP Request image layer.'
    layer="$(mktemp /etc/frimps-socksip/.layer.XXXXXX)"
    trap 'rm -f -- "$download" "$layer"' EXIT
    layer_digest=b4ff4f3849b3ee3b2c255c325591ec42c049648e28a5413742e2893d72e8ba10
    token="$(curl -fsSL 'https://auth.docker.io/token?service=registry.docker.io&scope=repository:newtoolsworks/udpr:pull' | jq -er '.token')"
    curl -fsSL --retry 3 -H "Authorization: Bearer $token" \
      -o "$layer" "https://registry-1.docker.io/v2/newtoolsworks/udpr/blobs/sha256:$layer_digest"
    printf '%s  %s\n' "$layer_digest" "$layer" | sha256sum -c -
    tar -xOzf "$layer" root/udpServer > "$download"
  fi
  printf '%s  %s\n' "$digest" "$download" | sha256sum -c -
  install -m 700 "$download" "$binary"
fi
install -m 700 "$script_dir/socksip-network.sh" /usr/local/libexec/frimps-socksip-network
cat >/etc/systemd/system/frimps-socksip-network.service <<'EOF'
[Unit]
Description=Frimps isolated SocksIP UDP network
After=network-online.target
Wants=network-online.target
Before=frimps-socksip.service
[Service]
Type=oneshot
ExecStart=/usr/local/libexec/frimps-socksip-network apply
ExecStop=/usr/local/libexec/frimps-socksip-network remove
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
cat >/etc/systemd/system/frimps-socksip.service <<'EOF'
[Unit]
Description=Frimps SocksIP UDP server (public UDP 1195-3999)
After=network-online.target frimps-socksip-network.service frimps-v6-udp-routing.service
Requires=frimps-socksip-network.service frimps-v6-udp-routing.service
[Service]
WorkingDirectory=/etc/frimps-socksip
ExecStart=/usr/sbin/ip netns exec frimps-socksip /etc/frimps-socksip/udpServer -ip=169.254.240.2 -net=sipns0 -mode=system
Restart=on-failure
RestartSec=2
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
echo 'SocksIP configured for public IPv4 UDP 1195-3999; uses existing managed SSH usernames/passwords and expiry dates.'
echo 'Enable with: systemctl enable --now frimps-socksip-network frimps-socksip'
