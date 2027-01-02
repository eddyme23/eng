#!/usr/bin/env bash
# Build the production DNSTT engine without replacing the system Go compiler.
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }
case "$(uname -m)" in
  x86_64|amd64) arch=amd64; go_sha=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 ;;
  aarch64|arm64) arch=arm64; go_sha=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92 ;;
  *) echo 'DNSTT requires Linux amd64 or arm64.' >&2; exit 1 ;;
esac
go_root=/opt/frimps-go-1.27.4
build=/var/cache/frimps-dnstt/upstream-20260501
if [[ ! -x "$go_root/bin/go" ]]; then
  temp="$(mktemp -d /opt/frimps-go-download.XXXXXXXX)"
  trap 'rm -rf -- "$temp"' EXIT
  curl -fL --retry 3 --connect-timeout 20 -o "$temp/go.tar.gz" "https://go.dev/dl/go1.27.4.linux-$arch.tar.gz"
  printf '%s  %s\n' "$go_sha" "$temp/go.tar.gz" | sha256sum -c -
  tar -xzf "$temp/go.tar.gz" -C "$temp"
  [[ ! -e "$go_root" ]] || { echo "Incomplete compiler directory: $go_root; inspect before retrying." >&2; exit 1; }
  mv -- "$temp/go" "$go_root"
fi
python3 "$script_dir/dnstt-build.py" --implementation upstream-20260501 \
  --go "$go_root/bin/go" --target "linux-$arch" --output "$build"
