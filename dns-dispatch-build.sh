#!/usr/bin/env bash
set -euo pipefail
umask 077
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
[[ $(uname -s) == Linux ]] || { echo 'Build this dispatcher on the target Linux architecture.' >&2; exit 1; }
out="${1:-/var/cache/frimps-dns-dispatch}"
mkdir -p "$out"
out="$(cd -- "$out" && pwd)"
cd "$script_dir/dnsdispatch"
go test ./...
CGO_ENABLED=0 go build -trimpath -o "$out/frimps-dns-dispatch" .
sha256sum "$out/frimps-dns-dispatch" > "$out/frimps-dns-dispatch.sha256"
echo "Built $out/frimps-dns-dispatch; no listener changed."
