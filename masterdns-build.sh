#!/usr/bin/env bash
# Explicit source build on a development host, not part of VPS installation.
set -euo pipefail
umask 077
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
out="${1:?Usage: masterdns-build.sh OUTPUT_DIRECTORY (requires Go >= 1.25)}"
mkdir -p "$out"
out="$(cd -- "$out" && pwd)"
temporary="$(mktemp -d)"
trap 'rm -rf -- "$temporary"' EXIT
git -C "$temporary" init -q
git -C "$temporary" remote add origin https://github.com/masterking32/MasterDnsVPN.git
pin=7198b45b86c7def2e226e41bcca3eca8ca2ea502
git -C "$temporary" fetch --depth 1 origin "$pin"
git -C "$temporary" checkout --detach FETCH_HEAD
[[ $(git -C "$temporary" rev-parse HEAD) == "$pin" ]]
cd "$temporary"
go mod download
go mod verify
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$out/masterdns-server" ./cmd/server
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$out/masterdns-client" ./cmd/client
cp LICENSE "$out/LICENSE.txt"
# Preserve the actual linked dependencies' notices, including compression notices.
: > "$out/THIRD_PARTY_NOTICES.txt"
while IFS= read -r directory; do
  for notice in "$directory/LICENSE" "$directory/COPYING"; do
    if [[ -f $notice ]]; then
      printf '\n%s\n' "${directory##*/}" >> "$out/THIRD_PARTY_NOTICES.txt"
      cat "$notice" >> "$out/THIRD_PARTY_NOTICES.txt"
    fi
  done
done < <(go list -m -f '{{if not .Main}}{{.Dir}}{{end}}' all)
cd "$script_dir/dnsdispatch"
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$out/frimps-dns-dispatch" .
printf 'MasterDnsVPN MIT %s\n%s\nCGO_ENABLED=0 GOOS=linux GOARCH=amd64; production upstream unchanged\nDispatcher source: ENG dnsdispatch\n' "$pin" "$(go version)" > "$out/BUILD.txt"
python3 - "$out" "$pin" <<'PY'
import hashlib,json,sys,zipfile
from pathlib import Path
folder=Path(sys.argv[1])
files=['masterdns-server','masterdns-client','frimps-dns-dispatch','LICENSE.txt','THIRD_PARTY_NOTICES.txt','BUILD.txt']
archive=folder/'linux-amd64.zip'
with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
    for name in files:z.write(folder/name,name)
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
(folder/'pin.json').write_text(json.dumps({'commit':sys.argv[2],'archiveSHA256':sha(archive),'files':{n:sha(folder/n) for n in files}},indent=2)+'\n')
PY
echo "Built $out/linux-amd64.zip and pin.json; review before copying into masterdns-prebuilt. No service changed."
