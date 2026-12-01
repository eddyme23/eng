#!/usr/bin/env bash
# Opt-in candidate build. Does not install packages, services or firewall rules.
set -euo pipefail
umask 077
pin=7de506b222c83ae97a19a618e33fe26899af1bd5
pico=d4a865c54929cfeb2a61902a0340b8758ad5492e
[[ $(uname -s) == Linux ]] || { echo 'Build on Linux with Rust, C/C++, CMake, pkg-config and OpenSSL development libraries.' >&2; exit 1; }
for tool in git cargo rustc cmake pkg-config cc python3; do
  command -v "$tool" >/dev/null || { echo "Missing build dependency: $tool" >&2; exit 1; }
done
pkg-config --exists openssl || { echo 'Missing OpenSSL development libraries.' >&2; exit 1; }
cargo --version >/dev/null && rustc --version >/dev/null || {
  echo 'Rust/Cargo toolchain is incomplete. Resolve it before building; do not retry builds on an OOM-constrained VPS.' >&2
  exit 1
}
output="${1:-/var/cache/frimps-slipstream/$pin}"
mkdir -p "$output"
output="$(cd -- "$output" && pwd)"
[[ -z $(find "$output" -mindepth 1 -maxdepth 1 -print -quit) ]] || { echo 'Build directory is not empty; choose a new output directory rather than overwriting it.' >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
git init -q "$work/source"
git -C "$work/source" remote add origin https://github.com/Mygod/slipstream-rust.git
git -C "$work/source" fetch --depth 1 origin "$pin"
git -C "$work/source" checkout --detach FETCH_HEAD
[[ $(git -C "$work/source" rev-parse HEAD) == "$pin" ]]
[[ $(git -C "$work/source" config -f .gitmodules --get submodule.vendor/picoquic.url) == https://github.com/Mygod/slipstream-picoquic ]]
git -C "$work/source" submodule update --init --recursive
[[ $(git -C "$work/source/vendor/picoquic" rev-parse HEAD) == "$pico" ]]
(
  cd -- "$work/source"
  cargo build --locked --release -p slipstream-client -p slipstream-server
)
install -m 700 "$work/source/target/release/slipstream-server" "$output/slipstream-server"
install -m 700 "$work/source/target/release/slipstream-client" "$output/slipstream-client"
install -m 600 "$work/source/LICENSE" "$output/LICENSE"
python3 - "$output" "$pin" "$pico" <<'PY'
import hashlib,json,pathlib,subprocess,sys
out=pathlib.Path(sys.argv[1])
data={'schema':1,'upstream':'https://github.com/Mygod/slipstream-rust','commit':sys.argv[2],
      'picoquicCommit':sys.argv[3],'license':'Apache-2.0',
      'rustc':subprocess.check_output(['rustc','--version'],text=True).strip(),
      'sha256':{name:hashlib.sha256((out/name).read_bytes()).hexdigest()
                for name in ('slipstream-client','slipstream-server')}}
(out/'build.json').write_text(json.dumps(data,indent=2)+'\n')
PY
echo "Candidate built at $output. No service installed or started."
