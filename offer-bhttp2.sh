#!/usr/bin/env bash
# Compatibility entry point: BHTTP v2 is now a required default setup step.
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
[[ -s ${V6_STATE_DIR:-/etc/frimps-v6}/bhttp.env ]] || { echo 'Install BHTTP v1 before enabling the shared v1/v2 frontend.' >&2; exit 1; }
bash "$script_dir/bhttp2-manage.sh" install
bash "$script_dir/bhttp2-manage.sh" audit
echo 'BHTTP v1/v2 shared ports are active and enabled for boot.'
