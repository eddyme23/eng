#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
[[ -s ${V6_STATE_DIR:-/etc/frimps-v6}/bhttp.env ]] || exit 0
answer=''
read -r -p 'Enable BHTTP v2 alongside v1 on the same ports? [y/N]: ' answer || answer=''
case "$answer" in
 y|Y|yes|YES|Yes)
  if bash "$script_dir/bhttp2-manage.sh" install; then echo 'BHTTP v1/v2 shared ports enabled.'
  else echo 'Optional BHTTP v2 setup did not complete. Check the reported rollback/backup before retrying.' >&2; fi ;;
 *) echo 'BHTTP v2 skipped; existing BHTTP v1 retained.' ;;
esac
