#!/usr/bin/env bash
# Refresh the interactive Frimps menu, companion scripts, and static helpers.
# It does not render or restart configurations. It does ensure installed
# Frimps services are enabled for future boots and starts only inactive ones.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# Retire only the removed ENG certificate experiment, including uploaded sources.
python3 "$script_dir/retire-hy1-certificate.py" --checkout "$script_dir"
runtime_dir=/usr/local/lib/frimps-v6
helper_dir=/usr/local/libexec
install -d -m 755 "$runtime_dir"
for source_file in "$script_dir"/*.sh "$script_dir"/*.py; do
  destination="$runtime_dir/${source_file##*/}"
  if [[ ! "$source_file" -ef "$destination" ]]; then install -m 755 "$source_file" "$destination"; fi
done
# The SlowDNS builder validates these pinned inputs relative to its own path.
# Keep the installed menu's installer usable without the original checkout.
install -d -m 755 "$runtime_dir/dnstt-source"
install -m 644 "$script_dir/dnstt-source/pin.json" "$runtime_dir/dnstt-source/pin.json"
install -m 644 "$script_dir/dnstt-source/upstream-20260501.tar.gz" "$runtime_dir/dnstt-source/upstream-20260501.tar.gz"
# Optional dispatcher sources are only built by its explicit opt-in command.
if [[ -d "$script_dir/dnsdispatch" ]]; then
  install -d -m 755 "$runtime_dir/dnsdispatch"
  for file in "$script_dir"/dnsdispatch/*.go "$script_dir"/dnsdispatch/go.mod; do
    if [[ ! "$file" -ef "$runtime_dir/dnsdispatch/${file##*/}" ]]; then install -m 644 "$file" "$runtime_dir/dnsdispatch/${file##*/}"; fi
  done
fi
# Verified prebuilt inputs let optional Slipstream setup run without compiling
# Rust/C on a small live VPS, including from the installed runtime directory.
if [[ -d "$script_dir/slipstream-prebuilt" ]]; then
  install -d -m 755 "$runtime_dir/slipstream-prebuilt"
  for file in "$script_dir"/slipstream-prebuilt/pin.json "$script_dir"/slipstream-prebuilt/linux-amd64.zip; do
    if [[ ! "$file" -ef "$runtime_dir/slipstream-prebuilt/${file##*/}" ]]; then install -m 644 "$file" "$runtime_dir/slipstream-prebuilt/${file##*/}"; fi
  done
fi
if [[ -d "$script_dir/bhttp2" ]]; then
  install -d -m 755 "$runtime_dir/bhttp2"
  for file in "$script_dir"/bhttp2/server.py "$script_dir"/bhttp2/probe.py "$script_dir"/bhttp2/pin.json "$script_dir"/bhttp2/bhttp-mux-linux-amd64; do
    file_mode=644
    [[ ${file##*/} != bhttp-mux-linux-amd64 ]] || file_mode=755
    if [[ ! "$file" -ef "$runtime_dir/bhttp2/${file##*/}" ]]; then install -m "$file_mode" "$file" "$runtime_dir/bhttp2/${file##*/}"; fi
  done
fi
# MasterDNS setup remains explicit; copy only verified build inputs, no activation.
if [[ -d "$script_dir/masterdns-prebuilt" ]]; then
  install -d -m 755 "$runtime_dir/masterdns-prebuilt"
  for file in "$script_dir"/masterdns-prebuilt/pin.json "$script_dir"/masterdns-prebuilt/linux-amd64.zip; do
    if [[ ! "$file" -ef "$runtime_dir/masterdns-prebuilt/${file##*/}" ]]; then install -m 644 "$file" "$runtime_dir/masterdns-prebuilt/${file##*/}"; fi
  done
fi
# Some systemd units execute immutable helper copies from /usr/local/libexec.
# Keep the helpers that are direct script copies in sync during a live refresh;
# otherwise a refreshed menu can still apply obsolete routing or render logic.
install -d -m 755 "$helper_dir"
if [[ -f /etc/systemd/system/frimps-udp-custom.service || -f /etc/systemd/system/frimps-firewall-migration.service ]]; then
  bash "$script_dir/install-firewall-guard.sh"
fi
if [[ -f /etc/systemd/system/frimps-socksip-network.service ]]; then
  install -m 700 "$script_dir/socksip-network.sh" "$helper_dir/frimps-socksip-network"
fi
install -m 700 "$script_dir/udp-routing.sh" "$helper_dir/frimps-v6-udp-routing"
install -m 700 "$script_dir/hysteria1-render.sh" "$helper_dir/frimps-v6-hysteria1-render"
install -m 700 "$script_dir/hysteria2-render.sh" "$helper_dir/frimps-v6-hysteria2-render"
install -m 700 "$script_dir/wireguard-accounts.sh" "$helper_dir/frimps-v6-wireguard-accounts"
if [[ -f /etc/systemd/system/frimps-v6-wireguard-nat.service ]]; then
  install -m 700 "$script_dir/wireguard-nat.sh" "$helper_dir/frimps-v6-wireguard-nat"
fi
if [[ -f /etc/wireguard/wg0.conf ]]; then
  "$helper_dir/frimps-v6-wireguard-accounts" migrate-dns
fi
ln -sfn "$runtime_dir/menu-v6.sh" /usr/local/bin/frimps-v6-menu
ln -sfn "$runtime_dir/menu-v6.sh" /usr/local/bin/menu
bash "$runtime_dir/apply-service-hardening.sh"
bash "$runtime_dir/install-maintenance-timer.sh"
bash "$runtime_dir/install-health-monitor.sh"
bash "$runtime_dir/enable-frimps-services.sh"
if [[ -f /etc/systemd/system/frimps-firewall-migration.service ]]; then
  systemctl restart frimps-firewall-migration.service
fi
if [[ -f /etc/systemd/system/frimps-hcr.service ]]; then bash "$script_dir/retire-hcr-trial.sh"; fi

echo 'Frimps menu refreshed and installed services are boot-persistent.'
