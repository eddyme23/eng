#!/usr/bin/env bash
# Sourced by the fresh installer. Skipping a transport never stops/removes one.
detected_vps_ipv4() {
  local address
  address="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src") {print $(i+1); exit}}')" || address=''
  if [[ -z $address ]]; then
    address="$(ip -4 -o addr show scope global 2>/dev/null | awk 'NR==1 {split($4,a,"/"); print a[1]}')" || address=''
  fi
  [[ -n $address ]] || { echo 'Cannot detect this VPS IPv4; check its local network configuration.' >&2; return 1; }
  printf '%s' "$address"
}

icmp_setup_address() {
  local state="$1"
  if [[ -s "$state/icmp.json" ]]; then
    # Never silently change the address of an existing ICMP installation.
    python3 -c 'import ipaddress,json,sys; print(ipaddress.IPv4Address(json.load(open(sys.argv[1]))["listen"]))' "$state/icmp.json"
  else
    detected_vps_ipv4
  fi
}

fresh_transport_choice() {
  local label="$1" default="$2" answer
  while true; do
    read -r -p "$label [$([[ $default == 1 ]] && printf 'Y/n' || printf 'y/N')]: " answer || return 1
    case "${answer,,}" in
      '') printf '%s' "$default"; return ;;
      y|yes) printf '1'; return ;;
      n|no) printf '0'; return ;;
      *) echo 'Please answer yes or no.' >&2 ;;
    esac
  done
}

fresh_transport_choices() {
  install_slipstream="$(fresh_transport_choice 'Enable Slipstream' "${V6_INSTALL_SLIPSTREAM:-1}")" || return
  install_masterdns="$(fresh_transport_choice 'Enable MasterDNS' "${V6_INSTALL_MASTERDNS:-0}")" || return
  if [[ $install_masterdns == 1 && $install_slipstream == 0 ]]; then
    echo 'MasterDNS currently requires the shared DNSTT/Slipstream dispatcher.' >&2
    if [[ $(fresh_transport_choice 'Enable Slipstream too, to support MasterDNS' 0) == 1 ]]; then
      install_slipstream=1
    else
      install_masterdns=0
      echo 'MasterDNS skipped. DNSTT/VayDNS remain enabled.' >&2
    fi
  fi
  install_icmp="$(fresh_transport_choice 'Enable ICMP + SSH' "${V6_INSTALL_ICMP:-0}")" || return
}

fresh_transport_apply() {
  if [[ $install_slipstream == 1 ]]; then
    bash "$script_dir/offer-slipstream.sh" "$domain" "$slowdns_ns" "$slipstream_ns" || return
  else
    echo 'Slipstream skipped; existing services and identities are retained.'
  fi
  if [[ $install_masterdns == 1 ]]; then
    bash "$script_dir/masterdns-manage.sh" install --domain "$masterdns_ns" || return
  else
    echo 'MasterDNS skipped; existing services and identities are retained.'
  fi
  if [[ $install_icmp == 1 ]]; then
    bash "$script_dir/icmp-manage.sh" install --listen "$icmp_ip" || return
  else
    echo 'ICMP skipped; existing services and identities are retained.'
  fi
}

fresh_transport_units() {
  if [[ $install_slipstream == 1 ]]; then printf '%s\n' frimps-slipstream frimps-dns-dispatch; fi
  if [[ $install_masterdns == 1 ]]; then printf '%s\n' frimps-masterdns; fi
  if [[ $install_icmp == 1 ]]; then printf '%s\n' frimps-icmp; fi
  return 0
}
