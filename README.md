# Multi Script

Debian 12 Recommended; run as root. The installer requests a TLS certificate for the primary domain only, using Cloudflare DNS validation.

Installation:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/eddyme23/eng/main/install-frimps.sh)
```

For a downloaded archive, extract it and run:

```bash
chmod +x *.sh
bash ./install-frimps.sh
```

## Protocols and ports

| Service | Public ports / path |
|---|---|
| OpenSSH / Dropbear | TCP22 / TCP143 |
| SSH WebSocket | 80, 8080, 8880, 2082, 2086 |
| SSH SSL and SSH WebSocket TLS | 443 |
| Xray VLESS / VMess WS and HTTPUpgrade | 80 NTLS / 443 TLS |
| Xray VLESS XHTTP | 80 NTLS / 443 TLS |
| Xray Trojan WebSocket | 443 TLS |
| Xray VLESS REALITY + Vision | 443 TCP |
| Xray VLESS / VMess / Trojan gRPC | 443 TLS, HTTP/2 |
| Shadowsocks 2022 | 8388 TCP |
| OpenVPN Websocket | 80, 8080, 8880; path `/openvpn` |
| OpenVPN TLS | 8433; path `/openvpn` |
| OpenVPN | TCP/UDP 1194 |
| UDPx | UDP 1707, use OpenVPN profile & account |
| FastDNS UDP | 5454, use OpenVPN profile & account |
| JTHCP / BHTTP v1 / BHTTP v2 | 90, 8081, 8180 |
| HCR | 8881 NTLS / 8444 TLS |
| DNSTT | UDP 53 |
| VayDNS | UDP 53, DoT 853, use DNSTT account and key |
| Slipstream | UDP 53, Use different NS |
| MasterDNS | UDP 53, Use different NS |
| Hysteria 2 | UDP 443 |
| WireGuard | UDP 4000 |
| ZiVPN | UDP 6000-19999 |
| Hysteria 1 | UDP 20000-50000 |
| UDP Custom |UDP 50001-65535 |
| SocksIP | UDP 1195-1706, 1708-3999 |
| ICMP | ICMP Echo |
| BadVPN | 7300 |

Menu: `menu`

### Read-only abuse audit

Run `python3 ./abuse-audit.py` as root for listeners, HAProxy routes,
supported account identifiers and expiry, Xray outbound rules, and SSH
authentication counts from the existing journal. Use --since to narrow the
journal window. The report contains account names and is for private review.
The audit does not collect raw log messages. It reads available in-memory Xray
usage counters without resetting them.

### Fresh installs, upgrades and backups

- Fresh installation targets Debian 12. Run `bash ./os-preflight.sh` to inspect
  another host's package candidates and runtime before compatibility testing.
- The packaged OpenVPN auth hooks verify existing password hashes with the
  system libcrypt library. This also works on Python versions without the
  Python `crypt` module. Existing VPS hooks are left in place by a source update.
- For menu-only updates, replace the installed menu from the reviewed checkout.
  A full refresh also installs helpers and runs service setup.
- For component updates, follow the protocol document and keep the previous
  working configuration until the component passes its audit and a client test.
- Run `bash ./maintenance-v6.sh backup` to create a private backup. Inspect its
  file list with `tar -tzf` and test restoration on a spare VPS before depending
  on it for disaster recovery. The archive contains credentials and private keys.
