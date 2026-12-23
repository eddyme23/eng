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

Menu: `menu`.

Fresh OpenVPN TCP/UDP configurations allow simultaneous devices using the same
valid account (`duplicate-cn`). Password and expiry authentication still apply.
A Git pull alone does not change existing live OpenVPN configurations.

Fresh installations enable both OpenVPN password and unique certificate accounts
on the existing backends. Both support multiple concurrent devices. OpenVPN menu
11 manages certificate creation, renewal, revocation and private Gen export.
See [OpenVPN certificate accounts](OPENVPN-CERTIFICATES.md). Existing live VPSs
require explicit enablement; a Git pull alone does not change authentication.
