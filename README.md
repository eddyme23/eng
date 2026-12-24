# Multi Script

Run as root on Debian 12 for the supported fresh-install path. Enter a Cloudflare DNS API token to request a Let's Encrypt certificate, or leave it blank to reuse an existing certificate or generate a self-signed certificate. Clients must explicitly trust a self-signed certificate. Use `FRIMPS_LETSENCRYPT_EMAIL` to override the installer’s default ACME contact without an email prompt.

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
| Xray VLESS / VMess WS and HTTPUpgrade | 443 TLS |
| Xray VLESS XHTTP | 443 TLS |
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
