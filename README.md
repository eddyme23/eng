# Multi Script

Run as root on Debian 13, which is recommended. Enter a Cloudflare DNS API token to request a Let's Encrypt certificate or leave it blank to generate a self-signed certificate.

## Supported operating systems

| Operating system | Fresh installation |
|---|---|
| **Debian 13** | **Recommended** |
| Debian 12 | Supported |
| Ubuntu 26.04 LTS | Supported |
| Ubuntu 24.04 LTS | Supported |
| Ubuntu 22.04 LTS | Supported |
| Ubuntu 25.10 | Supported |
| Ubuntu 25.04 | Supported |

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
| OpenVPN Websocket | 80, 8080, 8880; path `/openvpn` |
| OpenVPN TLS | 443, 8433 TCP WebSocket TLS use path `/openvpn` |
| OpenVPN | TCP/UDP 1194 |
| UDPx | UDP 1707, use OpenVPN profile & account |
| FastDNS UDP | 5454, use OpenVPN profile & account |
| JTHCP / BHTTP v1 / BHTTP v2 | 90, 8081, 8180 |
| HCR | 8881 NTLS / 8444 TLS |
| DNSTT | UDP 53 |
| VayDNS | VPS UDP53; recursive DoT TCP853 / DoH HTTPS443; use DNSTT account and key |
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
