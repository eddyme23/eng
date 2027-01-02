# Multi Script

Run as root on Debian 13. Enter a Cloudflare DNS API token to request a Let's Encrypt certificate or leave it blank to generate a self-signed certificate.

## Supported OS

| **Operating System** | **Status** |
|---|---|
| Debian 13 | Recommended |
| Debian 12 | Supported |
| Ubuntu 26.04 LTS | Supported |
| Ubuntu 25.10 | Supported |
| Ubuntu 25.04 | Supported |
| Ubuntu 24.04 LTS | Supported |
| Ubuntu 22.04 LTS | Supported |

## Server architecture

The full installer supports AMD64 (x86-64). Standalone DNSTT and FastDNS now also select verified ARM64 binaries on ARM64 Linux. A complete ARM64 installation still requires compatible versions of the remaining engines, including SocksIP, HCR, UDP Custom/BadVPN and the bundled DNS dispatcher transports.

## Installation

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/eddyme23/eng/main/install-frimps.sh)
```

## Supported Protocols and Ports

| Service | Public Ports / Path |
|---|---|
| OpenSSH / Dropbear | 22 / 143 |
| SSH SSL Direct | 443 |
| SSH WebSocket NTTLS | 80, 8080, 8880, 2082, 2086 |
| SSH WebSocket TLS | 443 |
| OpenVPN | TCP/UDP 1194 |
| OpenVPN SSL Direct | 443, 8433 |
| OpenVPN Websocket NTLS | 80, 8080, 8880; use path `/openvpn` |
| OpenVPN Websocket TLS | 443; use path `/openvpn` |
| UDPx | UDP 1707; use OpenVPN profile & account |
| FastDNS UDP | 5454; use OpenVPN profile & account |
| JTHCP / BHTTP v1 / BHTTP v2 | 90, 8081, 8180 |
| HCR | 8881 NTLS / 8444 TLS |
| DNSTT | UDP 53 |
| VayDNS | UDP53; DoT 853; DoH 443; use DNSTT account and key |
| Slipstream | UDP 53, Use different NS |
| MasterDNS | UDP 53, Use different NS |
| Hysteria 2 | UDP 443 |
| WireGuard | UDP 4000 |
| ZiVPN | UDP 6000-19999 |
| Hysteria 1 | UDP 20000-50000 |
| UDP Custom |UDP 50001-65535 |
| SocksIP | UDP 1195-1706, 1708-3999 |
| ICMP | Echo |
| BadVPN | 7300 |

Menu: `menu`

Change an installed server hostname, TLS certificate or delegated tunnel nameserver through [Domain and Nameserver Management](DOMAIN-MIGRATION.md).
