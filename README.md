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
| OpenSSH | 22 |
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
| Fast DNS UDP | 5454, uses OpenVPN profile & account |
| BHTTP v1 / BHTTP v2 | 90, 8081, 8180 |
| HCR | 8881 NTLS / 8444 TLS |
| DNSTT | UDP 53 |
| VayDNS | UDP/DoT via the same DNSTT domain/key |
| Slipstream | UDP 53, Use different NS |
| Hysteria 2 | UDP 443 |
| WireGuard | UDP 4000 |
| ZiVPN | UDP 6000-19999 |
| Hysteria 1 | UDP 20000-50000 |
| UDP Custom |UDP 50001-65535 |
| SocksIP | UDP 1195-3999 |
| BadVPN | 7300 |

Menu: `frimps-v6-menu` or `menu`.

MasterDNS + existing SSH: [setup, private Gen export and rollback](MASTERDNS.md). Explicit setup adds one dedicated zone to the existing DNSTT/Slipstream dispatcher; VayDNS stays UDP/DoT only.

Fresh setup offers enable/skip prompts for Slipstream, MasterDNS and ICMP.
DNSTT/VayDNS UDP/DoT remain core services. MasterDNS needs the Slipstream
dispatcher and asks before enabling that dependency; skipped services are not
required for installation to succeed.

Skipped transports can be set up later through main menu **15: Optional protocol
setup**. It offers Slipstream, MasterDNS and ICMP setup plus Gen details. Existing
main-menu numbers are preserved, including MasterDNS details at 14. Use Service
Controls for already installed services that were stopped.

SSH password and certificate account summaries include configured MasterDNS and
ICMP Gen details. MasterDNS output includes its secret transport key; keep the
account output private. Unconfigured or invalid transports are not advertised
with usable credentials.

Experimental ICMP + existing SSH: [local EIC1 testing and explicit service setup](ICMP.md). No automatic activation, DNS routing or firewall changes.
