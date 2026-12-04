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
| BHTTP v1 / BHTTP v2 | 90, 8081, 8180 |
| HCR | 8881 NTLS / 8444 TLS |
| DNSTT | UDP 53 |
| VayDNS-compatible client | UDP/DoT to recursive resolver; authoritative server stays UDP 53 (same DNSTT domain/key) |
| Slipstream | UDP 53, Use different NS |
| Hysteria 2 | UDP 443 |
| WireGuard | UDP 4000 |
| ZiVPN | UDP 6000-19999 |
| Hysteria 1 | UDP 20000-50000 |
| UDP Custom |UDP 50001-65535 |
| SocksIP | UDP 1195-3999 |
| BadVPN | 7300 |

Menu: `frimps-v6-menu` or `menu`.

## Default transport activation

Fresh installs enable BHTTP v1/v2 on the shared ports and Slipstream alongside
SlowDNS. Enter a separate Slipstream tunnel domain during setup, then delegate
it with an NS record pointing to this VPS DNS-only hostname. Neither transport
has an opt-in prompt. Installation fails clearly if their setup/audit fails.
The standalone web panel remains optional.

Existing VPS, after updating the files:

```bash
cd /root/eng
bash ./refresh-menu-v6.sh
bash ./activate-default-transports.sh
```

The activation reuses an existing Slipstream domain/identity; otherwise it asks
for a separate tunnel domain. To supply it without a prompt, pass it explicitly:

```bash
bash ./activate-default-transports.sh slip-ch.vpnguruz.store
```

It retains BHTTP v1, uses the transactional v2 frontend and DNS dispatcher
installers, and checks active/enabled boot state. It does not recreate SSH
accounts or DNS keys. First activation can disconnect existing BHTTP/DNS sessions;
reconnect clients. Already configured transports are audited without replacing
identities. NS delegation/provider-firewall reachability and browsing still
require a client test; an active unit is not evidence of internet access.

## Start and stop services

Menu09 (Service Controls) now includes09 Start,10 Stop and11 Status. Select
Hysteria1, Slipstream, ZiVPN, UDP Custom, BHTTPv1, BHTTPv2, or combined BHTTPv1/v2.
BHTTP individual choices control their backend; combined controls include the
shared frontend. Slipstream-only Stop leaves SlowDNS and its DNS frontend up.
Stopping disconnects that protocol; accounts, keys and configurations remain.

Operator Stop persists across reboot, health checks and menu refresh. ENG writes
only its own stop marker and95-eng-operator-stop.conf condition drop-in; systemd
will not dependency-start that backend while the marker exists. Use Start here
to remove that condition and resume normal boot/health handling. Restart alone
is not Start. The web panel's settings/account operations are unchanged.

```bash
python3 /root/eng/service-control.py stop slipstream
python3 /root/eng/service-control.py start slipstream
python3 /root/eng/service-control.py status bhttp
```
