# Protocol port audit

Source audit, 22 December2026. This describes configured defaults; it does not
assert that every service is installed, reachable or enabled on a live VPS.
TCP and UDP ports are separate namespaces. Configurable state is authoritative.

| Protocol | Public endpoint | Backend / ownership |
|---|---|---|
| SSH | TCP22; TCP143 Dropbear | Optional gateway OpenSSH backend loopback2222 |
| SSH payload / WebSocket | TCP80,8080,8880; WS also2082,2086 | HAProxy -> payloadgate3102 / WS3103 |
| SSH TLS / WS TLS | TCP443 | HAProxy -> tlsmux9443 -> existing SSH gateway |
| OpenVPN TCP | TCP1194 | Node gateway1194 -> OpenVPN TCP loopback11940 |
| OpenVPN UDP | UDP1194 | OpenVPN UDP service |
| OpenVPN TLS | TCP8433 | stunnel8433 -> TCPgateway1194 |
| OpenVPN WebSocket | TCP80,8080,8880,443; `/openvpn` | HTTP upgrade bridge loopback10081 ->11940 |
| FastDNS | UDP5454 default; configured state | Relay -> existing OpenVPN UDP1194 |
| UDPx | UDP1707 only | Relay -> existing OpenVPN UDP1194; same key/accounts |
| JTHCP / BHTTPv1 / BHTTPv2 | TCP90,8180,8081 default; `bhttp.env` | Shared frontend -> private19091(v1),19092(v2) |
| HCR | TCP8881 plain /8444 TLS default; per-HCR env | Separate listeners; not DNS transports |
| VLESS / VMess WS, HTTPUpgrade; VLESS XHTTP | TCP80 plain /443 TLS | Xray private13101-13106 |
| VLESS / VMess / Trojan gRPC TLS | TCP443 HTTP/2 | Xray private13108-13110 |
| VLESS REALITY | TCP443 | HAProxy -> private13107 |
| Trojan WS | TCP443 TLS | Xray private13106 |
| Shadowsocks2022 | TCP8388 default; configured state | Listener emitted only with active SS accounts |
| DNSTT / VayDNS UDP | UDP53 | Direct DNSTT or dispatcher -> loopback15353 ->SSH22 |
| VayDNS DoT | VPS UDP53; recursive resolver TCP853 | Same DNSTT domain/key; no VPS DoT listener |
| Slipstream | UDP53, separate delegated zone | Dispatcher -> loopback5300 ->SSH22 |
| MasterDNS | UDP53, separate delegated zone | Dispatcher -> loopback15354 ->SSH22 |
| ICMP + SSH | IPv4 ICMP Echo; no TCP/UDP port | Owned raw ICMP service ->SSH22 |
| ZiVPN | UDP6000-19999 | NAT ->UDP5667 |
| Hysteria1 | UDP20000-50000 | NAT ->UDP36712 |
| Hysteria2 | UDP443 | Direct Hysteria2 listener |
| WireGuard | UDP4000 | Kernel WireGuard socket |
| UDP Custom | UDP50001-65535 | NAT ->UDP36717; SSH account auth |
| SocksIP | UDP1195-1706,1708-3999 with UDPx | Isolated backend169.254.240.2;1707 excluded |
| BadVPN UDP gateway | Loopback TCP7300 | Local helper, not a public protocol ingress |

## Corrections

- UDPx migration now ends with1707 only, including previously dual-port VPSs;
  historical5455 remains only as a bootstrap/rollback input.
- README, SocksIP menu/routing-audit and optional HCR port display corrected.
- OpenVPN health checks now watch each actual owner: TCPbackend11940,
  TCPgateway1194, TLS8433, UDP1194. This avoids checking the backend against
  another service's public socket.
- Slipstream DNS setup accepts the known direct UDP port set with1707 added;
  it still requires the UDP53 reservation. Existing DNS routes/settings unchanged.
- Postflight handles dispatcher-based DNSTT rather than requiring a direct
  public53 listener in the old base unit. It audits UDPx's1707 reservation too.

For a live VPS, use service audits and `ss` after applying updates. Provider
INPUT policy, end-to-end account login, browsing and reboot persistence require
separate live verification. The source audit does not change a running VPS.
