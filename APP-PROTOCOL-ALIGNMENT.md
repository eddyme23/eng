# App and server protocol alignment

Source audit: 2026-12-04. Compared ENG with the current Desktop TG, GT, GV, VC
app sources and their four Gens. This is a source/configuration comparison;
it does not establish that every protocol works on every deployed VPS/carrier.

| Family | ENG endpoint | Current app/Gen contract |
|---|---|---|
| SSH / payload / HTTP proxy | OpenSSH22; payload gateway80/8080/8880 | SSHHost, Username, Password; optional SSHAccountBundle |
| SSH WebSocket | 80/8080/8880/2082/2086 | WebServer/WSPort/WebUser/WebPass; Upgrade payload |
| SSH TLS / WS TLS | 443 | Existing TLS/payload gateway; server name and selected SSH host policy |
| CloudFront / GCP tweaks | Reach configured gateway through external frontend | Client routing/template choices, not additional ENG daemons; external frontend configuration still required |
| SlowDNS/DNSTT | Authoritative UDP53 -> local OpenSSH22 | NameServer/PublicKey and SSH account; DNSHost chooses carrier resolver |
| VayDNS-compatible DNS client | Same DNSTT domain/key and authoritative UDP53 | Client UDP/DoT; no independent VayDNS server or DoH endpoint required |
| Slipstream | UDP53 dispatcher with separate delegated domain | SlipstreamProfile domain/serverCertificatePEM/user/password; resolver + recursive/authoritative mode; runtime92 |
| Hysteria1 | Public UDP20000-50000 ->36712 | UDPDetails server#obfs#auth; hy1 engine, password authentication |
| ZiVPN | Public UDP6000-19999 ->5667 | Same broad UDP family with explicit UdpEngine=zivpn; distinct password/backend |
| Hysteria2 | UDP443 | Dedicated Hysteria2 URI/profile; user:password and configured obfuscation |
| WireGuard | UDP4000 | Dedicated WireGuard profile; key authentication |
| OpenVPN | TCP/UDP1194; TLS8433; WS80/8080/8880/443 path /openvpn | TG/GT/GV OpenVPN family. VC does not advertise OpenVPN in its current Gen catalog |
| BHTTP | 90/8180/8081 | BhttpHost/BhttpPort/BhttpUsername/BhttpPassword; BhttpVersion1 or2; v2 requires the shared frontend (enabled by default on fresh install) |
| HCR | NTLS8881 / TLS8444 | HcrProfile / configured TLS variant; existing OpenSSH account policy |
| UDP Custom | Public UDP50001-65535 ->36717 | UdpCustomProfile; password or private generated UDP credential from SSH account bundle; not X509 authentication |
| Xray VLESS/VMess | WS and HTTPUpgrade80 NTLS/443 TLS; VLESS XHTTP80/443; gRPC443 TLS | URI/profile engine supports matching transports; gRPC authority/serviceName and TLS SNI come from export |
| Xray Trojan | WS443TLS / gRPC443TLS | Trojan URI/profile; no NTLS Trojan export |
| VLESS REALITY/Vision | TCP443 | Direct reachable VPS address; exported public key/short ID/serverName; not ordinary Cloudflare proxy |
| Shadowsocks2022 | TCP8388 | 2022-blake3-aes-128-gcm URI; no Shadowsocks TLS listener added |
| SocksIP / BadVPN | UDP1195-3999 / helper7300 | Server-side compatibility services; no corresponding dedicated family in these four current Gen catalogs |

## Mode IDs are app-specific

TG/GT/GV use HCR12 and UDP Custom13. VC uses CloudFront12, GCP13,
HCR16 and UDP Custom17. Each checked app matches its own Gen; do not normalize
VC IDs to the other apps. Slipstream is serialized15/runtime92; HCR runtime90
and UDP Custom runtime91 are consistent. Custom setup and generated profiles
must continue through their existing per-app mapping, not a universal ID table.

The four apps share the checked SlowDnsTransport source and Hysteria1 password
range validator. All eight sources contain Slipstream and SSH account policy
helpers. All four apps contain BHTTPv2 bridges, but their source hashes differ;
this audit does not claim byte-identical retry implementations. No removed HY1
certificate bundle/native-loader markers remain in the scanned Java/Kotlin
source trees. Native binaries/APKs were not rebuilt or live-tested in this audit.

## Cleanup decisions

Removed the superseded unpublished bhttp2lab prototype from ENG; production
bhttp2, bhttpmux, pinned binary, tests and installers remain. Historical lab
material is archived outside the repository in the audit workspace.

Removed HY1 certificate engine, menus, build inputs and feature tests. The
retire-hy1-certificate.py migration remains intentionally: menu refresh retires
previously uploaded installations with ownership checks and a private backup.
SSH certificate accounts and ordinary HY1 password/obfs are separate and retained.

The old remove-vaydns.sh command is a non-mutating compatibility stub. Its old
implementation could remove the dispatcher now used by Slipstream. Invoking it
now explains its retirement and fails without changing services or files.

Retained manual entry points apply-aio-ssh-fixes.sh, apply-socksip-fixes.sh,
install-test-vps.sh, rollback-test-vps.sh, ssh-compare-audit.sh and
udp-routing-audit.sh. A lack of another script calling a manual diagnostic,
rollback or migration command does not establish dead code. Fresh-install
cutover and stage/rollback helpers still have active callers.

No managed UDP ranges, existing account stores, SSH authentication, SlowDNS
domain/key/MTU/backend or production protocol wire format changed in this cleanup.

Fresh-install policy update: BHTTPv2 and Slipstream are required defaults; the installer asks for the separate Slipstream domain. Existing deployments use activate-default-transports.sh explicitly. Neither change establishes app browsing until tested.
