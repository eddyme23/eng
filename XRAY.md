# Xray in ENG

ENG runs its own pinned Xray-core v26.12.22 binary and `frimps-xray.service`.
It does not replace a separately installed `xray` service. HTTP and REALITY
listeners bind to loopback; the existing ENG gateway owns ports 80/443.
Native Shadowsocks uses its own public TCP listener after an account is created.

| Protocol | Transport | Public listener | Path |
|---|---|---|---|
| VLESS | WebSocket | 443 TLS | `/vless-ws` |
| VLESS | HTTPUpgrade | 443 TLS | `/vless-upgrade` |
| VLESS | XHTTP | 443 TLS | `/vless-xhttp` |
| VMess | WebSocket | 443 TLS | `/vmess-ws` |
| VMess | HTTPUpgrade | 443 TLS | `/vmess-upgrade` |
| Trojan | WebSocket | 443 TLS | `/trojan-ws` |
| VLESS | TCP + REALITY + Vision | 443 REALITY | no HTTP path |
| VLESS | gRPC | 443 TLS | service `vless-grpc` |
| VMess | gRPC | 443 TLS | service `vmess-grpc` |
| Trojan | gRPC | 443 TLS | service `trojan-grpc` |
| Shadowsocks 2022 | native TCP | 8388 native encrypted TCP | no HTTP path |

gRPC uses HTTP/2, ALPN `h2` and nginx `grpc_pass`. Its service-name prefixes
are separate from existing WebSocket/XHTTP/OpenVPN paths. No gRPC NTLS links
are exported. XHTTP remains the preferred newer HTTP transport; gRPC is an
additional compatibility option.

gRPC TLS exports use the TLS hostname as authority as well as SNI. VLESS and
Trojan links carry `authority=DOMAIN`; VMess JSON uses its standard `host` field,
which compatible clients map to gRPC authority. Re-export and re-import older
profiles to populate an authority that was previously missing.

Shadowsocks uses `2022-blake3-aes-128-gcm`, a persistent server key and a separate
random key per account. Its `ss://` link includes both keys in the standard
`ServerKey:UserKey` password format. TCP 8388 must be allowed in provider/host
firewalls and use a DNS-only/direct hostname. It cannot use Cloudflare's ordinary
HTTP proxy. No native UDP listener or UDP firewall range is added. With no active
Shadowsocks accounts, the listener is omitted to prevent single-user server-key
fallback after the last account expires or is deleted.

Xray HTTP paths require TLS on port 443. The shared plain HTTP gateway rejects
Xray paths, including requests with forwarded TLS headers. REALITY and native
Shadowsocks exports remain available. Apply the Xray installer so both gateway
binaries are updated together. This briefly interrupts shared gateway sessions.
Transport availability is not a guarantee of carrier/CDN compatibility or
permission to carry traffic under a provider's terms.

## Existing VPS update

Run from the updated ENG checkout after backing up managed state:

```bash
cd /root/eng &&
git pull --ff-only origin main &&
bash ./xray-install.sh &&
bash ./refresh-menu-v6.sh &&
bash ./xray-audit.sh
```

These commands stop if installation fails. After a successful Xray audit, run
`bash ./protocol-health-v6.sh --live` to check the other protocols too. A menu
refresh alone does not install an absent Xray service.

The installer requires ENG's existing Go, Python, curl, jq, unzip, HAProxy and
nginx prerequisites. It verifies the pinned release archive SHA256 before
installing. Existing connections through the payload gateway or TLS multiplexer
disconnect when those services restart. Xray itself starts with **no accounts**;
there is no default/test user or password.

Fresh `install-frimps.sh` installations perform the same installation and
require Xray and its expiry timer to be active and enabled at completion.

For separate direct Shadowsocks and REALITY hostnames on first installation:

```bash
bash ./xray-install.sh --domain direct.example.com --reality-domain reality.example.com
```

Create DNS-only A records (and AAAA only if this VPS has working IPv6) for these
names pointing to this VPS. The default direct hostname is ENG's existing primary
domain, and fresh installations use that existing direct hostname as the REALITY
address too. A separate REALITY subdomain is optional and needs its own DNS-only
record; installation does not create it. TLS links
use ENG's existing primary domain and certificate.
Use DNS-only for the TLS hostname too when you want direct TLS connections.
The installer does not create or change DNS records or Cloudflare settings.
Repeated installation preserves settings, REALITY keys, short ID and accounts.
An explicit `--reality-domain` on reinstall updates only the exported connection
address. To change that address without reinstalling or restarting services:

```bash
bash ./xray-accounts.sh reality-address --reality-domain fr.vpnguruz.store
```

Re-export the VLESS link afterward. Old automatically prefixed
`reality.YOUR_DOMAIN` addresses are normalized to the existing direct domain on
export and saved on reinstall. This also applies to panel and combined-account
exports, without restarting services. Other custom REALITY addresses are kept.
In a client, edit the connection address while preserving the
exported SNI, public key, short ID and Vision flow. A different address does not
require changing those authentication settings.

REALITY's address and SNI are different: the address is your DNS-only hostname;
new installations default to SNI `google.com` and target `google.com:443`.
Existing installations keep their saved SNI and target. HAProxy selects REALITY using
that target SNI, **not** your DNS alias, because the alias is not sent in the TLS
ClientHello. Other SNI values retain the existing TLS multiplexer route.

## Accounts and Gen

For one managed account covering every Xray protocol, open main menu **7**,
then **7 — Combined Xray accounts**, then **1 — Create**. Enter one account name
and validity. ENG creates separate VLESS/VMess UUIDs, a Trojan password and a
Shadowsocks key together, with the same expiry, and prints all 16 connection
links in labeled sections. The individual protocol options remain available.

The combined menu provides create, renew, delete, list and export. Renewal
preserves all credentials and updates every member's expiry together. Deletion
removes the group's four protocol records. Individual protocol menus can export
their links, but renewal/deletion of a combined member must use the combined
menu to keep the account consistent. Creation refuses a name already used by
any Xray account; it never adopts or overwrites existing individual accounts.
Use a new name if you want to preserve an existing account with that name.
SSH accounts and their names are separate from this Xray account store.

```bash
bash ./xray-accounts.sh create combined customer 30
bash ./xray-accounts.sh links combined customer
bash ./xray-accounts.sh renew combined customer 60
bash ./xray-accounts.sh list combined
bash ./xray-accounts.sh delete combined customer
```

Combined changes are validated and committed as one update, with one Xray
restart. A failed validation/restart rolls back the entire change. Existing
protocol account records, credentials and unrelated accounts are preserved.
No additional app/Gen format changes are needed: choose the appropriate URI
from the combined output for the profile you want to distribute.

Open menu option 7, Xray Account Management. Choose VLESS, VMess, Trojan or Shadowsocks;
create, renew, delete, list and export links are available. Numeric names are
supported, and existing account selection uses numbered lists with 0/00 Back.
Each protocol has its own accounts. Renewal keeps its UUID/password/key. Deletion
and expiry remove it from Xray; they do not delete SSH accounts. Account updates
restart Xray and disconnect its existing sessions. Expiry dates are inclusive
UTC dates; the persistent timer cleans expired accounts at 00:01 UTC daily.

CLI equivalents:

```bash
bash ./xray-accounts.sh create vless eddy 30
bash ./xray-accounts.sh links vless eddy
bash ./xray-accounts.sh renew vless eddy 60
bash ./xray-accounts.sh list vmess
bash ./xray-accounts.sh delete trojan eddy
bash ./xray-accounts.sh create shadowsocks eddy 30
bash ./xray-accounts.sh links shadowsocks eddy
```

Each exported link is displayed in its own labeled block with a blank line
between blocks. Copy the URI line into the client or Gen; whitespace is never
inserted inside the URI. Exported links contain private UUIDs/passwords/keys.
VLESS output presents REALITY/Vision first (direct), XHTTP + TLS second (HTTP),
and WebSocket + TLS third (compatibility). The other TLS options follow. VMess and Trojan display TLS WebSocket before their other options.
This presentation expresses a recommended starting point, not a carrier speed
ranking, automatic fallback or a change to existing client profiles. gRPC uses
its own HTTP/2 multiplexing; leave additional Xray Mux off in clients. The four
Desktop Android apps also disable extra Mux when generating standard gRPC
profiles, as they already do for XHTTP; this requires rebuilt app releases.
For VLESS, VMess and Trojan, put the appropriate link into
the Gen's existing V2Ray port-443 server field. Each field holds one
chosen configuration, so separate server entries can expose different transports.
All four checked apps already have HTTPUpgrade/XHTTP parsing and configuration;
their Gens preserve these server-link fields. No SSH certificate bundle changes
are required; Xray accounts authenticate separately.

Use SS-aware app and Gen builds for Shadowsocks templates. The TG/GT/GV/VC
Desktop source pairs were aligned on 2026-11-27; older builds may still reject
`ss://` in standard templates. Put the link in `V2ray80` and use a direct-host
`@80` standard tweak with Reverse/Dual off. The slot selects the stored profile;
the actual TCP port (8388 by default) is retained. Native Shadowsocks does not
use SNI/HTTP Host overrides or Google Cloud TLS mode. These Android source
changes require separate app/Gen release builds and phone verification; ENG
installation alone does not update an installed Android app.

On the first Xray install, `--shadowsocks-port 8388` can choose another unused TCP
port above 1023. Subsequent installs preserve that selection, its server key and
every existing account. Run `xray-install.sh` for this upgrade so the gRPC nginx
locations, normalized account store and Shadowsocks settings are all installed.

## Preservation and verification

Installation overlays only managed Xray routes into the live gateway files. It
does not regenerate SSH units or change the selected SSH target. Existing SSH,
OpenVPN, BHTTP, HCR and UDP configurations remain in place. No SlowDNS domain,
key, MTU, backend, certificate-account policy or firewall range is changed.
Future routing renders reapply the Xray overlay when settings exist.

Touched deployment files are backed up under `/var/backups/frimps-v6/xray-*`;
deployment failures restore those files and attempt to recover prior services.
Account configuration changes are validated with the real core before replacing
the live account/config files; failed restarts restore their previous contents.

`xray-audit.sh` checks core configuration, loopback listeners, gateway syntax,
boot enablement and the expiry timer. It does not claim successful client login
or browsing. Test each advertised link on a live VPS, including XHTTP over
negotiated HTTP/2, REALITY target reachability, reconnects and existing protocols.
Cloudflare proxy tests are separate from the direct DNS-only deployment.

ENG's direct outbound blocks local, private, link-local and selected reserved
destinations at routing and dial time. DNS-based destinations are checked against
the resolved address. This applies to Xray traffic and leaves existing client
credentials and inbound settings intact.

The StatsService API listens on loopback TCP 13111 (13112 if an existing
Shadowsocks listener uses 13111). Read counters without resetting them:

```bash
/usr/local/libexec/frimps-xray api statsquery --server=127.0.0.1:13111 --pattern=user
```

Use the address in the running Xray config if the alternate port applies.
Counters are in memory, restart with the core, and aggregate identical account
labels across inbounds. Keep the output private. Local processes can query this
listener; do not publish or forward it. An existing server needs to regenerate
its Xray config and restart Xray to apply the policy.

The Linux amd64 Docker fixture passed with Xray v26.12.22 on the server and
v26.10.31 on the client. Set `XRAY_TEST_CLIENT_BINARY` to the v26.10.31 binary
when running this fixture. The fixture uses the legacy client outbound JSON,
which v26.12.22 client cores reject. It exercises authentication,
transfer and reconnect through the TLS profiles, a second independent
Shadowsocks identity, gRPC/TLS and XHTTP/TLS over HTTP/2,
REALITY/Vision and native Shadowsocks 2022. TLS tests use
an explicitly pinned temporary certificate and the exported Chrome fingerprint.
Fresh/upgrade/rollback shell tests use private filesystem fixtures and simulated
systemd commands; Linux permissions, actual boot ordering and provider networking
still require live VPS verification. App/Gen checks were source inspections;
no Android binaries were changed or rebuilt for this server change.
