# Opt-in SlowDNS + Slipstream shared UDP53 candidate

This is an opt-in integration, not a default fresh-install feature. It has been
activated by the operator on one ENG test VPS; broader rollout and reboot testing
remain pending. FastDNS is excluded. BHTTP v2 and VayDNS testing are unchanged.

## Fresh-install choice

After the mandatory VPN services pass validation, the installer asks:

```
Install Slipstream alongside SlowDNS? [y/N]:
```

Blank, No or EOF skips without preparing a Slipstream identity or changing
SlowDNS. Yes asks for a distinct tunnel domain (default `slip-PRIMARY_DOMAIN`);
enter `0` to skip at that point. Invalid/overlapping names are rejected.

If selected, `slipstream-install.sh` verifies and uses the bundled Linux amd64
binaries, prepares/preserves a separate TLS identity, and performs the same
backed-up dispatcher migration below. No Rust/C/Go compilation is required.
Successful optional setup enables both new units for boot and prints the Gen
certificate/export commands. Create the Slipstream NS record as described below;
the installer does not silently create DNS records with the Cloudflare token.
Use normal SSH account management to create password or certificate accounts.

Optional failure is reported without undoing the completed base VPN installation.
Failed listener migration attempts rollback; interrupted migration or rollback
errors still require the recovery instructions below. A low-memory preflight
refuses optional installation if both available RAM and free swap are too low;
it does not change swap, system toolchains or kernel settings automatically.

For an existing installation, update/refresh helpers and explicitly run:

```bash
cd /root/eng
git pull --ff-only origin main
bash ./refresh-menu-v6.sh
bash ./slipstream-install.sh \
  --domain slip-ch.example.com --slowdns-domain ns-ch.example.com
```

If the same domain is already active it is audited without reinstallation.
An existing staged identity/domain is not overwritten. A different domain needs
explicit review/rollback rather than replacement. The separate source build
and isolated test commands remain available for development and other build hosts.

## Topology

```
VPS assigned IPv4:53/UDP -> frimps-dns-dispatch
  existing SlowDNS domain -> 127.0.0.1:15353 -> existing OpenSSH TCP22
  new Slipstream domain   -> 127.0.0.1:5300  -> existing OpenSSH TCP22
```

The dispatcher matches case-insensitive DNS suffixes at label boundaries. It
preserves the DNS wire payload, rewriting only transaction IDs to keep replies
separate across clients/backends. Unknown domains receive REFUSED; it is not an
open recursive resolver. Only connected loopback backends can supply replies,
and response questions must match an outstanding request. Compressed questions
are bounds/cycle checked. UDP messages are limited to 4096 bytes, total inflight
requests to 8192, per source IP to 256, and outstanding lifetime to 10 seconds.
These fixed bounds are candidate defaults, not a capacity/performance claim.
DNS query names/payloads, keys and credentials are never logged.

This first migration supports one existing **specific assigned IPv4** listener.
It refuses wildcard/dual-stack units, unknown overrides, overlapping domains,
occupied private ports, pre-existing unmanaged units and obsolete catch-all UDP
rules. It does not modify nftables/iptables or other protocol ranges. The managed
firewall must already reserve public UDP53; unrelated host/provider filter rules
remain the administrator's responsibility. No public listener is added on 5300.

## Identity and startup preservation

Only a new SlowDNS service drop-in replaces its effective `-udp` endpoint. The
base unit, domain, private/public keys, MTU environment and SSH target remain
byte-for-byte unchanged and are hash checked. SSH account databases, authentication
policy and host keys are never edited. Slipstream uses its own staged leaf/key.

New dispatcher and Slipstream units are enabled explicitly by `apply` and have
`Restart=on-failure`. The dispatcher is ordered after routing and both backends;
it does not require a healthy Slipstream process to keep serving SlowDNS. It uses
DynamicUser and only CAP_NET_BIND_SERVICE, not CAP_NET_ADMIN. Slipstream has no
capability grant. Existing boot-enable/restart controls include installed units.
Health checks recognize the private SlowDNS port and public dispatcher owner.
Old SlowDNS replacement paths are blocked until dispatcher rollback.

## Preconditions / optional commands on one test VPS

Use a working ENG VPS with enabled SlowDNS and a verified cached DNSTT client.
Update `/root/eng` to the repository revision containing these scripts first.
Native builds need appropriate Go/Rust/CMake/OpenSSL development tools; builders
do not install packages or replace the system toolchains. Do not compile on an
already memory-constrained live VPS. The 1GB test VPS suffered OOM kills during
Rust installation and used source-built, checksum-verified Linux binaries built
elsewhere; swap was added separately. The test scripts accept a matching verified
build directory and do not require compiling on the deployment VPS.

Create a distinct delegated tunnel domain, e.g.:

```
A    ch.example.com       VPS IPv4   DNS only
NS   slip-ch.example.com  ch.example.com
```

Keep the existing SlowDNS records unchanged. Slipstream's domain must match its
staged native server; do not reuse the SlowDNS domain. Public resolver recursive
mode requires NS delegation and public UDP53 reachability. Direct authoritative
mode can test the VPS address on port53 without relying on a recursive resolver.

Build and prepare (skip Slipstream build/prepare if this exact candidate already
exists; staging refuses to overwrite an identity):

```bash
cd /root/eng
bash ./slipstream-build.sh
bash ./slipstream-test.sh prepare \
  --build /var/cache/frimps-slipstream/7de506b222c83ae97a19a618e33fe26899af1bd5 \
  --domain slip-ch.example.com
bash ./dns-dispatch-build.sh
bash ./refresh-menu-v6.sh
```

Stop any manually running isolated Slipstream/DNSTT test listeners on loopback
5300/15353 first. Do not stop production SlowDNS yourself. Then explicitly apply:

```bash
cd /root/eng
dispatcher=/var/cache/frimps-dns-dispatch/frimps-dns-dispatch
bash ./dns-dispatch.sh apply \
  --dispatcher "$dispatcher" \
  --dispatcher-sha256 "$(sha256sum "$dispatcher" | awk '{print $1}')"
bash ./dns-dispatch.sh audit
bash ./slowdns-audit.sh
bash ./dns-dispatch.sh export
```

The checksum detects accidental binary changes; it is not an independent signed
upstream release attestation. Only build/run the reviewed source. Migration first
requires working encrypted DNSTT, validates the dispatcher, starts and probes
Slipstream privately, then moves SlowDNS and starts the dispatcher. It verifies
**both encrypted streams through public UDP53**, not just synthetic DNS replies.
Active DNS tunnel sessions disconnect during the listener switch.

`export` supplies public TLS leaf and exact Gen field templates. It includes no
server private key or account credentials. For password mode enter existing SSH
credentials in Gen; certificate mode uses existing root SSHAccountBundle policy.
The exported authoritative endpoint is the assigned VPS IP. A NATed VPS may need
its actual public IP entered in Gen. For recursive mode set the tweak resolver to
your carrier/public resolver IPv4:53 and select `recursive` after delegation.

## Rollback and interrupted installation

`apply` prints a backup path before changing listeners. On a caught failure it
automatically disables/removes only its own units/config/drop-in/binary, restores
the original SlowDNS public listener and checks its encrypted stream again.
Healthy repeated `apply` only audits; it does not restart sessions.

Explicit rollback:

```bash
cd /root/eng
bash ./dns-dispatch.sh rollback /var/backups/frimps-v6/dns-dispatch/PRINTED-BACKUP
```

Rollback verifies installed file hashes before stopping services. Modified
managed files require review rather than blind overwrite. The transaction marker
records planned file hashes before mutation; an interrupted `preparing` state
reports its backup and can be explicitly rolled back, including when not all
planned files exist. The dispatcher is boot-enabled before the SlowDNS drop-in
switch. Independent Slipstream identity files are retained, not deleted. A second
rollback does not restart a healthy restored installation.

Health recovery is paused for these three units while `phase=preparing`; after a
power loss/interrupted apply, follow the reported rollback/recovery path rather
than leaving that state unattended.

## What was tested locally

* Seven Go routing/network tests: suffix and boundary matching, case handling,
  EDNS/wire preservation, concurrent duplicate transaction IDs, malformed names,
  invalid configs, longest suffix and mismatched backend response rejection.
* Ten Python migration fixtures: endpoint-only change, reject unknown units,
  idempotency, automatic failure rollback, explicit/repeated rollback, tamper
  protection, domain/hash validation, boot-unit capability/order policy,
  interrupted recovery and disabled-service preflight.
* Eight Slipstream candidate fixtures plus existing SlowDNS/audit/health tests.
* Isolated Linux container, no external network/published ports: pinned native
  DNSTT and both native Slipstream modes concurrently through one dispatcher.
  Each completed three 256KiB encrypted round trips and a synthetic raw SSH
  identification exchange. A direct-backend baseline also passed. The fixture
  sends client identification first to activate Slipstream's lazy QUIC stream.
  DNSTT is not assumed to preserve TCP half-close; byte integrity is checked
  before closing its stream. No real SSH account authentication occurs here.

## Live test checkpoint (2026-12-01)

One operator-managed Debian12 VPS successfully activated the systemd migration,
verified both encrypted DNS streams through the shared public UDP53 listener,
and delegated a separate Slipstream domain. TG's native client used Google's
recursive UDP resolver. Actual phone HTTPS traffic exited via the VPS; a website,
Google204 and three 256KiB downloads passed (15.8,9.8,12.2 seconds). The same native
process stayed running, with no new bind/kex/crash error in the final log sample.

Still required: actual reboot, existing SlowDNS phone browsing after migration,
separately documented password/certificate-account login tests, SSH host-pin
rejection, expiry/revocation, video playback, controlled reconnects and sustained
load. A successful encrypted probe or HTTPS test does not establish those checks.
