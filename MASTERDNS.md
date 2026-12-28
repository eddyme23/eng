# MasterDNS + existing SSH accounts

MasterDNS is a separate DNS transport, not DNSTT compatibility mode. TG/TG Gen
use family `masterdns`, Mode17/runtime94. DNSTT, VayDNS UDP/DoT/DoH and Slipstream
keep their existing services, keys, domains, MTU and SSH22 backend.

The source pin is MasterDnsVPN `7198b45b86c7def2e226e41bcca3eca8ca2ea502` (MIT).
The bundled Linux amd64 server/client are source-built, CGO disabled, Go1.27.1.
`masterdns-prebuilt/pin.json` checks the archive and every extracted file.
No upstream installer is invoked. See `masterdns-build.sh` to rebuild.

## Set up

Fresh installation asks whether to enable Slipstream, MasterDNS and ICMP + SSH.
Slipstream defaults to yes; MasterDNS and ICMP default to no. DNSTT/VayDNS
UDP/DoT/DoH stay in the core setup. Selecting MasterDNS while skipping Slipstream
asks for explicit agreement to enable its shared-dispatcher dependency; declining
skips MasterDNS too. Only enabled DNS transports ask for domain details; ICMP
automatically uses the detected VPS IPv4, or its existing saved address.
Skipping a transport does not remove an existing installation or identity.
To enable it later, use main menu 15 (Optional protocol setup): set up Slipstream
first if needed, then open MasterDNS setup. Main menu 14 remains available too.

Requires the existing, healthy ENG DNSTT + Slipstream dispatcher. Set up those
first if the VPS does not have it. MasterDNS installation refuses unknown or
changed routing state. No new transport is silently enabled on refresh.

Create a dedicated NS delegation, for example:

| Type | Name | Target |
|---|---|---|
| A (DNS only) | `fr.example.com` | VPS IPv4 |
| NS | `master-fr.example.com` | `fr.example.com` |

Keep the working DNSTT/Slipstream DNS records. Public UDP53 remains owned by
the existing dispatcher; MasterDNS binds only `127.0.0.1:15354`. No new public
port, NAT range, TCP53 listener, resolver change or firewall rule is added.

```bash
cd /root/eng
bash ./masterdns-manage.sh install --domain master-fr.example.com
bash ./masterdns-manage.sh audit
umask 077
bash ./masterdns-manage.sh export > /root/masterdns-gen.json
```

Menu option 14 provides setup, private export and audit. Existing service
controls provide MasterDNS start/stop/restart with persistent operator intent.
Starting/stopping MasterDNS does not stop the shared dispatcher or other DNS
backends. Refresh and reboot retain an installed enabled service.

Install creates root-only backups, starts/probes the private server, then briefly
restarts the shared frontend to add a third suffix route. Existing frontend
connections may lose packets during that restart. DNSTT/Slipstream are not
restarted. Their encrypted stream checks plus MasterDNS run after cutover.
An error restores the prior two-route dispatcher. Re-running install for the
same domain audits without rotating keys or restarting healthy services.

Use the exact rollback command printed by install. Underlying dispatcher
rollback is blocked until MasterDNS has been rolled back first. Recovery from
an interrupted install uses the backup path recorded in `masterdns.json`.
Backups contain secrets: keep them root-only.

## Gen

The export is SECRET: it contains the shared transport key, not a public key.
SSH password-account creation and certificate-account details also display the
validated MasterDNS domain, transport key, SSH pin and resolver values for Gen.
Treat that account output as private. No SSH private key is added to it.
Keep it private and import the `MasterDnsProfile` into the matching TG Gen.
It is a JSON string with `domain`, `encryptionMethod:5`, `encryptionKey`,
`sshHostKeyPin`, `user`, `password`. The encryption key is exactly 32 ASCII
hexadecimal characters; do not convert to 64-character hex or Base64.

The host pin is SHA256 of the actual Ed25519 host key served by local SSH22.
It is mandatory before password authentication. For certificate accounts retain
the existing root SSHAccountBundle/CA/host policy and leave profile password
empty. Use existing SSH accounts; the transport key never substitutes for an
account password or certificate. Account expiry/revocation remains SSH policy.

`MasterDnsResolvers` contains 1–16 explicit IPv4 UDP DNS endpoints, newline
separated. The template uses 8.8.8.8:53 and 1.1.1.1:53. A direct test can use the
VPS IPv4:53; recursive use requires the NS delegation. VayDNS resolver transports share the authoritative listener.

## Resource and security boundaries

Fixed TCP target 127.0.0.1:22, AES-256-GCM, compression off, raw UDP fallback
disabled. Client local DNS is disabled: browsing DNS continues over SSH.
The native upstream also has its own tunneled DNS machinery; the shared key
must therefore remain private. The service is a DynamicUser with read-only
systemd credentials, no capabilities, GOMEMLIMIT 192MiB/MemoryMax 256M and
16 active transport sessions/64 streams per session. Upstream worker/ARQ/MTU
defaults otherwise remain unchanged. These are initial bounded limits, not a
production capacity or throughput guarantee. No existing service limits change.
ERROR logging avoids upstream INFO output of the active key.

## Verification limits

Local native coexistence test exercises three simultaneous protocols through
one dispatcher, including recursive and authoritative Slipstream and binary
integrity. Manager tests cover idempotence, preflight, failure rollback, export
and changed-key refusal. App chat separately tested pinned MasterDNS + real
OpenSSH password/certificate and recovery in Docker. These do not prove real
VPS reboot behavior or production load. The user subsequently applied the
MasterDNS test package and all three encrypted stream audits passed on that VPS.
App chat reported TG live recovery and idle acceptance. Wider platform/carrier
coverage, long-term endurance and reboot verification remain separate checks.
