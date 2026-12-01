# Slipstream / SSH candidate — local preparation, not production integration

FastDNS is excluded. BHTTP v2 and VayDNS testing are separate work.
There is no Slipstream fresh-install default or panel integration. The isolated
test commands below do not create public listeners or systemd units. A separate
explicit opt-in dispatcher/migration candidate is now implemented and locally
tested: see [DNS-DISPATCH.md](DNS-DISPATCH.md), including the first live VPS
checkpoint. Do not run a third-party all-in-one deployment script over ENG.

The main fresh installer now offers optional setup (default No), using the
checksum-pinned bundled Linux amd64 binaries. That optional path is separate
from the source-build/isolated development commands documented here.

## Upstream and native compatibility

Audited upstream: https://github.com/Mygod/slipstream-rust

* Candidate commit: `7de506b222c83ae97a19a618e33fe26899af1bd5`.
* picoquic submodule: `d4a865c54929cfeb2a61902a0340b8758ad5492e`.
* License: Apache-2.0; build retains upstream LICENSE.
* The upstream is archived/deprecated; this pin is a reproducible compatibility
  candidate, not a claim that it is maintained or best-performing.
* QUIC over DNS is the native protocol. Forwarded application data is raw TCP.
* Server forwards to existing `127.0.0.1:22`. Existing SSH password or OpenSSH
  user certificates authenticate the SSH stream, not the Slipstream layer.
* Native client uses `--resolver IP:PORT` (recursive) or `--authoritative IP:PORT`
  (direct); endpoints are UDP. No native DoH/DoT options in this audited CLI.
* Server PEM leaf is supplied to native client using `--cert PATH` for strict
  leaf pinning. This is distinct from an SSH user certificate and SSH host pin.
  Omission enables upstream's unverified legacy mode; candidate probe never omits it.
* Client listener is a raw TCP listener, not a SOCKS proxy. App must connect its
  normal SSH engine to that listener, then start normal SSH forwarding.
* Android native integration and VPN socket protection are owned by app chat.
  Its 2026-12-01 results record source-built ARM64 and ARM32 Android clients
  transferring 256KiB against a Linux server through a temporary adb DNS relay,
  including wrong-leaf rejection. This verifies that test arrangement, not
  real carrier/VPS browsing or all four apps.

Sources reviewed: upstream `docs/usage.md`, client/server `main.rs`,
`Cargo.lock`, `.gitmodules` and pinned git tree. The helper/deploy repositories
were reviewed as reference, not executed or copied. Their resolver shutdown,
SSH reconfiguration or broad firewall behavior must not be imported into ENG.

## Why this candidate is loopback only

SlowDNS already binds this VPS's public IPv4 UDP53. A different subdomain does
not allow another process to bind the same address/port. Native Slipstream's
`--fallback` forwards non-DNS UDP, not unknown DNS QNAMEs, so it is not a
SlowDNS/Slipstream suffix dispatcher.

Public recursive use therefore needs a separately assigned IPv4 on UDP53 or the
opt-in QNAME dispatcher described in DNS-DISPATCH.md. It is not silently installed
by these isolated commands. Direct authoritative use on an alternate
public UDP port is possible in principle, but port reservations/firewall and
carrier behavior must be reviewed before exposing it. This CLI refuses public
and privileged listeners; it cannot overwrite or displace SlowDNS.

## Optional Linux build and isolated test

Requires Python3.8+, OpenSSL CLI, git, stable Rust/cargo, C/C++ compiler, cmake,
pkg-config and OpenSSL development libraries. Installer does not install or
upgrade these dependencies. Build uses exact git pins and Cargo.lock.

```bash
cd /root/eng
bash ./slipstream-build.sh
bash ./slipstream-test.sh prepare \
  --build /var/cache/frimps-slipstream/7de506b222c83ae97a19a618e33fe26899af1bd5 \
  --domain s-test.example.com
bash ./slipstream-test.sh run
```

Leave the isolated server running. In a second terminal:

```bash
cd /root/eng
bash ./slipstream-test.sh probe
bash ./slipstream-test.sh export
```

The probe launches the matching native client, requires the staged server leaf,
and checks the encrypted stream reaches a raw SSH banner. It never tests password
login, certificate login or browsing. A success claim requires actually running
the native build/probe on Linux; Python fixture tests do not establish it.

The test domain need not be delegated for the direct loopback probe. It must be
separate from the real SlowDNS tunnel domain when public coexistence is enabled.
No production keys are read/replaced. Staging creates its own identity and refuses
to overwrite an existing stage. Incomplete/mismatched identity fails closed.
Stop with Ctrl+C; no boot persistence or cleanup timer is installed.

## Agreed app / Gen contract

`export` produces **public test metadata**, not a private account bundle:
`domain`, `resolver`, `resolverMode`, `resolverTransport=udp`,
`serverCertificatePEM`, `commit`, and explicit loopback-only scope. It also
includes **templates**, not a ready encrypted Gen server:

* Mode `15`, family `slipstream`, app runtime `92`.
* Server `SlipstreamProfile`: JSON **string** with `domain`,
  `serverCertificatePEM`, `user`, `password`. Gen encrypts this field.
* Tweak `SlipstreamResolver`: IPv4:port; `SlipstreamResolverMode`:
  `recursive` or `authoritative`. This candidate exports authoritative loopback.
* Templates leave `user`/`password` empty. Fill them in Gen for password mode.
  For certificate mode leave the existing root `SSHAccountBundle` policy and
  host pins in place; the server TLS leaf is not an account identity.

No private server key or account credentials are exported. Loopback resolver
metadata is for local tests and cannot be used unchanged on a remote phone.
Do not repurpose DNSTT keys or add unsupported DoH/DoT selectors.
App chat's results file records completed TG/TG Gen builds and 23 JVM contract,
validation and field-encryption checks. GT, GV and VC are not included in this
Slipstream implementation. Existing BHTTP v2 and VayDNS behavior is unchanged.

## Validation

Run `python3 -m unittest discover -s tests -p slipstream_candidate_test.py`.
Tests cover wrong pins/tampered binaries, listener/name injection, preserving
existing stage/identity, certificate mismatch and public-only export.
The app-side results file
`C:/Users/EDDY/Desktop/GT/slipstream-integration-20261201/RESULTS.txt` records:

* Host native recursive and authoritative tests: three streams per mode,
  256KiB bidirectional integrity, half-close and wrong-leaf rejection.
* Both Android client ABIs: CLI smoke tests, 16KiB ELF alignment and actual
  256KiB transfers to a Linux server through a temporary test relay, plus
  wrong-leaf rejection. Temporary relay/processes were cleaned up.
* TG and TG Gen debug builds, release Java compilation/native merge, runtime
  credential selection/no fallback, contract/encryption checks and Gen UI checks.
* An Android-hosted server fixture failed TLS setup; Linux is the intended
  server target. Do not claim Android server support.

These are recorded app-chat results reviewed here, not a native build/probe of
the ENG candidate by this script chat. Full ENG VPS SSH password/certificate
login and browsing, expiry/revocation, host-pin rejection, Android routing on
real networks, live public DNS coexistence, sustained throughput and network
recovery remain unverified. A later isolated Linux test through the dispatcher
passed concurrent native DNSTT plus both native Slipstream modes (three 256KiB
round trips each); this does not establish a live VPS migration or real SSH login.
The later live checkpoint in DNS-DISPATCH.md supersedes the initial test limits
for that one VPS only; broader rollout and full account/recovery tests are pending.
