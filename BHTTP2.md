# BHTTP v1/v2 on shared BHTTP ports

This integration keeps the existing CRISDEV BHTTP v1 binary and account model.
An ENG frontend owns the already configured public TCP ports (normally 90,
8180 and 8081), routes v1 to its unchanged native backend on private loopback
19091, and routes the tested BHP2 protocol to a private Python backend on 19092.
These private ports are not public client endpoints. It never binds port80/443
or edits UDP, SlowDNS, Slipstream, Xray or SSH authentication settings.

The first raw BHP2 capability/BLN2 hello selects v2. All other traffic, including
BHP1 calibration and legacy HTTP preambles, is relayed to v1 with every byte
preserved. The frontend does not add HTTP payload handling to v2; v2 uses the
app's raw BHTTP framing. Wrong/unsupported v2 must fail explicitly in the client,
not silently downgrade to v1.

## Enable

Fresh installation enables v2 alongside v1 automatically, before final service
validation. There is no opt-in/skip prompt. Existing VPSs activate explicitly via
activate-default-transports.sh or bhttp2-manage.sh install. Already configured
frontends are audited without replacing their account model.
The frontend requires the existing managed CRISDEV v1 service on its known
ports. Unsupported/custom units, occupied private ports, changed metadata or
wrong frontend checksum fail before listener migration. Linux amd64 prebuilt
frontend and Python stdlib backend require no Rust or Go compilation on the VPS.
Low available memory without swap fails the setup preflight; no swap/kernel
settings are changed automatically.

For an existing VPS:

```bash
cd /root/eng
git pull --ff-only origin main
bash ./refresh-menu-v6.sh
bash ./bhttp2-manage.sh install
bash ./bhttp2-manage.sh audit
```

Activation briefly disconnects BHTTP sessions. It first checks v1 and private
v2 capability/persistence, saves a recovery transaction, then replaces only the
v1 unit's effective listener using an owned drop-in. Its base unit, existing
binary, port metadata and target OpenSSH22 are retained. It requires v1 and v2
checks through every public port before marking setup active. A caught failure
attempts automatic rollback. An interrupted preparing state reports the recovery
backup; do not ignore it. Healthy repeated install only audits.

All three units are boot enabled and have restart/health integration. Backend
failure does not stop the frontend through a Requires dependency. The health
timer pauses during an incomplete migration and uses the correct private v1
and public frontend ownership afterward. Restart SSH/all services uses the
shared BHTTP restart path; protocol logs include the frontend and both backends.
Legacy v1 reinstallation is guarded while shared listeners are active.

## Client and accounts

Use the VPS IP/domain and an existing public BHTTP port. Select **BHTTP v2** in
the updated app/Gen; v1 profiles continue selecting v1 on the same ports.
No PC bridge or temporary19090 lab is required after activation. The separately
running old test server is not promoted or killed by this installer.

The private transports forward to the same existing OpenSSH22. Existing SSH
username/password and certificate accounts, host pins, renewal, revocation and
deletion policies remain in place. There is no new BHTTP user database, CA or
certificate bundle schema. UDP Custom credentials are unrelated. SSH supplies
authentication/encryption; the BHTTP mask alone is not encryption security.

The wire remains the agreed BHP2/features7 variant: 29-byte request header,
12-byte BLN2 hello, 18-byte BOK2 reply with committedNext, clear 9-byte cumulative
upload ACK, replay-cached downloads and cumulative download ACKs. Resume uses
the same in-memory SID/backend stream; missing sessions reject resume instead
of creating a replacement SSH stream. Process restart loses that state and
requires a new authenticated connection. Lane replacement retains ownership.

## Bounds / verification limits

The v2 backend defaults to32 sessions,64 physical sockets,24 lanes/SID,
512KiB maximum frame/probe payload,1MiB buffering per direction/SID and4096-frame
unacknowledged window. Unused unauthenticated probe sessions retire after10sec;
sessions with committed SSH uploads retain180sec idle grace. Backend EOF drains
for5sec; ambiguous failed writes expire the SID rather than replaying SSH bytes.
The frontend caps physical connections at192. Units have192MiB v2/64MiB frontend
memory ceilings; these ceilings are not reserved RAM or a tested user capacity.
Capacity and long-load behavior still require measurement on the target VPS.
These extra processes consume RAM even though they avoid a build toolchain.

Locally verified:

* Frontend classification, split first frames, byte preservation, half-close,
  malformed/large prefixes, listener validation and both backend routes.
* Backend replay, cumulative ACK, lost ACK, resume, lane replacement, bounds,
  expiry and binary-integrity tests inherited from the independently tested lab.
* Migration preflight, protected v1 files, idempotency, failure rollback,
  tamper protection, interrupted/repeated rollback and optional fresh prompt.
* Isolated Docker real pinned CRISDEV v1, private v2 and actual OpenSSH behind
  one frontend. Actual compiled TG bridge/Trilead passed password AND restricted
  P256 OpenSSH user-certificate authentication for BOTH versions, HTTP577B,
  three HTTPS256KiB downloads and HTTPS1MiB with deterministic byte validation.
  Concurrent v1/v2 password sessions also passed through the same frontend.
* Local public-frontend BHP1 calibration and BHP2 capability/three-batch
  persistence/same-SID resume probes passed. Fixtures contain no production users.

The prior phone v2 lab passed browsing and an eight-second Wi-Fi outage recovery
with one transient HTTPS reset. That was not a deployment of this new shared
frontend. Still verify live activation/reboot, actual phone v1/v2 browsing,
carrier compatibility, reconnects, long endurance and account revocation on one
test VPS before wider rollout. No running VPS is changed by pulling this code.

## Rollback

Use the backup printed by activation:

```bash
bash ./bhttp2-manage.sh rollback /var/backups/frimps-v6/bhttp2/PRINTED-BACKUP
```

It verifies owned file hashes, stops/removes only this frontend/v2 integration,
removes its v1 listener drop-in, and restores/probes the original public v1
listeners. Original v1 files/metadata and all account/SSH data are never deleted.
Modified managed files require review rather than blind overwrite. Repeated
rollback does not restart an already restored v1 setup.

The reference DragonCore server code was not copied: no reusable license was
established in that pinned tree, and its built-in SSH backend was unsuitable.
The Python backend and Go frontend implement the app's functional wire contract
independently and retain ENG's external OpenSSH authentication. CRISDEV v1 remains
the previously pinned binary already installed by the existing ENG v1 installer.
