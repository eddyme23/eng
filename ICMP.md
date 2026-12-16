# Experimental EIC1 + SSH

Original bounded IPv4 ICMP Echo stream carrier, fixed to 127.0.0.1:22.
No HexCustom implementation was copied. This is an experimental transport.
User-run VPS installation and TG acceptance tests have been reported; those
results do not establish readiness across all Android devices and carriers.

The server requires only CAP_NET_RAW. Android uses unprivileged ping sockets;
application identity is inside the payload, never the kernel-controlled EchoID.
Kernel Echo replies stay enabled and are ignored by explicit request/response
roles. Every application reply is solicited and no larger than its request.
No TUN, NAT, IP forwarding, public TCP/UDP listener or DNS route changes.

HELLO produces a stateless HMAC cookie; OPEN validates source IPv4, nonce and
30-second bucket before allocating one SSH22 socket. Duplicate OPEN returns
the same SID for 30 seconds. This is reachability validation, not account auth
or encryption. Existing SSH host verification and password/certificate accounts
remain mandatory. No account provisioning scheme or raw-IP internet access.

64-byte EIC1 header and up to 960 bytes inside a 1024-byte padded Echo payload.
Roles 0/1 and types 1..7; sequence and cumulative ACK 64 bit; advertised credit<=32768.
FIN consumes one byte offset; orderly half-close preserves opposite direction.
Explicit client CLOSED releases its own session. Invalid packets do not mutate
stream queues. Maximum 32 sessions, 4 per source IP, 128 OPEN cache entries,
1024 rate-tracker entries; 200 packets/sec per IP and 2000 global. Sendbuffer 64 KiB,
receive queues 64 KiB plus 32 KiB reordering window; idle 120 s/progress 20 s deadlines.
The original VPS test ZIP repeats the oldest unacknowledged downstream chunk
on polls, limiting throughput by network latency. The current LOCAL candidate
adds a downstream window up to min(32 KiB, advertised credit), sends new chunks
on polls, and retransmits the oldest missing chunk after its timer. RTO starts
at 1 second, uses Jacobson RTT estimation with Karn exclusions, clamps to
0.5–5 seconds and backs off on retransmission. FIN consumes one window position.
The paired four-poll client and deterministic loss/reordering fixture passed
the checks below. There is no transparent path migration.
Original ZIP/live deployments are not changed merely by these local edits.

## Local downstream-window candidate results

The joint four-poll client/server passed real pinned OpenSSH password and
certificate download/integrity checks. With 100 ms controlled reply delay,
256 KiB took 9.420/10.430 seconds versus 32.603/35.124 seconds for the original
sequential pair (including SSH setup). This is a Docker result, not Android or
carrier performance. Fault/reordering tests preserved integrity but were much
slower; the candidate is not claimed faster under loss. An instrumented 32 KiB
password/certificate run confirmed 26 dropped and 19 reordered replies.
Four immediate sequential sessions, 65-second idle, 8-second carrier pause and
fresh-login certificate revocation passed. Old/new client-server compatibility
was also checked. All deployments remain explicit.

For an existing managed ACTIVE ICMP service, after uploading the reviewed source:

```bash
bash ./icmp-manage.sh update
bash ./icmp-manage.sh audit
```

Update disconnects only current ICMP traffic. It backs up the previous owned
server/state and prints `icmp-manage.sh rollback BACKUP_PATH`. Failed update
restores the previous server. Repeated update with the same source does not
restart. It does not change the unit, accounts, DNS routes, firewall or sysctls.

Manual candidate setup (after joint client interoperability; not auto-enabled):

The fresh installer also offers an ICMP enable/skip prompt, default no. If
enabled, it automatically uses the detected VPS IPv4 and invokes this same
manager; skipped ICMP
is excluded from the fresh installer required-service checks. Existing SSH
accounts, DNS services, firewall policy and sysctls are retained.
Main menu 15, option 03 sets up skipped ICMP later using the same automatic
IPv4 detection as the menu header. No address entry is requested. Existing
ICMP installations keep their saved address; failed detection stops setup.
Option 05 shows its Gen details afterward.

```bash
bash ./icmp-manage.sh install --listen VPS_LOCAL_PUBLIC_IPV4
bash ./icmp-manage.sh audit
bash ./icmp-manage.sh export
# Reversible removal of owned files only:
bash ./icmp-manage.sh remove
```

Provider/firewall ICMP filtering may prevent operation. Installer does not
change firewall policy, sysctls or other services. Do not disable working DNS
transports. A successful service audit does not prove packet reachability,
password/certificate login, browsing or recovery.

Tests: `tests/icmp_stream_test.py` checks framing/cookies/allocation/replay/
ACK/reordering/limits/sourcebinding/FIN/checksum. `tests/icmp_raw_smoke.py`
is Docker-only and uses a real raw server and uid 65534 ping-socket client,
fixed SSH22-shaped echo fixture,256 KiB integrity and kernel reflection filtering.
Android and real-network acceptance remain separate from the Docker tests.

The actual current TG Go ping client also passed real OpenSSH password and
certificate authentication, pinned host verification,64 KiB integrity and half-close
in Docker (`tests/icmp_ssh_smoke.py`). It ran as uid 65534. Wider device/carrier
coverage, real-network loss/reordering and long-term endurance remain pending.
Additional Docker checks passed the same SSH connection after 65 seconds idle
and an 8-second carrier-process pause, and rejected a revoked certificate on
fresh login. A separate run with server restart passed password/certificate
transfers despite 5 deliberately dropped requests and 4 bad-checksum responses
(65 requests in the final server instance). This simulates packet loss, not
recovery from valid-checksum corrupted SSH ciphertext; SSH integrity failure
must close that connection. Active SSH sessions are not claimed terminated by
certificate revocation.
Gen export uses family `icmp` / Mode18 / runtime95 with protected `IcmpProfile` JSON
string `{server,sshHostKeyPin,user,password}`. Root SSH certificate policy remains
authoritative, with empty password. No separate SSH accounts are created.
SSH password-account output and certificate-account details show the configured
ICMP server IPv4 and verified SSH host pin for Gen. No TCP/UDP port is needed.
Password accounts reuse the displayed SSH credentials; certificate accounts
reuse the existing bundle and leave the profile password empty.

The user applied the window update to the France VPS and its managed-service
audit passed. App chat subsequently reported TG Wi-Fi/mobile handovers creating
fresh native processes, SOCKS-verified VPS exits with TUN present, a 256 KiB
download in 18.28 seconds, and browsing after more than five minutes screen-off.
These are reported live acceptance results, not a controlled throughput study
or coverage of GT/GV and every carrier. Existing Gen endpoint/account settings
stay valid across a server-only update.
