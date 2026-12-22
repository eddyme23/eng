# UDPx confirmed-v1 (local candidate)

Default fresh-install OpenVPN UDP transport. Install on an existing VPS with `bash ./udpx-manage.sh install` after installing Debian `python3-cryptography`. Default public UDP5455 forwards to existing managed OpenVPN UDP1194. Fresh installs install python3-cryptography and activate UDPx automatically. Existing VPS activation is available through activate-default-transports.sh or udpx-manage.sh install. Provider/host INPUT must permit the selected port.

## Explicit1707 dual-port migration

UDP1707 overlaps the original SocksIP1195–3999 range. Do not change the Gen
port alone or bind a second service. `udpx-1707.sh activate` migrates an owned,
active5455 installation to one dual-listener process using the SAME server key,
shared session/rate bounds and existing OpenVPN1194 backend. Existing5455
profiles remain usable. SocksIP becomes1195–1706 and1708–3999: only1707 is
reserved for local UDPx. All other transport ranges remain unchanged.

The manager validates the exact managed nft policy, rejects foreign overlapping
NAT/listeners, backs up owned unit/script/state/router/metadata/health helper and
the managed table, then applies only the dedicated routing table. It prints a
rollback command. Repeated activation is an audit, not a restart. Failed startup
restores the previous configuration; interrupted migration has a root-only
backup and recovery marker. The key is never replaced. Actual systemd reboot
still requires live verification; kernel table deletion/re-render was tested.

```bash
bash ./udpx-1707.sh activate
bash ./udpx-1707.sh audit
bash ./udpx-manage.sh details
# Use the exact backup path printed by activation:
bash ./udpx-1707.sh rollback BACKUP_PATH
```

Activation briefly restarts ONLY UDPx, disconnecting its active tunnels. It
does not modify INPUT/provider firewall policy: inbound UDP1707 must be allowed
there. Do not remove the reservation while its listener is active. Rollback
removes the new listener before restoring1707 to SocksIP. Uninstall requires
rollback first. Existing PKI, accounts, DNSTT/VayDNS/Slipstream and OpenVPN
configuration are not changed. Fresh installations now install the5455 base and immediately run the owned
1707 migration, leaving both ports active. Existing VPSs use the explicit
migration command; a Git pull alone does not activate1707.

The original startup helper sends2 exact26-byte DNS-shaped and4 exact20-byte
STUN-shaped packets before the existing confirmed-v1 handshake. The relay
ignores these shapes, including in an existing fast session, without backend
forwarding or session allocation. No HWID, cryptographic codec change or
legacy-wire fallback is introduced. This does not establish carrier reachability
or improved speed.

The manager checks listener ownership and native/legacy NAT conflicts, preserves OpenVPN PKI/users/subnets, and fails rather than replacing unmanaged files. `audit` validates installed state; `details` prints public Gen fields; `uninstall` backs up managed files and retains the protected server identity. Reinstall after removal requires explicit identity handling; it never silently rotates the key. Use Service Controls option09 UDPx for persistent start/stop intent. OpenVPN menu09 installs;10 exports details.

TG/TG Gen contract: OpenVPNMode7, separate UdpxPort(new app/Gen default1707; existing explicit ports retained), UdpxServerPublicKey(raw32-byte Base64); UdpxMode secure(default) or explicit fast. Existing OpenVPN profile and credentials authenticate. No HWID credential, decoy traffic or legacy protocol fallback. Secure adds29bytes; fast adds1 and has no outer encryption. OpenVPN TLS verification remains required in both modes.

Wire: client hello65bytes:0x11secure/0x13fast +static32+ephemeral32. Random per-session client keys. Server reply69bytes:0x12+random4+ephemeral32+HMAC-SHA256(SHA256(ee||ss||ASCII udpx-confirm-v1),hello||replyFirst37). X25519 zero/low-order rejected. Direction keys SHA256(SHA256(ee||ss)||ASCII udpa-c2s/udpa-s2c). Secure data0x10+nonce12+ChaCha20Poly1305(ciphertext/tag), nonce zero4+bigendian sequence8. Replay window64 commits only after authentication. Identical hello/source retries reuse reply/backend for15seconds. This is a new ENG protocol version and does not claim original archive compatibility.

Original Python implementation uses cryptography primitives; supplied archive installer/custom crypto/JNI are not copied. Maximum256sessions; global20handshakes/sec burst40, perIP5/sec; idle180sec. These bounds need live load qualification. No performance claims. Current IPv4-only listener; no catch-all/NAT rules added. Restart loses active sessions and requires client reconnect. Fast-mode activity cannot be cryptographically authenticated at outer layer.

Local candidate only: no deployment/publishing. Android results are recorded below; endurance, expiry/revocation and VPS reboot verification remain pending. See work/udpx-validation-20261209 for disposable fixture evidence.

## Verification checkpoint â€” 10 December 2026

App chat reports the updated TG Android build passed on mobile data: page1.13s,1MiB2.54s, postidle1MiB2.92s, automatic recovery after8seconds data interruption, then page1.03s/1MiB2.59s; VPS exit confirmed. These are bounded functional checks, not endurance or throughput guarantees. GT/GV port was still underway at this checkpoint. Previous independent Java/Python/OpenVPN Docker checks passed secure/fast integrity, idle, completeclientrestart, wrongpassword/key and replay/tamper rejection. ENG targeted manager/protocol tests7PASS; existingservicecontrol15(3skipped) andFastDNS11PASS. Actual systemd install/reboot remains a deployment verification step.

## 22 December dual-port checkpoint

USA live activation and audit passed with one process owning1707 and5455. The existing identity and OpenVPN accounts were retained. Updated GT passive observation passed10m17s without spontaneous reconnect; the paired server portion covered about8m33s, with no service restarts or increase in owned UDP socket drops. This is bounded functional evidence, not all-carrier or reboot qualification. The app timer fix is a separate app change.

UDPx owns its subprocess runner, including environment propagation, independently of older FastDNS helpers. Listener validation accepts the explicit1707 reservation without relaxing FastDNS port policy. Activation and rollback wait up to15seconds for exact-address/PID listeners; failures preserve the original error and any recovery error.
