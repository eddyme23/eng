# UDPx - UDP1707 only

Fresh installs and OpenVPN menu option09 configure UDP1707. Public
`bash ./udpx-manage.sh install` installs the base and runs the owned migration;
no5455 listener remains after success. Existing5455 or dual1707/5455 services
are upgraded by `bash ./udpx-1707.sh activate`. The server identity, OpenVPN
UDP1194 backend, PKI and accounts are preserved. Existing profiles must use1707.

UDP1707 is reserved from the SocksIP range. Remaining SocksIP ports are
1195-1706 and1708-3999. DNSTT/VayDNS UDP/DoT/DoH, Slipstream, MasterDNS, ICMP,
SSH and other transport ranges are unchanged. Allow UDP1707 in provider/host
INPUT firewall policy; this manager does not change those filters.

Activation validates exact owned listeners and routing, creates a root-only
backup, briefly restarts UDPx and verifies1707. It fails if UDPx still owns5455.
Repeat activation is an audit without a restart. Failed activation restores the
previous listeners and routing, including the1707 reservation when upgrading a
dual-port installation. No identity rotation occurs. Retained5455 references
are legacy migration/rollback support, not a compatibility listener.

```bash
bash ./udpx-1707.sh activate
bash ./udpx-1707.sh audit
bash ./udpx-manage.sh details
# Use the exact newly printed backup path to undo that migration:
bash ./udpx-1707.sh rollback BACKUP_PATH
```

A Git pull alone does not change an installed service. Old backups remain
available but cannot overwrite a newer migration silently. Uninstall requires
rolling back the managed routing reservation first. Full fresh-install/reboot
and all-carrier verification remain live deployment checks.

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

Historical verification checkpoints follow; these do not prove the current live deployment on every VPS. Android results are recorded below; endurance, expiry/revocation and VPS reboot verification remain pending. See work/udpx-validation-20261209 for disposable fixture evidence.

## Verification checkpoint â€” 10 December 2026

App chat reports the updated TG Android build passed on mobile data: page1.13s,1MiB2.54s, postidle1MiB2.92s, automatic recovery after8seconds data interruption, then page1.03s/1MiB2.59s; VPS exit confirmed. These are bounded functional checks, not endurance or throughput guarantees. GT/GV port was still underway at this checkpoint. Previous independent Java/Python/OpenVPN Docker checks passed secure/fast integrity, idle, completeclientrestart, wrongpassword/key and replay/tamper rejection. ENG targeted manager/protocol tests7PASS; existingservicecontrol15(3skipped) andFastDNS11PASS. Actual systemd install/reboot remains a deployment verification step.

## 22 December dual-port checkpoint

USA live activation and audit passed with one process owning1707 and5455. The existing identity and OpenVPN accounts were retained. Updated GT passive observation passed10m17s without spontaneous reconnect; the paired server portion covered about8m33s, with no service restarts or increase in owned UDP socket drops. This is bounded functional evidence, not all-carrier or reboot qualification. The app timer fix is a separate app change.

UDPx owns its subprocess runner, including environment propagation, independently of older FastDNS helpers. Listener validation accepts the explicit1707 reservation without relaxing FastDNS port policy. Activation and rollback wait up to15seconds for exact-address/PID listeners; failures preserve the original error and any recovery error.
