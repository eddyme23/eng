# UDPx confirmed-v1 (local candidate)

Optional OpenVPN UDP transport. Install explicitly with `bash ./udpx-manage.sh install` after installing Debian `python3-cryptography`. Default public UDP5455 forwards to existing managed OpenVPN UDP1194. No automatic fresh-install activation. Provider/host INPUT must permit the selected port.

The manager checks listener ownership and native/legacy NAT conflicts, preserves OpenVPN PKI/users/subnets, and fails rather than replacing unmanaged files. `audit` validates installed state; `details` prints public Gen fields; `uninstall` backs up managed files and retains the protected server identity. Reinstall after removal requires explicit identity handling; it never silently rotates the key. Use Service Controls option09 UDPx for persistent start/stop intent. OpenVPN menu09 installs;10 exports details.

TG/TG Gen contract: OpenVPNMode7, separate UdpxPort(default5455), UdpxServerPublicKey(raw32-byte Base64); UdpxMode secure(default) or explicit fast. Existing OpenVPN profile and credentials authenticate. No HWID credential, decoy traffic or legacy protocol fallback. Secure adds29bytes; fast adds1 and has no outer encryption. OpenVPN TLS verification remains required in both modes.

Wire: client hello65bytes:0x11secure/0x13fast +static32+ephemeral32. Random per-session client keys. Server reply69bytes:0x12+random4+ephemeral32+HMAC-SHA256(SHA256(ee||ss||ASCII udpx-confirm-v1),hello||replyFirst37). X25519 zero/low-order rejected. Direction keys SHA256(SHA256(ee||ss)||ASCII udpa-c2s/udpa-s2c). Secure data0x10+nonce12+ChaCha20Poly1305(ciphertext/tag), nonce zero4+bigendian sequence8. Replay window64 commits only after authentication. Identical hello/source retries reuse reply/backend for15seconds. This is a new ENG protocol version and does not claim original archive compatibility.

Original Python implementation uses cryptography primitives; supplied archive installer/custom crypto/JNI are not copied. Maximum256sessions; global20handshakes/sec burst40, perIP5/sec; idle180sec. These bounds need live load qualification. No performance claims. Current IPv4-only listener; no catch-all/NAT rules added. Restart loses active sessions and requires client reconnect. Fast-mode activity cannot be cryptographically authenticated at outer layer.

Local candidate only: no deployment/publishing. Android results are recorded below; endurance, expiry/revocation and VPS reboot verification remain pending. See work/udpx-validation-20261209 for disposable fixture evidence.

## Verification checkpoint â€” 10 December 2026

App chat reports the updated TG Android build passed on mobile data: page1.13s,1MiB2.54s, postidle1MiB2.92s, automatic recovery after8seconds data interruption, then page1.03s/1MiB2.59s; VPS exit confirmed. These are bounded functional checks, not endurance or throughput guarantees. GT/GV port was still underway at this checkpoint. Previous independent Java/Python/OpenVPN Docker checks passed secure/fast integrity, idle, completeclientrestart, wrongpassword/key and replay/tamper rejection. ENG targeted manager/protocol tests7PASS; existingservicecontrol15(3skipped) andFastDNS11PASS. Actual systemd install/reboot remains a deployment verification step.
