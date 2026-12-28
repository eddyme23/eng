# VayDNS UDP, DoT and DoH

ENG provides the shared DNSTT-compatible authoritative server for VayDNS UDP, DoT and DoH clients. DoH requires a compatible app and Gen build.

Use the same tunnel domain and 64-character Noise public key. DNSTT compatibility is required: TXT records, 8-byte ClientID, idle120seconds and keepalive10seconds. Existing OpenSSH22 password/certificate authentication remains in use. Native VayDNS default wire is different; do not replace the backend or CLI without a separately verified migration.

Gen DNSHost examples:

- UDP: `vaydns+8.8.8.8`
- DoT: `vaydns+tls://dns.google:853`
- DoH: `vaydns+https://dns.google/dns-query`

DoT and DoH terminate at the recursive resolver, which reaches the VPS authoritative UDP53 listener. Keep resolver TLS verification enabled. No additional VPS resolver listener is needed. The upstream command-line interface differs from the mobile adapter.

Read-only compatibility details:

```bash
python3 ./vaydns-audit.py
python3 ./vaydns-audit.py --json
python3 ./vaydns-audit.py --stream
```

The stream option verifies the local encrypted DNSTT UDP path to SSH; it does not prove public resolver/carrier DoT, DoH or client browsing. Output includes no private keys or account passwords. Account summaries print UDP/DoT/DoH examples.

Reference source reviewed: eddyme23/vaydns a0ff70110d5e96686ab8f4c8e1c44cd09be07a75. TG SlipNet core45f18f16af40b6ad666e8119be08701b21395ee2/mobileb7da42d82e204059eb4b240bb806f8ffd2ed909f provided the compatibility baseline. Preserve working DNSTT, Slipstream, keys, MTU, routes and accounts; no server tuning change is part of this update.
