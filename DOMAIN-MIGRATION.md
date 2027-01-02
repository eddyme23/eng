# Domain and nameserver migration

Use Advanced Settings > Domain and Nameserver Management. Migration is explicit and affects only installed configuration files. DNS records must already exist and point to the public VPS IPv4. DNS tunnel names require delegation, and DNSTT/VayDNS share the same delegated zone. Slipstream and MasterDNS need separate non-overlapping zones. Existing tunnel keys and account databases are preserved.

Examples (root, from the ENG checkout):

```sh
python3 domain-manage.py audit
python3 domain-manage.py apply --primary new.example.net --ip 192.0.2.10 --self-signed
python3 domain-manage.py apply --primary new.example.net --ip 192.0.2.10 --cloudflare-credentials /etc/letsencrypt/cloudflare.ini
python3 domain-manage.py apply --slow ns.new.example.net --slip slip.new.example.net --master master.new.example.net --ip 192.0.2.10
python3 domain-manage.py rollback --backup /var/backups/frimps-v6/domains/REPLACE-WITH-BACKUP
```

For a pre-issued certificate supply `--cert` and `--key` as absolute paths. Certificate selection is separate from Certbot's scheduled renewal. A self-signed certificate needs explicit client trust. Old certificates are retained. Selecting a certificate under /etc/letsencrypt/live enables the existing Certbot renewal timer. Existing client profiles need the new hostname or delegated zone and appropriate certificate trust. Restarting affected services can briefly interrupt connections.

The command runs existing ENG live audits and an outer TLS hostname check before and after migration, updates dispatcher integrity records, and backs up original configuration bytes and permissions. On a failed audit it restores the originals. For interrupted transactions use the printed backup path. DNS delegation and issued certificates are external state and are not deleted on rollback. Older DNS-specific rollback backups belong to the original topology and should not be used blindly after a domain migration.

The Docker transaction tests exercise real local certificate generation, configuration migration, manifest hashes, overlap rejection and rollback with simulated DNS and service control. A Debian 12 systemd fixture also passed both migration directions and rollback using fixture DNS delegation and simulated Certbot issuance. Checksums of its account stores and DNS keys were unchanged. Authenticated traffic passed using SSH direct/TLS/payload/WebSocket, DNSTT, VayDNS UDP/DoT/DoH, Slipstream, MasterDNS, Hysteria 1/2, ZiVPN, UDP Custom, WireGuard, ICMP, OpenVPN UDP password/certificate, SSL Direct 443/8433, SSL Payload 443, WebSocket 80, FastDNS, UDPx secure/fast, BHTTP v1/v2, JTHCP and HCR plain/TLS. SocksIP passed its service and routing audit; a compatible authenticated client is still required. Public DNS-01 issuance and real DNS delegation have not been exercised.
