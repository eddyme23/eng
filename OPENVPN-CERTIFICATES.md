# OpenVPN password and certificate accounts

TG/TG Gen first. Fresh installation enables both password and certificate
authentication before installing dependent UDPx/FastDNS services. Existing live
VPSs require explicit enablement. Certificate identities are created individually
from OpenVPN menu11; no shared client private key or test account is generated.

## Contract

`OpenVPNAuthMethod=password|certificate`; missing means existing password mode.
`OpenVPNProfile` remains the credential-protected profile STRING. The private
export is `{type:"eng-openvpn-certificate-bundle",version:1,profile:STRING,
label:STRING,expiresAt:ISO8601}`. Dates/label metadata are informational to Gen;
the X509 certificate, native verifier, CRL and server registry authorize access.

Each identity has its own client certificate, serial and unencrypted PKCS8 key.
Profiles contain one inline ca/cert/key plus existing tls-crypt material,
`remote-cert-tls server`, and exact `verify-x509-name SERVER_CN name`.
No client `auth-user-pass` is included. CA signing keys never leave the server.
Private exports must stay private and be stored through Gen's protected field.

## Coexistence

Existing UDP1194/TCP11940 backends are retained. UDPx1707, FastDNS, TLS and WS
continue to forward to those backends without an auth-specific public port.
OpenVPN verifies presented certificate chain, dates, client purpose and CRL.
The hook additionally matches its active registry fingerprint/serial/CN.
If username or password is supplied, the existing password/expiry validation
must pass; a certificate never overrides a bad supplied password. With neither,
a valid registered client certificate is mandatory. Anonymous access is denied.
`username-as-common-name` and `duplicate-cn` remain; certificate sessions can
have blank effective CN, so active revocation uses recorded verified certificate
identity, trusted backend peer, assigned address/time and management client ID.
It never kills by an empty/shared common name.

## Existing VPS activation and account commands

```bash
bash ./openvpn-certificates.sh enable
bash ./openvpn-certificates.sh create DEVICE_LABEL DAYS
bash ./openvpn-certificates.sh list
umask 077
bash ./openvpn-certificates.sh export ID > /root/private-openvpn-certificate.json
bash ./openvpn-certificates.sh renew ID DAYS
bash ./openvpn-certificates.sh revoke ID
bash ./openvpn-certificates.sh delete ID
bash ./openvpn-certificates.sh audit
bash ./openvpn-certificates.sh rollback
```

Enablement briefly restarts both OpenVPN backends and their active tunnels.
It backs up both configs and rolls back those files if startup fails. Existing
password users, CA/server key and transport settings are preserved. Re-running
the old OpenVPN installer while mixed auth is managed is rejected, avoiding a
silent loss of certificate support. Rollback restores previous password configs
and retains private certificate registry/keys for explicit handling.

Revocation denies new authentication first, generates the signed CRL, then
requests precise active-session removal and waits for confirmation. Pending
revocation errors remain marked for retry. Renewal creates a NEW identity/key
then revokes the previous one; import the new bundle. A root-owned60-second
sweep revokes expired identities and refreshes CRLs before their nextUpdate.
New TLS handshakes reject expiry immediately; active expiry removal is bounded
by the sweep/service execution and OpenVPN's disconnect delay. This is not a
promise of zero-delay active expiry. Actual systemd timer/reboot is unverified.

## Local evidence and limits

Disposable fixtures outside the repository: `work/openvpn-mixed-auth-20261222`.
Native positives: password and cert-only; negatives: anonymous, unknown issued
cert, bad supplied password with valid cert, revoked, expired, future, server-EKU,
and untrusted cert. Concurrent2cert+2same-password clients received distinct VIPs;
precise certificate revocation removed only1of4. Actual manager rendering,
issuance, PKCS8 export, native login/revoke and config rollback passed using a
fixture systemctl adapter (not actual systemd). Actual Java UDPx/nativeOpenVPN
in separate network namespaces transferred exact256KiB HTTP payloads for both
auth modes through secure and fast1707. TG and Gen accepted an actual ENG export.

USA test VPS activation, native Android certificate-only login through UDPx fast,
1MiB HTTPS, manual reconnect, controlled internal reconnect and offline/WiFi
recovery passed. The real expiry sweep ran successfully every60seconds. Japan
password app regression passed; live USA password coexistence was not separately
measured. Cellular handover was inconclusive. Live expiry/revocation, complete
fresh-install/reboot and Play release acceptance remain unverified.

Delete (certificate menu 06) first completes revocation and matching active-session
removal. Only then does it remove the account entry, private client keys, exported
client certificate and request/session records. Failures keep the revoked account
for retry. The PKI index, revoked public certificate and CRL remain for revocation
history; existing private backup archives are not erased. Other accounts and CA
material are not removed.
