#!/usr/bin/env bash
# Retired migration: the current DNS dispatcher serves SlowDNS and Slipstream.
set -euo pipefail
printf '%s\n' 'Native VayDNS removal is retired. No services, files or DNS routing were changed.' >&2
printf '%s\n' 'VayDNS-compatible app UDP/DoT/DoH uses the existing DNSTT server. Keep the current SlowDNS/Slipstream dispatcher.' >&2
exit 1
