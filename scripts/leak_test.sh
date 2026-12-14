#!/usr/bin/env bash
# TunnelNest leak test: capture physical-interface traffic during a forced
# reconnect and fail if anything except the upstream tunnel endpoint (and
# local-link noise) leaves the physical interface.
#
# SAFETY: refuses to run without --i-understand. Read-only capture: it never
# changes routes, DNS, or the tunnel. It needs tcpdump and (usually) root.
# Run it on the test machine/VM while you force a reconnect (kill the core,
# blackhole the path with scripts/fault_lab.sh, or toggle the network).
#
# Usage:
#   sudo scripts/leak_test.sh --i-understand \
#     --interface en0 --upstream 203.0.113.10 --duration 60
#   # during the capture, force a reconnect; then read the verdict.
#
# Exit 0 = no leak observed; exit 1 = leak (offending flows printed);
# exit 2 = usage/environment error. DNS (port 53) to anything but the
# upstream endpoint is always treated as a leak in full-device mode.
set -euo pipefail

die() { echo "leak_test: $*" >&2; exit 2; }

[ "${1:-}" = "--i-understand" ] || die "refusing to run without --i-understand (see header). Nothing was captured."
shift
INTERFACE="" UPSTREAM="" DURATION=60
while [ $# -gt 0 ]; do
  case "$1" in
    --interface) INTERFACE="${2:-}"; shift 2 ;;
    --upstream) UPSTREAM="${2:-}"; shift 2 ;;
    --duration) DURATION="${2:-}"; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$INTERFACE" ] || die "--interface is required (physical interface, e.g. en0/eth0)."
[ -n "$UPSTREAM" ] || die "--upstream is required (tunnel server IP allowed on the physical interface)."
command -v tcpdump >/dev/null || die "tcpdump is required."
case "$DURATION" in (*[!0-9]*|'') die "--duration must be a positive integer (seconds)." ;; esac

CAPTURE="$(mktemp -t tunnelnest-leak.XXXXXX.pcap)"
trap 'rm -f "$CAPTURE"' EXIT

# Capture everything on the physical interface except the upstream endpoint
# itself and link-local/multicast chatter (ARP, mDNS, DHCP, IPv6 ND) that a
# VPN is not expected to suppress. Anything captured is a candidate leak.
FILTER="not host $UPSTREAM and not arp and not (udp port 67 or udp port 68) and not (udp port 5353) and not ip6 multicast and not broadcast"
echo "leak_test: capturing on $INTERFACE for ${DURATION}s (upstream $UPSTREAM excluded)."
echo "leak_test: NOW force a reconnect (kill the core / blackhole / toggle network)."
tcpdump -i "$INTERFACE" -nn -w "$CAPTURE" "$FILTER" &
TCPDUMP_PID=$!
sleep "$DURATION"
kill -INT "$TCPDUMP_PID" 2>/dev/null || true
wait "$TCPDUMP_PID" 2>/dev/null || true

COUNT="$(tcpdump -r "$CAPTURE" -nn 2>/dev/null | wc -l | tr -d ' ')"
if [ "$COUNT" = "0" ]; then
  echo "leak_test: PASS - no non-upstream traffic left $INTERFACE during the capture."
  exit 0
fi
echo "leak_test: FAIL - $COUNT packet(s) left $INTERFACE outside the tunnel. First flows:"
tcpdump -r "$CAPTURE" -nn 2>/dev/null | head -n 50
echo "leak_test: check for DNS (port 53) first, then split-routing direct rules"
echo "leak_test: (intentional direct traffic is expected and must be excluded by eye)."
exit 1
