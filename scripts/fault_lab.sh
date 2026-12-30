#!/usr/bin/env bash
# TunnelNest fault lab (Linux only): network-namespace + tc netem scenarios
# for measuring failure-detection time and leak-free reconnects.
#
# SAFETY: this script refuses to do anything unless you pass --i-understand
# AND run it as root inside a disposable Linux VM/container host. It creates
# two network namespaces (tn-client, tn-upstream) joined by a veth pair,
# applies netem impairment on the veth, and always cleans up via trap.
# It never touches the host's default routes, DNS, or physical interfaces.
#
# It does NOT start TunnelNest for you: run the app inside tn-client
# yourself (see docs/vpn-stability-testing.md, "Fault lab"), then apply a
# scenario and watch the app log timestamps for detection/recovery.
#
# Usage:
#   sudo scripts/fault_lab.sh --i-understand setup
#   sudo scripts/fault_lab.sh --i-understand scenario loss     # 10% loss
#   sudo scripts/fault_lab.sh --i-understand scenario delay    # 300ms +-50ms
#   sudo scripts/fault_lab.sh --i-understand scenario high-rtt # 800ms +-100ms
#   sudo scripts/fault_lab.sh --i-understand scenario blackhole # 100% loss (alias: black-hole)
#   sudo scripts/fault_lab.sh --i-understand scenario upload-saturation # 256kbit/s egress + 50ms
#   sudo scripts/fault_lab.sh --i-understand scenario clear
#   sudo scripts/fault_lab.sh --i-understand shell            # shell in tn-client
#   sudo scripts/fault_lab.sh --i-understand teardown
set -euo pipefail

CLIENT_NS=tn-client
UPSTREAM_NS=tn-upstream
CLIENT_IP=10.77.0.2/24
UPSTREAM_IP=10.77.0.1/24

die() { echo "fault_lab: $*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "Linux only (netns + tc netem); on macOS use a Linux VM."
[ "${1:-}" = "--i-understand" ] || die "refusing to run without --i-understand (see header). Nothing was changed."
shift
[ "$(id -u)" = "0" ] || die "must run as root (sudo) to create namespaces. Nothing was changed."
command -v ip >/dev/null || die "iproute2 (ip) is required."
command -v tc >/dev/null || die "iproute2 (tc) is required."

cleanup() {
  ip netns del "$CLIENT_NS" 2>/dev/null || true
  ip netns del "$UPSTREAM_NS" 2>/dev/null || true
}

setup() {
  cleanup
  trap cleanup ERR
  ip netns add "$CLIENT_NS"
  ip netns add "$UPSTREAM_NS"
  ip link add veth-tn-client type veth peer name veth-tn-up
  ip link set veth-tn-client netns "$CLIENT_NS"
  ip link set veth-tn-up netns "$UPSTREAM_NS"
  ip -n "$CLIENT_NS" addr add "$CLIENT_IP" dev veth-tn-client
  ip -n "$UPSTREAM_NS" addr add "$UPSTREAM_IP" dev veth-tn-up
  ip -n "$CLIENT_NS" link set lo up
  ip -n "$CLIENT_NS" link set veth-tn-client up
  ip -n "$UPSTREAM_NS" link set lo up
  ip -n "$UPSTREAM_NS" link set veth-tn-up up
  ip -n "$CLIENT_NS" route add default via 10.77.0.1
  # NAT so the client namespace can reach the real upstream through the host.
  # Only the 10.77.0.0/24 lab subnet is masqueraded; host routes are untouched.
  if command -v iptables >/dev/null; then
    iptables -t nat -C POSTROUTING -s 10.77.0.0/24 -j MASQUERADE 2>/dev/null \
      || iptables -t nat -A POSTROUTING -s 10.77.0.0/24 -j MASQUERADE
    sysctl -qw net.ipv4.ip_forward=1 || true
  else
    echo "fault_lab: iptables not found; client namespace has no Internet egress." >&2
    echo "fault_lab: point the profile at a test server inside $UPSTREAM_NS instead." >&2
  fi
  trap - ERR
  echo "fault_lab: namespaces ready. Client $CLIENT_IP via upstream 10.77.0.1."
  echo "fault_lab: run TunnelNest in the client namespace:"
  echo "  sudo ip netns exec $CLIENT_NS ./target/release/tunnel -ui -ui-no-browser"
  echo "fault_lab: then apply a scenario in another terminal; teardown when done."
}

scenario() {
  local name="${1:-}"
  ip netns list | grep -q "^$CLIENT_NS" || die "run setup first."
  case "$name" in
    loss)
      ip netns exec "$CLIENT_NS" tc qdisc replace dev veth-tn-client root netem loss 10%
      echo "fault_lab: 10% packet loss applied. Expect degraded health, suspect-mode probes (4s), recovery without giving up." ;;
    delay)
      ip netns exec "$CLIENT_NS" tc qdisc replace dev veth-tn-client root netem delay 300ms 50ms distribution normal
      echo "fault_lab: 300ms +-50ms delay applied. Expect higher latency, no restart loop." ;;
    high-rtt)
      ip netns exec "$CLIENT_NS" tc qdisc replace dev veth-tn-client root netem delay 800ms 100ms distribution normal
      echo "fault_lab: high-RTT (800ms +-100ms) applied. Expect slow channel opens/probes; a channel-open timeout should mark the session suspect and retry once on another pool session, not refuse the app." ;;
    upload-saturation)
      # Egress from the client namespace is the upload direction:
      # cap it hard so bulk upload queues ahead of probe/keepalive
      # traffic. Download stays fast, so the download-only health
      # gate must not restart a tunnel that is still delivering.
      ip netns exec "$CLIENT_NS" tc qdisc replace dev veth-tn-client root netem rate 256kbit delay 50ms
      echo "fault_lab: upload saturation applied (256kbit/s egress + 50ms). Start a large upload, then verify downloads/probes still work and no restart loop occurs; then blackhole mid-upload and verify upload alone does NOT suppress restart." ;;
    blackhole|black-hole)
      ip netns exec "$CLIENT_NS" tc qdisc replace dev veth-tn-client root netem loss 100%
      echo "fault_lab: blackhole applied at $(date -Is). Expect detection in ~12s of suspect probing (3 x 4s) plus keepalive windows; TUN must stay installed fail-closed during backoff (check: ip -n $CLIENT_NS route)." ;;
    clear)
      ip netns exec "$CLIENT_NS" tc qdisc del dev veth-tn-client root 2>/dev/null || true
      echo "fault_lab: impairment cleared at $(date -Is). Expect reconnect (fast budget, then ~60s slow retry) and exit-IP re-verification." ;;
    *) die "unknown scenario '$name' (loss|delay|high-rtt|blackhole|black-hole|upload-saturation|clear)." ;;
  esac
}

case "${1:-}" in
  setup) setup ;;
  scenario) shift; scenario "${1:-}" ;;
  shell) exec ip netns exec "$CLIENT_NS" "${SHELL:-/bin/bash}" ;;
  teardown)
    cleanup
    iptables -t nat -D POSTROUTING -s 10.77.0.0/24 -j MASQUERADE 2>/dev/null || true
    echo "fault_lab: namespaces and lab NAT rule removed." ;;
  *) die "usage: $0 --i-understand {setup|scenario loss|delay|high-rtt|blackhole|upload-saturation|clear|shell|teardown}" ;;
esac
