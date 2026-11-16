#!/bin/sh
# Spike-only wrapper. Applies the SPEC firewall first, then runs the unchanged control binary.
# SPIKE_VARIANT: A = firewall only; B = A + pin eth0 neighbours (endpoint, gateway) permanent after first handshake;
# C = B + ARP retry knobs set to 0 via ip ntable.
set -u
echo "[spike] variant=${SPIKE_VARIANT} applying ruleset"
nft -f /spike/ruleset.nft || { echo "[spike] nft failed"; exit 1; }
GW=$(ip route show default | awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}')

pin() {
  # wait for first handshake (wg latest-handshakes: second column is unix time, 0 = none)
  while :; do
    if wg show wg0 latest-handshakes 2>/dev/null | awk '$2>0{f=1} END{exit !f}'; then break; fi
    sleep 1
  done
  for ip in 10.231.0.2 "$GW"; do
    mac=$(ip neigh show "$ip" dev eth0 | awk '{for(i=1;i<=NF;i++) if($i=="lladdr") {print $(i+1); exit}}')
    if [ -n "$mac" ]; then
      ip neigh replace "$ip" lladdr "$mac" dev eth0 nud permanent && echo "[spike] pinned $ip $mac permanent"
    else
      echo "[spike] no lladdr for $ip"
    fi
  done
  if [ "$SPIKE_VARIANT" = "C" ]; then
    ip ntable change name arp_cache dev eth0 ucast_probes 0 mcast_probes 0 app_probes 0 && echo "[spike] ntable arp_cache probes=0"
  fi
}

case "$SPIKE_VARIANT" in
  B|C) pin & ;;
esac

# PID 1 ignores SIGTERM without a handler, so forward TERM to the control (T4 TERM case).
/usr/local/bin/vpn-sidecar "$@" &
CHILD=$!
trap 'kill -TERM $CHILD 2>/dev/null; wait $CHILD; exit 143' TERM INT
wait $CHILD
exit $?
