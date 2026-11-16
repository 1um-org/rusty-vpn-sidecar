#!/bin/sh
# TEST-ONLY harness for spike S2. Peer uses wg/ip (allowed: test-only). Spike container runs only the binary.
# Usage: test.sh <platform e.g. linux/arm64> <out-dir for binary>
set -eu
PLAT="$1"; OUT="$2"; N="s2-$(echo "$PLAT" | tr / -)"
HERE="$(cd "$(dirname "$0")" && pwd)"
docker run --rm --platform "$PLAT" -v s2-cargo:/usr/local/cargo/registry -v s2-target:/target \
  -v "$HERE":/src -w /src -e CARGO_TARGET_DIR=/target rust:1-alpine \
  sh -c 'apk add --no-cache musl-dev >/dev/null && cargo build --release && cargo tree --prefix none | sort -u' > "$OUT/cargo-tree-$N.txt"
docker run --rm --platform "$PLAT" -v s2-target:/t alpine cat /t/release/s2-wireguard > "$OUT/s2-wireguard-$N"
chmod +x "$OUT/s2-wireguard-$N"
docker rm -f "$N-peer" "$N-spike" >/dev/null 2>&1 || true
docker network rm "$N-net" >/dev/null 2>&1 || true
docker network create "$N-net" >/dev/null
PRIV_S="$(docker run --rm --platform "$PLAT" alpine sh -c 'apk add -q wireguard-tools >/dev/null && wg genkey')"
PUB_S="$(echo "$PRIV_S" | docker run --rm -i --platform "$PLAT" alpine sh -c 'apk add -q wireguard-tools >/dev/null && wg pubkey')"
docker run -d --platform "$PLAT" --name "$N-peer" --network "$N-net" --cap-add NET_ADMIN alpine \
  sh -c 'apk add -q wireguard-tools iproute2 >/dev/null && wg genkey > /tmp/k && ip link add wg0 type wireguard && wg set wg0 private-key /tmp/k listen-port 51820 peer '"$PUB_S"' allowed-ips 10.200.0.1/32 && ip addr add 10.200.0.2/24 dev wg0 && ip link set wg0 up && echo PEER_UP && sleep infinity' >/dev/null
for i in $(seq 1 60); do docker logs "$N-peer" 2>&1 | grep -q PEER_UP && break; sleep 1; done
PEER_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$N-net\").IPAddress}}" "$N-peer")"
PEER_PUB="$(docker exec "$N-peer" sh -c 'wg show wg0 public-key')"
docker run -d --platform "$PLAT" --name "$N-spike" --network "$N-net" --cap-add NET_ADMIN \
  -v "$OUT/s2-wireguard-$N":/s2:ro \
  -e WG_PRIVATE_KEY="$PRIV_S" -e WG_PEER_PUBLIC_KEY="$PEER_PUB" \
  -e WG_ENDPOINT="$PEER_IP:51820" -e WG_ADDRESS="10.200.0.1/24" -e WG_PEER_IP=10.200.0.2 \
  alpine /s2 >/dev/null
# WireGuard only handshakes when data is sent: ping until the handshake shows up.
for i in $(seq 1 30); do
  docker exec "$N-spike" ping -c 1 -W 1 10.200.0.2 >/dev/null 2>&1 || true
  docker logs "$N-spike" 2>&1 | grep -q "last handshake: [1-9]" && break
  sleep 1
done
docker exec "$N-spike" ping -c 5 -W 2 10.200.0.2 || true
sleep 2
echo "== spike log =="
docker logs "$N-spike" 2>&1
echo "== ip route / ip rule (busybox ip in spike container, no install) =="
docker exec "$N-spike" sh -c 'ip route; echo ---; ip rule; echo ---; ip -br addr show wg0'
echo "== peer wg show =="
docker exec "$N-peer" wg show wg0 | head -20
