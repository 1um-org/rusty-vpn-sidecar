#!/bin/sh
# Runs privileged vpn-sidecar integration tests against the harness WireGuard peer.
# Usage: tests/priv/run.sh <test-name>...   (each name is a cargo test target in tests/)
set -eu

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <test-name>..." >&2
    exit 2
fi

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)

net=sb-priv-net
peer=sb-priv-peer
peer_ip=10.241.0.2
runner_ip=10.241.0.3
peer_endpoint="$peer_ip:51820"
keys_dir=/src/tests/harness/keys

cleanup() {
    docker rm -f "$peer" >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

docker build -q -t harness-vpn-server "$repo/tests/harness/vpn-server" >/dev/null

cleanup
docker network create --subnet 10.241.0.0/24 "$net" >/dev/null

docker run -d --name "$peer" \
    --cap-add NET_ADMIN \
    --sysctl net.ipv4.ip_forward=1 \
    --network "$net" --ip "$peer_ip" \
    -v "$repo/tests/harness/keys/server.conf:/etc/wireguard/wg0.conf:ro" \
    harness-vpn-server >/dev/null

waited=0
until docker exec "$peer" wg show wg0 >/dev/null 2>&1; do
    waited=$((waited + 1))
    if [ "$waited" -ge 60 ]; then
        echo "peer $peer did not come up within 60s" >&2
        docker logs "$peer" >&2 || true
        exit 1
    fi
    sleep 1
done

status=0
for name in "$@"; do
    echo "==> $name"
    if ! docker run --rm --privileged \
        --network "$net" --ip "$runner_ip" \
        -v "$repo:/src:ro" -w /src \
        -v sb-cargo:/usr/local/cargo/registry \
        -v sb-target:/target -e CARGO_TARGET_DIR=/target \
        -e SB_PEER_ENDPOINT="$peer_endpoint" \
        -e SB_KEYS_DIR="$keys_dir" \
        rust:1-bookworm \
        cargo test -p vpn-sidecar --locked --test "$name" -- --ignored --test-threads=1
    then
        echo "FAILED: $name" >&2
        status=1
    fi
done

exit "$status"
