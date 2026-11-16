# Test-only runner image for privileged vpn-sidecar tests (not shipped).
FROM rust:1-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends libclang-dev nftables iputils-ping \
    && rm -rf /var/lib/apt/lists/*
