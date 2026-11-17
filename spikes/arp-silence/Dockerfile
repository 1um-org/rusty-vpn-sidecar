# The spike's scripts (entrypoint.sh, ruleset.nft) were removed on 2026-11-17; they live in git history.
# Spike S2.1 (test-only). Derived from the leaky control image; adds nftables and a wrapper.
# Build: docker build --build-arg VARIANT=A -t vpn-sidecar-spike-a:dev spikes/arp-silence
#        (VARIANT = A | B | C)
FROM vpn-sidecar-control:dev
ARG VARIANT=A
RUN apk add --no-cache nftables
COPY ruleset.nft /spike/ruleset.nft
COPY entrypoint.sh /spike/entrypoint.sh
RUN chmod 0755 /spike/entrypoint.sh
ENV SPIKE_VARIANT=${VARIANT}
ENTRYPOINT ["/spike/entrypoint.sh"]
