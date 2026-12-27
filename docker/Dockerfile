# syntax=docker/dockerfile:1
# Product image for vpn-sidecar: a single static musl binary on FROM scratch.
# Build context is the repo root:
#   docker buildx build --platform linux/amd64 -f docker/Dockerfile -t vpn-sidecar:tag --load .
#
# The builder stage always runs on the build host's native platform (no QEMU)
# and cross-compiles to the target architecture with rust-lld.

FROM --platform=$BUILDPLATFORM rust:1-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS build

ARG TARGETARCH
ARG VCS_REF=unknown

RUN case "$TARGETARCH" in \
      amd64) echo x86_64-unknown-linux-musl > /rust-target ;; \
      arm64) echo aarch64-unknown-linux-musl > /rust-target ;; \
      *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && rustup target add "$(cat /rust-target)"

WORKDIR /src
COPY . .

# Per-target linker settings.
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld

RUN T="$(cat /rust-target)" \
 && VPN_SIDECAR_REVISION="$VCS_REF" RUSTFLAGS="-C linker-flavor=ld.lld -C link-self-contained=yes" \
    cargo build --locked --release -p vpn-sidecar --target "$T" \
 && install -D -m 0755 "target/$T/release/vpn-sidecar" /out/vpn-sidecar

FROM scratch

ARG VCS_REF=unknown
LABEL org.opencontainers.image.revision=$VCS_REF

COPY --from=build /out/vpn-sidecar /usr/local/bin/vpn-sidecar

ENV PATH=/usr/local/bin

ENTRYPOINT ["/usr/local/bin/vpn-sidecar"]
HEALTHCHECK CMD ["/usr/local/bin/vpn-sidecar", "health"]
