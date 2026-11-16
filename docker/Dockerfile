# syntax=docker/dockerfile:1
# Product image for vpn-sidecar: a single static musl binary on FROM scratch.
# Build context is the repo root:
#   docker buildx build --platform linux/amd64 -f docker/Dockerfile -t vpn-sidecar:tag --load .
#
# The builder stage always runs on the build host's native platform (no QEMU)
# and cross-compiles to the target architecture with rust-lld.

FROM --platform=$BUILDPLATFORM rust:1-bookworm AS build

ARG TARGETARCH

# libclang: build-time only, needed by bindgen in rustables-sys.
# Linux kernel headers for the other architecture let bindgen parse
# <linux/netlink.h> etc. when targeting a foreign arch.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      libclang-dev \
      linux-libc-dev-amd64-cross \
      linux-libc-dev-arm64-cross \
 && rm -rf /var/lib/apt/lists/*

RUN case "$TARGETARCH" in \
      amd64) echo x86_64-unknown-linux-musl > /rust-target ;; \
      arm64) echo aarch64-unknown-linux-musl > /rust-target ;; \
      *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && rustup target add "$(cat /rust-target)"

WORKDIR /src
COPY . .

# Per-target linker and bindgen settings.
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    BINDGEN_EXTRA_CLANG_ARGS_x86_64_unknown_linux_musl="-I/usr/x86_64-linux-gnu/include" \
    BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_musl="-I/usr/aarch64-linux-gnu/include"

RUN T="$(cat /rust-target)" \
 && RUSTFLAGS="-C linker-flavor=ld.lld -C link-self-contained=yes" \
    cargo build --locked --release -p vpn-sidecar --target "$T" \
 && install -D -m 0755 "target/$T/release/vpn-sidecar" /out/vpn-sidecar

FROM scratch

COPY --from=build /out/vpn-sidecar /usr/local/bin/vpn-sidecar

ENV PATH=/usr/local/bin

ENTRYPOINT ["/usr/local/bin/vpn-sidecar"]
HEALTHCHECK CMD ["/usr/local/bin/vpn-sidecar", "health"]
