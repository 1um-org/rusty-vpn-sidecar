FROM rust:1.91-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM alpine:3.20
RUN apk add --no-cache wireguard-tools iproute2 iputils
COPY --from=builder /src/target/release/vpn-sidecar /usr/local/bin/vpn-sidecar
ENTRYPOINT ["/usr/local/bin/vpn-sidecar"]
