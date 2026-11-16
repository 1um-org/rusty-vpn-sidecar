FROM rust:1.91-alpine AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM alpine:3.20
COPY --from=builder /src/target/release/fakenet /usr/local/bin/fakenet
ENTRYPOINT ["/usr/local/bin/fakenet"]
