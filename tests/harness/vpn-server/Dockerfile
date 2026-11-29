FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
RUN apk add --no-cache wireguard-tools iptables iproute2 tcpdump
HEALTHCHECK CMD ["wg", "show", "wg0"]
CMD ["sh", "-c", "wg-quick up /etc/wireguard/wg0.conf && exec sleep infinity"]
