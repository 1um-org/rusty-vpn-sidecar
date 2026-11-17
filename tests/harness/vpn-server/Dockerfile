FROM alpine:3.20
RUN apk add --no-cache wireguard-tools iptables iproute2 tcpdump
HEALTHCHECK CMD ["wg", "show", "wg0"]
CMD ["sh", "-c", "wg-quick up /etc/wireguard/wg0.conf && exec sleep infinity"]
