FROM alpine:3.20
RUN apk add --no-cache tcpdump curl bind-tools iproute2 iputils
CMD ["tcpdump", "-i", "eth0", "-U", "-n", "-Z", "root", "-w", "/pcap/eth0.pcap"]
