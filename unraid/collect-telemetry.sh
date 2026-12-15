#!/bin/bash
# Host-side daily snapshot. Never persist raw Docker logs or WireGuard peer data.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
root=/mnt/user/appdata/rusty-vpn-telemetry
name=rusty-vpn-sidecar
mountpoint -q /mnt/user && [[ -d /mnt/user/appdata ]] || exit 1
mkdir -p "$root"
[[ ! -L $root ]] || exit 1
exec 9>/var/run/rusty-vpn-telemetry.lock
flock -n 9 || exit 0
now=$(date +%s)
day=$(date +%F)
tmp=$(mktemp "$root/.snapshot.XXXXXXXX")
trap 'unlink "$tmp"' EXIT
inspect() { timeout 15 docker inspect -f "$1" "$2"; }
info=$(inspect '{{.State.Pid}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}unknown{{end}} {{.RestartCount}} {{.State.StartedAt}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$name")
read -r pid status health restarts start rev <<< "$info"
[[ $rev =~ ^[a-f0-9]{40}$ ]] || rev=unknown
uptime=null age=null rx=null tx=null shared=null port=false
if [[ $status == running && $pid -gt 0 ]]; then
    uptime=$((now-$(date -d "$start" +%s)))
    ns=$(readlink "/proc/$pid/ns/net")
    [[ $ns != "$(readlink /proc/self/ns/net)" ]] || exit 1
    wg_metric() { timeout 10 nsenter -t "$pid" -n wg show wg0 "$1" 2>/dev/null; }
    if seconds=$(wg_metric latest-handshakes | awk -v now="$now" '$2>latest {latest=$2} END {if (latest) print now-latest}'); then
        age=${seconds:-null}
    fi
    if stats=$(wg_metric transfer | awk '{rx+=$2; tx+=$3} END {if(NR) printf "%.0f %.0f",rx,tx}'); then
        if [[ -n $stats ]]; then read -r rx tx <<< "$stats"; fi
    fi
    if [[ -s /proc/$pid/root/run/vpn/forwarded_port ]]; then port=true; fi
    if other=$(inspect '{{.State.Pid}}' rusty-transmission 2>/dev/null) && [[ $other -gt 0 ]]; then
        shared=false
        if [[ $(readlink "/proc/$other/ns/net") == "$ns" ]]; then shared=true; fi
    fi
    [[ $(inspect '{{.State.Pid}}' "$name") == "$pid" ]] || exit 1
fi
events=null
if counts=$(timeout 60 docker logs --since "$((now-86400))" --until "$now" "$name" 2>&1 |
    awk '/handshake stale/{stale++} /re-establish failed/{fail++}
         /PIA port forwarding failed/{pf++} /delete stale wg0/{starts++}
         END {printf "[%d,%d,%d,%d]", stale,fail,pf,starts}'); then
    events=$counts
fi
jq -n --arg revision "$rev" --arg status "$status" --arg health "$health" \
    --argjson now "$now" --argjson restarts "$restarts" --argjson uptime "$uptime" \
    --argjson age "$age" --argjson rx "$rx" --argjson tx "$tx" --argjson port "$port" \
    --argjson shared "$shared" --argjson counts "$events" '{
    schema_version:1,captured_unix_s:$now,window_s:86400,revision:$revision,
    status:$status,health:$health,uptime_s:$uptime,docker_restart_count:$restarts,
    handshake_age_s:$age,wg_rx_bytes:$rx,wg_tx_bytes:$tx,port_file_present:$port,
    transmission_same_netns:$shared,log_counts: (if $counts==null then null else {
    stale_handshake:$counts[0],reestablish_failed:$counts[1],
    port_forward_failed:$counts[2],startup_cleanup:$counts[3]} end)}' > "$tmp"
mv -f "$tmp" "$root/$day.json"
trap - EXIT
