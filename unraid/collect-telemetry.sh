#!/bin/bash
# Host-side daily snapshot. Never persist raw Docker logs, IPs, ports, or WireGuard peer data.
set -euo pipefail
umask 077
export PATH="${TELEMETRY_PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"

root="${TELEMETRY_ROOT:-/mnt/user/appdata/rusty-vpn-telemetry}"
mount_root="${TELEMETRY_MOUNT:-/mnt/user}"
appdata_dir="${TELEMETRY_APPDATA:-/mnt/user/appdata}"
lock_file="${TELEMETRY_LOCK:-/var/run/rusty-vpn-telemetry.lock}"
proc_root="${TELEMETRY_PROC:-/proc}"
name="${TELEMETRY_CONTAINER:-rusty-vpn-sidecar}"
companion="${TELEMETRY_COMPANION:-rusty-transmission}"
window_s="${TELEMETRY_WINDOW_S:-86400}"

for tool in docker jq awk flock mountpoint timeout readlink mktemp chmod mv; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'rusty-vpn-telemetry: missing required tool: %s\n' "$tool" >&2; exit 1; }
done
[[ $window_s =~ ^[1-9][0-9]*$ ]] || { printf 'rusty-vpn-telemetry: invalid window_s\n' >&2; exit 1; }

mountpoint -q "$mount_root" && [[ -d "$appdata_dir" ]] || exit 1
mkdir -p "$root"
[[ ! -L "$root" ]] || exit 1
exec 9>"$lock_file"
flock -n 9 || exit 0

now="${TELEMETRY_NOW:-$(date +%s)}"
day="${TELEMETRY_DAY:-$(date +%F)}"
[[ $now =~ ^[1-9][0-9]*$ && $day =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || exit 1
[[ ! -L "$root/$day.json" ]] || exit 1

tmp=$(mktemp "$root/.snapshot.XXXXXXXX")
trap 'unlink "$tmp" 2>/dev/null || true' EXIT

parse_rfc3339() {
    awk -v ts="$1" 'BEGIN {
        if (ts !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9](\.[0-9]+)?(Z|[+-][0-9][0-9]:[0-9][0-9])$/) { print -1; exit }
        y=substr(ts,1,4)+0; mo=substr(ts,6,2)+0; d=substr(ts,9,2)+0
        hh=substr(ts,12,2)+0; mm=substr(ts,15,2)+0; ss=substr(ts,18,2)+0
        if (mo<1||mo>12||d<1||d>31||hh>23||mm>59||ss>60) { print -1; exit }
        tz=ts; sub(/^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9](\.[0-9]+)?/, "", tz)
        sign=0; oh=0; om=0
        if (tz != "Z") { sign=(substr(tz,1,1)=="+")?1:-1; oh=substr(tz,2,2)+0; om=substr(tz,5,2)+0 }
        if (mo<=2) y--
        era=int(y/400); yoe=y-era*400
        doy=int((153*(mo+(mo>2?-3:9))+2)/5)+d-1
        doe=yoe*365+int(yoe/4)-int(yoe/100)+doy
        days=era*146097+doe-719468
        printf "%.0f\n", days*86400+hh*3600+mm*60+ss-sign*(oh*3600+om*60)
    }'
}

inspect() { timeout 15 docker inspect -f "$1" "$2"; }
info=$(inspect '{{.State.Pid}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}unknown{{end}} {{.RestartCount}} {{.State.StartedAt}} {{.Created}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$name")
read -r pid status health restarts start created rev <<< "$info"
[[ $pid =~ ^[0-9]+$ && $restarts =~ ^[0-9]+$ && -n $status && -n $health ]] || exit 1
[[ $rev =~ ^[a-f0-9]{40}$ ]] || rev=unknown
created_s=$(parse_rfc3339 "$created")

pf_enabled=null
port_file=/run/vpn/forwarded_port
if env_lines=$(inspect '{{range .Config.Env}}{{println .}}{{end}}' "$name" 2>/dev/null); then
    has_pia=0; vpn_mode=""; pf_flag=""
    while IFS= read -r kv; do
        case "$kv" in
            VPN_MODE=*) vpn_mode=${kv#VPN_MODE=} ;;
            PIA_PF_ENABLED=*) pf_flag=${kv#PIA_PF_ENABLED=}; has_pia=1 ;;
            PIA_PORT_FILE=*) pf_path=${kv#PIA_PORT_FILE=}; [[ $pf_path == /* && $pf_path != *..* ]] && port_file=$pf_path; has_pia=1 ;;
            PIA_*=*) has_pia=1 ;;
        esac
    done <<< "$env_lines"
    if [[ $vpn_mode == static || ( -z $vpn_mode && $has_pia -eq 0 ) ]]; then
        pf_enabled=false
    else
        case "$pf_flag" in
            [Ff][Aa][Ll][Ss][Ee]) pf_enabled=false ;;
            *) pf_enabled=true ;;
        esac
    fi
fi

have_wg_tools=0
if command -v nsenter >/dev/null 2>&1 && command -v wg >/dev/null 2>&1; then
    have_wg_tools=1
fi

uptime=null hs_state=null hs_age=null healthy=null rx=null tx=null
shared=null port=null rss_kib=null fd_count=null
hs_latest=0 live_state_raw="" live_read_err=0

if [[ $status == running && $pid -gt 0 ]]; then
    start_s=$(parse_rfc3339 "$start")
    if [[ $start_s -ge 0 && $now -ge $start_s ]]; then
        uptime=$((now - start_s))
    fi
    ns=$(readlink "$proc_root/$pid/ns/net")
    [[ $ns != "$(readlink "$proc_root/self/ns/net")" ]] || exit 1

    if [[ -r "$proc_root/$pid/status" ]]; then
        if v=$(awk '/^VmRSS:/ {print $2; exit}' "$proc_root/$pid/status") && [[ $v =~ ^[0-9]+$ ]]; then
            rss_kib=$v
        fi
    fi
    if [[ -d "$proc_root/$pid/fd" && -r "$proc_root/$pid/fd" ]]; then
        if c=$(find "$proc_root/$pid/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d '[:space:]') && [[ $c =~ ^[0-9]+$ ]]; then
            fd_count=$c
        fi
    fi

    if [[ $have_wg_tools -eq 1 ]]; then
        if hs_out=$(timeout 10 nsenter -t "$pid" -n wg show wg0 latest-handshakes 2>/dev/null); then
            hs_latest=$(printf '%s\n' "$hs_out" | awk '$2+0 > latest {latest=$2+0} END {printf "%.0f", latest+0}')
            if [[ $hs_latest -eq 0 ]]; then
                live_state_raw=never; hs_state='"never"'; hs_age=null; healthy=false
            elif (( hs_latest > now + 5 )); then
                live_state_raw=clock_skew; hs_state='"clock_skew"'; hs_age=null; healthy=false
            elif (( now - hs_latest <= 180 )); then
                live_state_raw=fresh; hs_state='"fresh"'
                hs_age=$(( now > hs_latest ? now - hs_latest : 0 ))
                healthy=true
            else
                live_state_raw=stale; hs_state='"stale"'
                hs_age=$(( now - hs_latest ))
                healthy=false
            fi
        else
            if ifaces=$(timeout 10 nsenter -t "$pid" -n wg show interfaces 2>/dev/null) && ! printf '%s\n' "$ifaces" | grep -qw wg0; then
                live_state_raw=missing; hs_state='"missing"'; hs_age=null; healthy=false
            else
                live_read_err=1
            fi
        fi
    fi
    if [[ -r "$proc_root/$pid/net/dev" ]]; then
        if stats=$(awk '
            {
                sub(/^[[:space:]]+/, "")
                if ($0 ~ /^wg0:/) {
                    sub(/^wg0:[[:space:]]*/, "")
                    printf "%.0f %.0f", $1+0, $9+0
                    exit
                }
            }' "$proc_root/$pid/net/dev"); then
            if [[ -n $stats ]]; then read -r rx tx <<< "$stats"; fi
        fi
    fi

    if [[ $pf_enabled == true ]]; then
        port=false
        if [[ -s "$proc_root/$pid/root$port_file" ]]; then port=true; fi
    fi
    if other=$(inspect '{{.State.Pid}}' "$companion" 2>/dev/null) && [[ $other =~ ^[1-9][0-9]*$ ]]; then
        shared=false
        if [[ $(readlink "$proc_root/$other/ns/net" 2>/dev/null || true) == "$ns" ]]; then shared=true; fi
    fi
    [[ $(inspect '{{.State.Pid}}' "$name") == "$pid" ]] || exit 1
fi

window_start=$(( now > window_s ? now - window_s : 0 ))
transitions=$(timeout 60 docker logs --timestamps --until "$now" "$name" 2>&1 |
    awk -v now="$now" -v wstart="$window_start" -v created="$created_s" \
        -v live_state="$live_state_raw" -v live_latest="$hs_latest" -v live_err="$live_read_err" '
    function parse_ts(ts,    y,mo,d,hh,mm,ss,tz,sign,oh,om,era,yoe,doy,doe,days) {
        if (ts !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9](\.[0-9]+)?(Z|[+-][0-9][0-9]:[0-9][0-9])$/) return -1
        y=substr(ts,1,4)+0; mo=substr(ts,6,2)+0; d=substr(ts,9,2)+0
        hh=substr(ts,12,2)+0; mm=substr(ts,15,2)+0; ss=substr(ts,18,2)+0
        if (mo<1||mo>12||d<1||d>31||hh>23||mm>59||ss>60) return -1
        tz=ts; sub(/^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9](\.[0-9]+)?/, "", tz)
        sign=0; oh=0; om=0
        if (tz != "Z") { sign=(substr(tz,1,1)=="+")?1:-1; oh=substr(tz,2,2)+0; om=substr(tz,5,2)+0 }
        if (mo<=2) y--
        era=int(y/400); yoe=y-era*400
        doy=int((153*(mo+(mo>2?-3:9))+2)/5)+d-1
        doe=yoe*365+int(yoe/4)-int(yoe/100)+doy
        days=era*146097+doe-719468
        return days*86400+hh*3600+mm*60+ss-sign*(oh*3600+om*60)
    }
    function open_outage(ts) { if (!outage_open) { outage_open=1; outage_start=ts } }
    function close_outage(ts, in_win,    eff, dur) {
        if (outage_open) {
            if (in_win) {
                eff=(outage_start>wstart)?outage_start:wstart
                dur=(ts>eff)?(ts-eff):0
                unhealthy_total+=dur
                if (dur>longest) longest=dur
                fresh_recoveries++
            }
            outage_open=0; outage_start=0
        }
        in_stale=0; exh_latched=0; pf_latched=0
    }
    {
        if (NF == 0) next
        ts=parse_ts($1)
        if (ts < 0) { bad_ts=1; next }
        if (!have_earliest || ts < earliest) { earliest=ts; have_earliest=1 }
        msg=$0; sub(/^[^ ]+ +/, "", msg)
        in_win=(ts >= wstart)
        if (index(msg, "delete stale wg0") > 0) {
            exh_latched=0; pf_latched=0; next
        }
        if (index(msg, "apply drop-all firewall") > 0 || index(msg, "startup complete") > 0) {
            exh_latched=0; pf_latched=0; next
        }
        if (index(msg, "handshake fresh, tunnel recovered") > 0) {
            close_outage(ts, in_win); next
        }
        if (index(msg, "handshake stale") > 0) {
            if (!in_stale) { in_stale=1; if (in_win) stale_episodes++ }
            open_outage(ts); next
        }
        if (index(msg, "re-establish failed") > 0 || index(msg, "wg0 recreated") > 0) {
            next
        }
        if (index(msg, "handshake check failed") > 0) {
            if (in_win) read_errors++; next
        }
        if (index(msg, "wg0 missing") > 0) {
            if (in_win) missing_iface++
            open_outage(ts); next
        }
        is_top=(index(msg, "vpn-sidecar: error:") > 0 || msg ~ /^error:/)
        if ((index(msg, "no WireGuard handshake after") > 0 && index(msg, "re-establish attempts") > 0) || index(msg, "tunnel flapping (") > 0 || index(msg, "tunnel data plane dead") > 0) {
            if (!is_top || !exh_latched) { if (in_win) exhausted++ }
            exh_latched=1; open_outage(ts); next
        }
        if (index(msg, "PIA port forwarding firewall rollback failed") > 0) {
            if (!is_top || !pf_latched) { if (in_win) pf_rollback++ }
            pf_latched=1; next
        }
    }
    END {
        if (live_err+0 > 0) read_errors++
        if (live_state == "fresh") {
            if (outage_open) {
                close_ts=(live_latest+0 >= outage_start && live_latest+0 <= now) ? live_latest+0 : now
                close_outage(close_ts, 1)
            }
        } else if (live_state == "stale" || live_state == "clock_skew") {
            if (!in_stale) { stale_episodes++; in_stale=1 }
            open_outage(now)
        } else if (live_state == "missing") {
            if (!outage_open) { missing_iface++; open_outage(now) }
        }
        if (outage_open) {
            eff=(outage_start>wstart)?outage_start:wstart
            dur=(now>eff)?(now-eff):0
            unhealthy_total+=dur
            if (dur>longest) longest=dur
        }
        partial=(bad_ts || created+0 < 0 || created+0 > wstart || !have_earliest || earliest > wstart) ? "true" : "false"
        printf "{\"stale_episodes\":%.0f,\"fresh_recoveries\":%.0f,\"unhealthy_secs_total\":%.0f,\"longest_outage_secs\":%.0f,\"open_outage\":%s,\"handshake_read_errors\":%.0f,\"missing_interface\":%.0f,\"exhausted_retries\":%.0f,\"pf_rollback_failures\":%.0f,\"partial_log_coverage\":%s}\n",
            stale_episodes+0, fresh_recoveries+0, unhealthy_total+0, longest+0,
            (outage_open?"true":"false"), read_errors+0, missing_iface+0,
            exhausted+0, pf_rollback+0, partial
    }')

jq -n --arg revision "$rev" --arg status "$status" --arg health "$health" \
    --argjson now "$now" --argjson window "$window_s" --argjson restarts "$restarts" \
    --argjson uptime "$uptime" --argjson hs_state "$hs_state" --argjson age "$hs_age" \
    --argjson healthy "$healthy" --argjson rx "$rx" --argjson tx "$tx" \
    --argjson pf_enabled "$pf_enabled" --argjson port "$port" --argjson shared "$shared" \
    --argjson rss_kib "$rss_kib" --argjson fd_count "$fd_count" \
    --argjson transitions "$transitions" '{
    schema_version:2,captured_unix_s:$now,window_s:$window,revision:$revision,
    status:$status,health:$health,uptime_s:$uptime,docker_restart_count:$restarts,
    handshake_state:$hs_state,handshake_age_s:$age,healthy:$healthy,
    wg_rx_bytes:$rx,wg_tx_bytes:$tx,pf_enabled:$pf_enabled,port_file_present:$port,
    transmission_same_netns:$shared,process_rss_kib:$rss_kib,process_fd_count:$fd_count,
    transitions:$transitions}' > "$tmp"

jq -e '
    def nnint: (type == "number" and . >= 0 and floor == .);
    def nnint_or_null: (. == null or nnint);
    def bool_or_null: (. == null or type == "boolean");
    type == "object"
    and (keys | sort) == [
        "captured_unix_s","docker_restart_count","handshake_age_s","handshake_state",
        "health","healthy","pf_enabled","port_file_present","process_fd_count",
        "process_rss_kib","revision","schema_version","status","transitions",
        "transmission_same_netns","uptime_s","wg_rx_bytes","wg_tx_bytes","window_s"
    ]
    and .schema_version == 2
    and (.captured_unix_s | nnint and . > 0)
    and (.window_s | nnint and . > 0)
    and (.status | type == "string" and length > 0)
    and (.health | type == "string" and length > 0)
    and (.revision | type == "string" and (. == "unknown" or test("^[a-f0-9]{40}$")))
    and (.docker_restart_count | nnint)
    and (.uptime_s | nnint_or_null)
    and (.wg_rx_bytes | nnint_or_null)
    and (.wg_tx_bytes | nnint_or_null)
    and (.process_rss_kib | nnint_or_null)
    and (.process_fd_count | nnint_or_null)
    and (.pf_enabled | bool_or_null)
    and ((.pf_enabled == false and .port_file_present == null) or (.pf_enabled != false and (.port_file_present | bool_or_null)))
    and (.transmission_same_netns | bool_or_null)
    and (
        (.handshake_state == null and .handshake_age_s == null and .healthy == null)
        or (.handshake_state == "fresh" and .healthy == true and (.handshake_age_s | nnint and . <= 180))
        or (.handshake_state == "stale" and .healthy == false and (.handshake_age_s | nnint and . >= 181))
        or ((.handshake_state == "never" or .handshake_state == "missing" or .handshake_state == "clock_skew") and .healthy == false and .handshake_age_s == null)
    )
    and (.transitions | type == "object"
        and (keys | sort) == [
            "exhausted_retries","fresh_recoveries","handshake_read_errors",
            "longest_outage_secs","missing_interface","open_outage",
            "partial_log_coverage","pf_rollback_failures","stale_episodes",
            "unhealthy_secs_total"
        ]
        and (.stale_episodes | nnint)
        and (.fresh_recoveries | nnint)
        and (.unhealthy_secs_total | nnint)
        and (.longest_outage_secs | nnint)
        and (.open_outage | type == "boolean")
        and (.handshake_read_errors | nnint)
        and (.missing_interface | nnint)
        and (.exhausted_retries | nnint)
        and (.pf_rollback_failures | nnint)
        and (.partial_log_coverage | type == "boolean")
        and .longest_outage_secs <= .unhealthy_secs_total
        and .unhealthy_secs_total <= $window_cap
    )
    and ([.. | strings | test("[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+")] | any | not)
' --argjson window_cap "$window_s" "$tmp" >/dev/null

chmod 0600 "$tmp"
mv -f "$tmp" "$root/$day.json"
trap - EXIT
