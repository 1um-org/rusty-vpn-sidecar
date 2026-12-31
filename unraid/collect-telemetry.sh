#!/bin/bash
# Host-side daily/hourly VPN snapshot. Never persist raw Docker logs, IPs, ports, or WireGuard peer data.
set -euo pipefail
umask 077
export PATH="${TELEMETRY_PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"

SCHEMA_VERSION=3
MODE="${TELEMETRY_MODE:-daily}"
SELFTEST_DIR=""
ACTIVE_TMP=""

usage() {
    cat <<'EOF'
Usage: collect-telemetry.sh [--mode daily|hourly] [--selftest <tmpdir>]
EOF
}

while (( $# > 0 )); do
    case "$1" in
        --mode)
            (( $# >= 2 )) || { printf 'rusty-vpn-telemetry: --mode requires an argument\n' >&2; exit 2; }
            MODE="$2"
            shift 2
            ;;
        --selftest)
            (( $# >= 2 )) || { printf 'rusty-vpn-telemetry: --selftest requires a directory argument\n' >&2; exit 2; }
            SELFTEST_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'rusty-vpn-telemetry: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$MODE" in
    daily|hourly) ;;
    *)
        printf 'rusty-vpn-telemetry: invalid --mode %s (expected daily or hourly)\n' "$MODE" >&2
        exit 2
        ;;
esac

cleanup_tmp() {
    if [[ -n "${ACTIVE_TMP:-}" ]]; then
        unlink "$ACTIVE_TMP" 2>/dev/null || rm -f "$ACTIVE_TMP" 2>/dev/null || true
        ACTIVE_TMP=""
    fi
}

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

read_safe_state() {
    local file=$1
    [[ -f $file && ! -L $file ]] || return 0
    # Bound consumption even if a writer appends while the file is read.
    head -c 65536 "$file"
}

read_counter_state() {
    local dir=$1
    if [[ -n $dir ]]; then
        read_safe_state "$dir/wg-counters.json" |
            jq -ce 'select(type == "object" and (keys | sort) ==
                ["cumulative_rx_bytes","cumulative_tx_bytes","generation","last_rx_bytes","last_tx_bytes"]
                and all(.[]; type == "number" and . >= 0 and floor == .))' 2>/dev/null || printf '{}'
    else
        printf '{}'
    fi
}

run_collect() {
    export PATH="${TELEMETRY_PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"
    local root="${TELEMETRY_ROOT:-/mnt/user/appdata/rusty-vpn-telemetry}"
    local mount_root="${TELEMETRY_MOUNT:-/mnt/user}"
    local appdata_dir="${TELEMETRY_APPDATA:-/mnt/user/appdata}"
    local lock_file="${TELEMETRY_LOCK:-/var/run/rusty-vpn-telemetry.lock}"
    local proc_root="${TELEMETRY_PROC:-/proc}"
    local name="${TELEMETRY_CONTAINER:-rusty-vpn-sidecar}"
    local companion="${TELEMETRY_COMPANION:-rusty-transmission}"
    local default_window_s=86400
    if [[ "$MODE" == "hourly" ]]; then
        default_window_s=3600
    fi
    local window_s="${TELEMETRY_WINDOW_S:-$default_window_s}"

    local tool
    for tool in docker jq awk flock mountpoint timeout readlink mktemp chmod mv; do
        command -v "$tool" >/dev/null 2>&1 || { printf 'rusty-vpn-telemetry: missing required tool: %s\n' "$tool" >&2; return 1; }
    done
    [[ $window_s =~ ^[1-9][0-9]*$ ]] || { printf 'rusty-vpn-telemetry: invalid window_s\n' >&2; return 1; }

    mountpoint -q "$mount_root" && [[ -d "$appdata_dir" ]] || return 1
    mkdir -p "$root"
    [[ ! -L "$root" ]] || return 1
    exec 9>"$lock_file"
    flock -w 30 9 || return 0

    local now="${TELEMETRY_NOW:-$(date +%s)}"
    local day="${TELEMETRY_DAY:-$(date +%F)}"
    [[ $now =~ ^[1-9][0-9]*$ && $day =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || return 1
    local utc_date utc_hour
    read -r utc_date utc_hour < <(awk -v ts="$now" 'BEGIN {
        days=int(ts/86400); sec_of_day=ts - days*86400
        hh=int(sec_of_day/3600)
        z=days+719468
        era=int(z/146097); doe=z-era*146097
        yoe=int((doe-int(doe/1460)+int(doe/36524)-int(doe/146096))/365)
        y=yoe+era*400; doy=doe-(365*yoe+int(yoe/4)-int(yoe/100))
        mp=int((5*doy+2)/153); d=doy-int((153*mp+2)/5)+1
        m=mp+(mp<10?3:-9); if (m<=2) y++
        printf "%04d-%02d-%02d %02d\n", y, m, d, hh
    }')

    local out_dir out_file
    if [[ "$MODE" == "hourly" ]]; then
        [[ ! -L "$root/snapshots" ]] || return 1
        out_dir="$root/snapshots/$utc_date"
        mkdir -p "$out_dir"
        [[ ! -L "$root/snapshots" && ! -L "$out_dir" ]] || return 1
        # Same-hour reruns overwrite THH.json atomically only after validation passes.
        out_file="$out_dir/${utc_date}T${utc_hour}.json"
    else
        out_dir="$root"
        out_file="$root/$day.json"
    fi
    [[ ! -L "$out_file" ]] || return 1

    local tmp
    tmp=$(mktemp "$out_dir/.snapshot.XXXXXXXX")
    ACTIVE_TMP="$tmp"
    if [[ -z "$SELFTEST_DIR" ]]; then
        trap cleanup_tmp EXIT
    fi

    inspect() { timeout 15 docker inspect -f "$1" "$2"; }
    local info pid status health restarts start created rev
    info=$(inspect '{{.State.Pid}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}unknown{{end}} {{.RestartCount}} {{.State.StartedAt}} {{.Created}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$name")
    read -r pid status health restarts start created rev <<< "$info"
    [[ $pid =~ ^[0-9]+$ && $restarts =~ ^[0-9]+$ && -n $status && -n $health ]] || return 1
    [[ $rev =~ ^[a-f0-9]{40}$ ]] || rev=unknown
    local created_s
    created_s=$(parse_rfc3339 "$created")

    local pf_enabled=null
    local port_file=/run/vpn/forwarded_port
    local configured_state_dir=""
    local runtime_dir=/var/lib/vpn-sidecar
    local runtime_dir_set=0
    local env_lines has_pia vpn_mode pf_flag kv pf_path
    if env_lines=$(inspect '{{range .Config.Env}}{{println .}}{{end}}' "$name" 2>/dev/null); then
        has_pia=0; vpn_mode=""; pf_flag=""
        while IFS= read -r kv; do
            case "$kv" in
                VPN_MODE=*) vpn_mode=${kv#VPN_MODE=} ;;
                PIA_PF_ENABLED=*) pf_flag=${kv#PIA_PF_ENABLED=}; has_pia=1 ;;
                PIA_PORT_FILE=*) pf_path=${kv#PIA_PORT_FILE=}; [[ $pf_path == /* && $pf_path != *..* ]] && port_file=$pf_path; has_pia=1 ;;
                VPN_TELEMETRY_DIR=*) configured_state_dir=${kv#VPN_TELEMETRY_DIR=} ;;
                VPN_TELEMETRY_RUNTIME_DIR=*) runtime_dir=${kv#VPN_TELEMETRY_RUNTIME_DIR=}; runtime_dir_set=1 ;;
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

    local have_wg_tools=0
    if command -v nsenter >/dev/null 2>&1 && command -v wg >/dev/null 2>&1; then
        have_wg_tools=1
    fi

    local uptime=null hs_state=null hs_age=null healthy=false rx=null tx=null
    local handshake_fresh=false data_plane_healthy=true pf_lease_valid=null daemon_port_match=null
    local state_dir="${TELEMETRY_STATE_DIR:-}"
    local counter_state='{}'
    local counter_state_read=0
    local active_start=null
    local shared=null port=null rss_kib=null fd_count=null
    local hs_latest=0 live_state_raw="" live_read_err=0
    local start_s ns v c hs_out ifaces container_root fallback stats other marker_dir marker native live
    local native_pf native_port native_rev wireguard

    if [[ $status == running && $pid -gt 0 ]]; then
        start_s=$(parse_rfc3339 "$start")
        if [[ $start_s -ge 0 && $now -ge $start_s ]]; then
            uptime=$((now - start_s))
        fi
        ns=$(readlink "$proc_root/$pid/ns/net")
        [[ $ns != "$(readlink "$proc_root/self/ns/net")" ]] || return 1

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
        container_root="$proc_root/$pid/root"
        if [[ $runtime_dir != /* || $runtime_dir == *..* ]]; then
            runtime_dir=/var/lib/vpn-sidecar
            runtime_dir_set=0
        fi
        if [[ -z $state_dir ]]; then
            if [[ $configured_state_dir != /* || $configured_state_dir == *..* ]]; then
                configured_state_dir=${port_file%/*}
            fi
            state_dir="$container_root$configured_state_dir"
            fallback="$container_root$runtime_dir"
            if [[ "$fallback/telemetry-events.jsonl" -nt "$state_dir/telemetry-events.jsonl" ||
                  ( ! -f "$state_dir/telemetry-events.jsonl" && ! -f "$state_dir/wg-counters.json" ) ]]; then
                state_dir="$container_root$runtime_dir"
            fi
        fi
        # Read persisted wg-counters.json before live /proc/<pid>/net/dev so a
        # concurrent supervisor checkpoint between the two reads cannot look like a reset.
        counter_state=$(read_counter_state "$state_dir")
        counter_state_read=1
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
        for marker_dir in "$runtime_dir" $([[ $runtime_dir_set -eq 0 && -n ${port_file%/*} ]] && printf '%s\n' "${port_file%/*}"); do
            marker="$container_root$marker_dir/data-plane-degraded"
            if [[ -f $marker && ! -L $marker ]]; then
                data_plane_healthy=false
                break
            fi
        done
        if native=$(timeout 10 docker exec "$name" vpn-sidecar telemetry 2>/dev/null) &&
            live=$(jq -er --argjson schema "$SCHEMA_VERSION" '
                def b: . == null or type == "boolean";
                select(.schema_version == $schema and (.handshake_fresh | type == "boolean")
                    and (.data_plane_healthy | type == "boolean")
                    and (.pf_enabled | b) and (.pf_lease_valid | b)
                    and (.port_file_present | b) and (.daemon_port_match | b)
                    and (.active_outage_started_unix_s | . == null or (type == "number" and . >= 0 and floor == .))
                    and (.revision | type == "string" and (. == "unknown" or test("^[a-f0-9]{40}$"))))
                | [.data_plane_healthy,.pf_enabled,.pf_lease_valid,.port_file_present,
                    .daemon_port_match,.active_outage_started_unix_s,.revision] | map(tostring) | join(" ")
            ' <<< "$native" 2>/dev/null); then
            read -r data_plane_healthy native_pf pf_lease_valid native_port daemon_port_match active_start native_rev <<< "$live"
            if [[ $pf_enabled == null || $native_pf != null ]]; then pf_enabled=$native_pf; fi
            if [[ $port == null || $native_port != null ]]; then port=$native_port; fi
            if [[ $rev == unknown ]]; then rev=$native_rev; fi
            if [[ $active_start != null && $active_start -gt $now ]]; then active_start=$now; fi
            if [[ $hs_state == null ]] && wireguard=$(jq -er '
                def age: type == "number" and . >= 0 and floor == .;
                select(
                    (.handshake_fresh and .handshake_state == "fresh" and (.handshake_age_s | age and . <= 180))
                    or ((.handshake_fresh|not) and .handshake_state == "stale" and (.handshake_age_s | age and . > 180))
                    or ((.handshake_fresh|not) and (.handshake_state | IN("never","missing","clock_skew")) and .handshake_age_s == null)
                )
                | [.handshake_state,.handshake_age_s] | map(tostring) | join(" ")
            ' <<< "$native"); then
                read -r live_state_raw hs_age <<< "$wireguard"
                hs_state="\"$live_state_raw\""
                live_read_err=0
                if [[ $hs_age != null && $hs_age -le $now ]]; then hs_latest=$((now - hs_age)); fi
            fi
        fi
        [[ $(inspect '{{.State.Pid}}' "$name") == "$pid" ]] || return 1
    fi

    if [[ $hs_state == '"fresh"' ]]; then handshake_fresh=true; fi
    healthy=false
    if [[ $handshake_fresh == true && $data_plane_healthy == true ]]; then healthy=true; fi

    if [[ $counter_state_read -eq 0 && -n $state_dir ]]; then
        counter_state=$(read_counter_state "$state_dir")
    fi
    counter_state=$(jq -cn --argjson saved "$counter_state" --argjson rx "$rx" --argjson tx "$tx" '
        if $rx == null or $tx == null then $saved
        elif $saved.generation == null then
            {generation:1,cumulative_rx_bytes:$rx,cumulative_tx_bytes:$tx,last_rx_bytes:$rx,last_tx_bytes:$tx}
        else
            ($rx < $saved.last_rx_bytes or $tx < $saved.last_tx_bytes) as $reset
            | {generation:($saved.generation + (if $reset then 1 else 0 end)),
               cumulative_rx_bytes:($saved.cumulative_rx_bytes + (if $reset then $rx else $rx - $saved.last_rx_bytes end)),
               cumulative_tx_bytes:($saved.cumulative_tx_bytes + (if $reset then $tx else $tx - $saved.last_tx_bytes end)),
               last_rx_bytes:$rx,last_tx_bytes:$tx}
        end')

    local window_start=$(( now > window_s ? now - window_s : 0 ))
    transition_rows() {
        local journal
        if [[ -n $state_dir ]]; then
            for journal in "$state_dir/telemetry-events.jsonl.1" "$state_dir/telemetry-events.jsonl"; do
                read_safe_state "$journal" | sed 's/^/P /'
            done
        fi
        # Read the retained window (including the prefix used to infer already open outages).
        if ! timeout 60 docker logs --timestamps --until "$now" "$name" 2>&1 | sed 's/^/L /'; then
            printf 'L invalid\n'
        fi
    }

    local transitions
    transitions=$(transition_rows | jq -Rrc '
    def nnint: type == "number" and . >= 0 and floor == .;
    def counts: . == null or nnint;
    def row($source; $stamp; $event):
        if ($event | startswith("outage_transition ")) then
            ($event | ltrimstr("outage_transition ") | try fromjson catch null) as $o
            | if ($o | type == "object"
                 and (.started_unix_s | nnint) and (.duration_s | nnint)
                 and (.detection_delay_s | counts)
                 and (.trigger | IN("stale_handshake","never_handshake","missing_wg0","rx_stall","pf_transient","pf_closed"))
                 and (.outcome | IN("recovered","gave_up","recreate_failed","pf_rollback_failed"))
                 and ([.reestablishes,.reestablish_failures,.pf_failures,.pf_transient_failures,.pf_closed_failures,.recreates] | all(.[]; counts)))
              then [$source,$stamp,"S",$o.started_unix_s,$o.duration_s,($o.detection_delay_s // 0),
                    $o.trigger,$o.outcome,($o.reestablishes // 0),($o.reestablish_failures // 0),
                    ($o.pf_failures // 0),($o.pf_transient_failures // -1),($o.pf_closed_failures // -1),($o.recreates // 0)] | @tsv
              else [$source,$stamp,"bad"] | @tsv end
        else [$source,$stamp,"O",$event] | @tsv end;
    if startswith("P ") then
        (.[2:] | try fromjson catch null) as $r
        | if ($r | type == "object" and (.ts | nnint) and (.event | type == "string"))
          then row("P"; $r.ts; $r.event) else "P	-1	bad" end
    elif startswith("L ") then
        (.[2:] | capture("^(?<stamp>[^ ]+) *(?<event>.*)$")) as $r
        | row("L"; $r.stamp; ($r.event | sub("^vpn-sidecar: "; "")))
    else empty end
' |
    awk -F '	' -v now="$now" -v wstart="$window_start" -v created="$created_s" \
        -v live_state="$live_state_raw" -v live_latest="$hs_latest" -v live_err="$live_read_err" \
        -v healthy="$healthy" -v active="$active_start" '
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
    function interval(start, stop,    i, lo, hi) {
        lo=(start>wstart)?start:wstart
        hi=(stop<now)?stop:now
        if (hi<=lo) return
        for (i in starts) {
            if (kept[i] && starts[i]<=hi && stops[i]>=lo) {
                if (starts[i]<lo) lo=starts[i]
                if (stops[i]>hi) hi=stops[i]
                kept[i]=0
            }
        }
        starts[++intervals]=lo; stops[intervals]=hi; kept[intervals]=1
    }
    function open_outage(ts) {
        if (!outage_open) { outage_open=1; outage_start=ts }
    }
    function close_outage(ts, in_win) {
        if (outage_open && in_win) {
            interval(outage_start, ts)
            fresh_recoveries++
        }
        outage_open=0; in_stale=0; exh_latched=0; pf_latched=0
    }
    function ordinary(ts, msg,    in_win,is_top,event,i,matched) {
        in_win=(ts>=wstart)
        if (msg=="coverage") return
        if (msg ~ /delete stale wg0|apply drop-all firewall|startup complete/) {
            if (outage_open) interval(outage_start, ts)
            outage_open=0; outage_start=0; in_stale=0; exh_latched=0; pf_latched=0
            return
        }
        if (msg ~ /handshake fresh, tunnel recovered|handshake fresh, tunnel established/) event="recover"
        else if (msg ~ /re-establishing tunnel/) event="attempt"
        else if (msg ~ /handshake stale/) event="stale"
        else if (msg ~ /re-establish failed/) event="failure"
        else if (msg ~ /handshake check failed/) { if (in_win) read_errors++; return }
        else if (msg ~ /wg0 missing/) event="missing"
        else if (msg ~ /tunnel flapping [(]|tunnel data plane dead|no WireGuard handshake after.*re-establish attempts/) event="exhausted"
        else if (msg ~ /PIA port forwarding firewall rollback failed/) event="rollback"
        else if (msg ~ /PIA port forwarding transient failure/) event="transient"
        else if (msg ~ /PIA port forwarding failed [(]closed[)]/) event="closed"
        else return
        for (i=1; i<=n; i++) {
            if (ts<detected[i]-1 || ts>ends[i]+(event=="rollback"||event=="exhausted")) continue
            if (event=="exhausted" && outcome[i]!="gave_up") continue
            if (event=="rollback" && outcome[i]!="pf_rollback_failed") continue
            if (!matched || ends[i]<ends[matched]) matched=i
        }
        if (matched) {
            if (in_win) seen[matched,event]++
            if (event=="exhausted") exh_latched=1
            if (event=="rollback") pf_latched=1
            return
        }
        if (event=="recover") close_outage(ts, in_win)
        if (event=="attempt" || event=="stale") {
            if (!in_stale && in_win) stale_episodes++
            in_stale=1; open_outage(ts)
        }
        if (event=="attempt" && in_win) attempts++
        if (event=="failure" && in_win) failures++
        if (event=="transient" && in_win) transient++
        if (event=="closed" && in_win) closed++
        if (event=="missing") { if (in_win) missing_iface++; open_outage(ts) }
        is_top=(msg ~ /^error:/)
        if (event=="exhausted") {
            if (!is_top || !exh_latched) { if (in_win) exhausted++; open_outage(ts) }
            exh_latched=1
        }
        if (event=="rollback") {
            if ((!is_top || !pf_latched) && in_win) pf_rollback++
            pf_latched=1
        }
    }
    function max(a,b){return a>b?a:b}
    {
        ts=($1=="P") ? $2+0 : parse_ts($2)
        if (ts<0 || $3=="bad") { if ($1=="P") bad_p=1; else bad_l=1; next }
        if (ts>now) next
        if ($1=="P" && ts>persisted_latest) persisted_latest=ts
        if ($1=="L" && (!have_earliest || ts<earliest)) { have_earliest=1; earliest=ts }
        if ($3=="O") {
            if ($1=="P" && $4=="coverage" && (!have_coverage || ts<coverage)) {have_coverage=1; coverage=ts}
            if ($4 ~ /delete stale wg0|apply drop-all firewall|startup complete|handshake|re-establish|wg0 missing|tunnel flapping|PIA port forwarding/) {
                count++; source[count]=$1; stamps[count]=ts; msg[count]=$4
            }
        } else {
            delay=($6<$5)?$6:$5
            if ($4+delay>ts) next
            id=$4 SUBSEP $5 SUBSEP $7 SUBSEP $8 SUBSEP $9 SUBSEP $11
            if (id in unique) next
            unique[id]=1
            starts_at[++n]=$4; ends[n]=ts; duration[n]=$5; detected[n]=$4+delay
            trigger[n]=$7; outcome[n]=$8; a[n]=$9; f[n]=$10; pf[n]=$11; pt[n]=$12; pc[n]=$13; recreated[n]=$14
        }
    }
    END {
        for (i=1; i<=count; i++) {
            if (source[i]=="P" && have_earliest && stamps[i]>=earliest) continue
            ordinary(stamps[i],msg[i])
        }
        for (i=1; i<=n; i++) {
            if (ends[i]<wstart) continue
            whole=(detected[i]>=wstart)
            interval(starts_at[i], (ends[i]<starts_at[i]+duration[i])?ends[i]:starts_at[i]+duration[i])
            if ((whole && (trigger[i]=="stale_handshake" || trigger[i]=="rx_stall")) || seen[i,"attempt"] || seen[i,"stale"]) stale_episodes++
            if (outcome[i]=="recovered" || seen[i,"recover"]) fresh_recoveries++
            if (outcome[i]=="gave_up") exhausted++
            if (outcome[i]=="pf_rollback_failed") pf_rollback++
            missing_iface+=max(whole*recreated[i], seen[i,"missing"])
            attempts+=max(whole*a[i], seen[i,"attempt"])
            failures+=max(whole*f[i], seen[i,"failure"])
            unseen=max(0,pf[i]-seen[i,"transient"]-seen[i,"closed"])
            if (pt[i]<0) pt[i]=seen[i,"transient"]+((trigger[i]=="pf_transient")?unseen:0)
            if (pc[i]<0) pc[i]=seen[i,"closed"]+((trigger[i]=="pf_closed")?unseen:0)
            transient+=max(whole*pt[i], seen[i,"transient"])
            closed+=max(whole*pc[i], seen[i,"closed"])
        }
        if (live_err+0 > 0) read_errors++
        if (active!="null") {
            outage_open=1; outage_start=active+0
        } else if (healthy=="true") {
            if (outage_open) {
                close_ts=(live_latest+0>=outage_start && live_latest+0<=now)?live_latest+0:now
                close_outage(close_ts, (close_ts>=wstart)?1:0)
            }
        } else if (live_state=="stale" || live_state=="clock_skew") {
            if (!in_stale) stale_episodes++
            if (!outage_open) {
                stale_at=(live_latest+0>0 && live_latest+181<=now)?live_latest+181:now
                open_outage(stale_at)
            }
        } else if (live_state=="missing") {
            if (!outage_open) missing_iface++
            open_outage(now)
        } else if (live_state=="never" || live_state=="fresh") open_outage(now)
        if (outage_open) interval(outage_start, now)
        for (i in starts) {
            if (!kept[i]) continue
            dur=stops[i]-starts[i]
            unhealthy_total+=dur
            if (dur>longest) longest=dur
            if (!have_last_interval || stops[i]>last_int_end) {
                have_last_interval=1; last_int_start=starts[i]; last_int_end=stops[i]
            }
        }
        have_cov=0
        if (!bad_l && created+0>=0 && have_earliest) {
            d_cov=max(wstart, max(created+0, earliest))
            have_cov=1; cov_start=d_cov
        }
        if (!bad_p && have_coverage && now-persisted_latest<=120) {
            p_cov=max(wstart, coverage)
            if (!have_cov || p_cov<cov_start) { have_cov=1; cov_start=p_cov }
        }
        if (have_cov) {
            if (cov_start>now) cov_start=now
            cov_secs=now-cov_start
            cov_start_json=sprintf("%.0f", cov_start)
        } else {
            cov_secs=0
            cov_start_json="null"
        }
        if (outage_open) {
            last_start_json=sprintf("%.0f", outage_start)
            last_end_json="null"
        } else if (have_last_interval) {
            last_start_json=sprintf("%.0f", last_int_start)
            last_end_json=sprintf("%.0f", last_int_end)
        } else {
            last_start_json="null"
            last_end_json="null"
        }
        partial=((bad_l || created+0<0 || created+0>wstart || !have_earliest || earliest>wstart) &&
            (bad_p || !have_coverage || coverage>wstart || now-persisted_latest>120)) ? "true" : "false"
        printf "{\"window_start_unix_s\":%.0f,\"window_end_unix_s\":%.0f,\"log_coverage_start_unix_s\":%s,\"log_coverage_secs\":%.0f,\"stale_episodes\":%.0f,\"fresh_recoveries\":%.0f,\"unhealthy_secs_total\":%.0f,\"longest_outage_secs\":%.0f,\"open_outage\":%s,\"last_outage_started_unix_s\":%s,\"last_outage_ended_unix_s\":%s,\"handshake_read_errors\":%.0f,\"missing_interface\":%.0f,\"exhausted_retries\":%.0f,\"pf_rollback_failures\":%.0f,\"reestablish_attempts\":%.0f,\"reestablish_failures\":%.0f,\"pf_transient_failures\":%.0f,\"pf_closed_failures\":%.0f,\"partial_log_coverage\":%s}\n",
            wstart+0, now+0, cov_start_json, cov_secs+0,
            stale_episodes+0, fresh_recoveries+0, unhealthy_total+0, longest+0, (outage_open?"true":"false"),
            last_start_json, last_end_json,
            read_errors+0, missing_iface+0, exhausted+0, pf_rollback+0, attempts+0, failures+0, transient+0, closed+0, partial
    }')

jq -n --arg revision "$rev" --arg status "$status" --arg health "$health" --arg utc_date "$utc_date" \
    --argjson now "$now" --argjson window "$window_s" --argjson restarts "$restarts" \
    --argjson uptime "$uptime" --argjson hs_state "$hs_state" --argjson age "$hs_age" \
    --argjson healthy "$healthy" --argjson rx "$rx" --argjson tx "$tx" \
    --argjson pf_enabled "$pf_enabled" --argjson port "$port" --argjson shared "$shared" \
    --argjson rss_kib "$rss_kib" --argjson fd_count "$fd_count" \
    --argjson schema "$SCHEMA_VERSION" --argjson handshake_fresh "$handshake_fresh" \
    --argjson data_plane_healthy "$data_plane_healthy" --argjson pf_lease "$pf_lease_valid" \
    --argjson daemon_match "$daemon_port_match" --argjson counters "$counter_state" \
    --argjson active_start "$active_start" \
    --argjson transitions "$transitions" '{
    schema_version:$schema,captured_unix_s:$now,utc_date:$utc_date,window_s:$window,revision:$revision,
    status:$status,health:$health,uptime_s:$uptime,docker_restart_count:$restarts,
    handshake_state:$hs_state,handshake_age_s:$age,healthy:$healthy,
    handshake_fresh:$handshake_fresh,data_plane_healthy:$data_plane_healthy,
    active_outage_started_unix_s:$active_start,
    pf_lease_valid:$pf_lease,daemon_port_match:$daemon_match,
    generation:$counters.generation,cumulative_rx_bytes:$counters.cumulative_rx_bytes,
    cumulative_tx_bytes:$counters.cumulative_tx_bytes,last_rx_bytes:$counters.last_rx_bytes,last_tx_bytes:$counters.last_tx_bytes,
    wg_rx_bytes:$rx,wg_tx_bytes:$tx,pf_enabled:$pf_enabled,port_file_present:$port,
    transmission_same_netns:$shared,process_rss_kib:$rss_kib,process_fd_count:$fd_count,
    transitions:$transitions}' > "$tmp"

jq -e '
    def nnint: (type == "number" and . >= 0 and floor == .);
    def nnint_or_null: (. == null or nnint);
    def bool_or_null: (. == null or type == "boolean");
    type == "object"
    and (keys | sort) == [
        "active_outage_started_unix_s","captured_unix_s","cumulative_rx_bytes","cumulative_tx_bytes","daemon_port_match",
        "data_plane_healthy","docker_restart_count","generation","handshake_age_s",
        "handshake_fresh","handshake_state","health","healthy","last_rx_bytes","last_tx_bytes",
        "pf_enabled","pf_lease_valid","port_file_present","process_fd_count",
        "process_rss_kib","revision","schema_version","status","transitions",
        "transmission_same_netns","uptime_s","utc_date","wg_rx_bytes","wg_tx_bytes","window_s"
    ]
    and .schema_version == $schema
    and (.captured_unix_s | nnint and . > 0)
    and (.utc_date | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}$"))
    and (.window_s | nnint and . > 0)
    and (.status | IN("created","restarting","running","removing","paused","exited","dead"))
    and (.health | IN("starting","healthy","unhealthy","unknown"))
    and (.revision | type == "string" and (. == "unknown" or test("^[a-f0-9]{40}$")))
    and (.docker_restart_count | nnint)
    and (.uptime_s | nnint_or_null)
    and (.wg_rx_bytes | nnint_or_null)
    and (.wg_tx_bytes | nnint_or_null)
    and ((.wg_rx_bytes == null) == (.wg_tx_bytes == null))
    and (([.generation,.last_rx_bytes,.last_tx_bytes,.cumulative_rx_bytes,.cumulative_tx_bytes] | all(.[]; . == null))
        or (([.generation,.last_rx_bytes,.last_tx_bytes,.cumulative_rx_bytes,.cumulative_tx_bytes] | all(.[]; nnint))
            and .generation > 0 and .cumulative_rx_bytes >= .last_rx_bytes and .cumulative_tx_bytes >= .last_tx_bytes))
    and (.active_outage_started_unix_s | nnint_or_null)
    and (.active_outage_started_unix_s == null or .active_outage_started_unix_s <= .captured_unix_s)
    and (.pf_lease_valid | bool_or_null)
    and (.daemon_port_match | bool_or_null)
    and (.data_plane_healthy | type == "boolean")
    and (.handshake_fresh == (.handshake_state == "fresh"))
    and (.healthy == (.handshake_fresh and .data_plane_healthy))
    and (.process_rss_kib | nnint_or_null)
    and (.process_fd_count | nnint_or_null)
    and (.pf_enabled | bool_or_null)
    and (.port_file_present | bool_or_null)
    and (.pf_enabled != false or ([.pf_lease_valid,.port_file_present,.daemon_port_match] | all(.[]; . == null)))
    and (.transmission_same_netns | bool_or_null)
    and (
        (.handshake_state == null and .handshake_age_s == null)
        or (.handshake_state == "fresh" and (.handshake_age_s | nnint and . <= 180))
        or (.handshake_state == "stale" and (.handshake_age_s | nnint and . >= 181))
        or ((.handshake_state == "never" or .handshake_state == "missing" or .handshake_state == "clock_skew") and .handshake_age_s == null)
    )
    and (.transitions | type == "object"
        and (keys | sort) == [
            "exhausted_retries","fresh_recoveries","handshake_read_errors",
            "last_outage_ended_unix_s","last_outage_started_unix_s",
            "log_coverage_secs","log_coverage_start_unix_s",
            "longest_outage_secs","missing_interface","open_outage",
            "partial_log_coverage","pf_closed_failures","pf_rollback_failures","pf_transient_failures",
            "reestablish_attempts","reestablish_failures","stale_episodes",
            "unhealthy_secs_total","window_end_unix_s","window_start_unix_s"
        ]
        and (.window_start_unix_s | nnint)
        and (.window_end_unix_s | nnint and . >= 0)
        and .window_start_unix_s <= .window_end_unix_s
        and (.log_coverage_start_unix_s | nnint_or_null)
        and (.log_coverage_secs | nnint and . <= $window_cap)
        and (.last_outage_started_unix_s | nnint_or_null)
        and (.last_outage_ended_unix_s | nnint_or_null)
        and (.stale_episodes | nnint)
        and (.fresh_recoveries | nnint)
        and (.unhealthy_secs_total | nnint)
        and (.longest_outage_secs | nnint)
        and (.open_outage | type == "boolean")
        and (.handshake_read_errors | nnint)
        and (.missing_interface | nnint)
        and (.exhausted_retries | nnint)
        and (.pf_rollback_failures | nnint)
        and ([.pf_closed_failures,.pf_transient_failures,.reestablish_attempts,.reestablish_failures] | all(.[]; nnint))
        and (.partial_log_coverage | type == "boolean")
        and .longest_outage_secs <= .unhealthy_secs_total
        and .unhealthy_secs_total <= $window_cap
    )
    and ([.. | strings | test("[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+")] | any | not)
' --argjson schema "$SCHEMA_VERSION" --argjson window_cap "$window_s" "$tmp" >/dev/null

    chmod 0600 "$tmp"
    mv -f "$tmp" "$out_file"
    ACTIVE_TMP=""
    if [[ -z "$SELFTEST_DIR" ]]; then
        trap - EXIT
    fi
}

run_selftest() {
    local tmpdir="$1"
    if [[ ! -d "$tmpdir" ]]; then
        printf 'rusty-vpn-telemetry: selftest tmpdir does not exist: %s\n' "$tmpdir" >&2
        exit 2
    fi
    local work="$tmpdir/work"
    rm -rf "$work"
    mkdir -p "$work"

    local pass=0
    local fail=0

    file_mode() {
        stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"
    }

    setup_vpn_fixture() {
        local fx="$1"
        mkdir -p "$fx/bin" "$fx/proc/42/"{net,ns,fd,root/run/vpn} "$fx/proc/self/ns"
        ln -s net42 "$fx/proc/42/ns/net"
        ln -s net0 "$fx/proc/self/ns/net"
        printf 'VmRSS:\t2048 kB\n' > "$fx/proc/42/status"
        printf '#!/bin/bash\nexit 0\n' > "$fx/bin/flock"
        cp "$fx/bin/flock" "$fx/bin/mountpoint"
        printf '#!/bin/bash\nshift\nexec "$@"\n' > "$fx/bin/timeout"
        cat > "$fx/bin/nsenter" <<'MOCK'
#!/bin/bash
printf 'redacted-key %s\n' "${MOCK_HS_TS:-1270}"
MOCK
        cp "$fx/bin/flock" "$fx/bin/wg"
        cat > "$fx/bin/docker" <<'MOCK'
#!/bin/bash
case "$1:$2" in
  logs:*) cat "$FIXTURE/logs" ;;
  exec:*) cat "$FIXTURE/live.json" ;;
  inspect:-f)
    case "$3" in
      *State.Status*) printf '42 running %s 1 %s %s %s\n' "${MOCK_HEALTH:-unhealthy}" "${MOCK_STARTED_AT:-1970-01-01T00:18:20Z}" "${MOCK_CREATED_AT:-1970-01-01T00:18:20Z}" "${MOCK_REV:-unknown}" ;;
      *Config.Env*) printf 'VPN_MODE=pia\n' ;;
      *) [[ "$4" != rusty-transmission ]] && printf '42\n' ;;
    esac ;;
esac
MOCK
        chmod +x "$fx/bin/"*
    }

    # Selftest 1: default daily mode compatibility + schema v3 + counter reset + perms
    echo "[selftest 1] daily mode compatibility + counter reset + schema v3"
    local t1="$work/t1"
    setup_vpn_fixture "$t1"
    printf '  wg0: 5 0 0 0 0 0 0 0 9 0 0 0 0 0 0 0\n' > "$t1/proc/42/net/dev"
    local state1="$t1/proc/42/root/run/vpn"
    printf '%s\n' '{"generation":2,"last_rx_bytes":30,"last_tx_bytes":50,"cumulative_rx_bytes":100,"cumulative_tx_bytes":150}' > "$state1/wg-counters.json"
    local ev1='outage_transition {"started_unix_s":1100,"duration_s":80,"detection_delay_s":30,"trigger":"rx_stall","outcome":"recovered","reestablishes":2,"reestablish_failures":1,"pf_transient_failures":1,"pf_closed_failures":1}'
    jq -cn --arg event "$ev1" '{ts:900,event:"coverage"}, {ts:1130,event:"re-establishing tunnel"}, {ts:1180,event:$event}' > "$state1/telemetry-events.jsonl.1"
    printf '1970-01-01T00:19:20Z vpn-sidecar: wg0 RX stalled while TX active, re-establishing tunnel\n1970-01-01T00:19:40Z vpn-sidecar: handshake fresh, tunnel recovered\n1970-01-01T00:19:40Z vpn-sidecar: %s\n' "$ev1" > "$t1/logs"
    printf '%s\n' '{"schema_version":3,"handshake_fresh":true,"data_plane_healthy":false,"pf_enabled":true,"pf_lease_valid":true,"port_file_present":true,"daemon_port_match":false,"active_outage_started_unix_s":1260,"revision":"unknown"}' > "$t1/live.json"
    local rc=0
    set +e
    (
        set -euo pipefail
        export FIXTURE="$t1" TELEMETRY_PATH="$t1/bin:$PATH" TELEMETRY_PROC="$t1/proc"
        export TELEMETRY_ROOT="$t1/out" TELEMETRY_MOUNT="$t1" TELEMETRY_APPDATA="$t1"
        export TELEMETRY_LOCK="$t1/lock" TELEMETRY_NOW=1280 TELEMETRY_WINDOW_S=280 TELEMETRY_DAY=1970-01-01
        MODE="daily"
        run_collect
    )
    rc=$?
    set -e
    if (( rc == 0 )) && [[ -f "$t1/out/1970-01-01.json" ]] \
      && [[ "$(file_mode "$t1/out/1970-01-01.json")" == "600" ]] \
      && jq -e '.schema_version == 3 and .window_s == 280 and .generation == 3 and .cumulative_rx_bytes == 105 and .cumulative_tx_bytes == 159 and .transitions.open_outage and .transitions.unhealthy_secs_total == 100' "$t1/out/1970-01-01.json" >/dev/null; then
        pass=$((pass + 1))
    else
        echo "FAIL [selftest 1]: daily mode assertion failed (rc=$rc)" >&2
        fail=$((fail + 1))
    fi

    # Selftest 2: hourly mode across 2 hours with cross-hour outage + counter progression
    echo "[selftest 2] hourly mode snapshots/YYYY-MM-DD/YYYY-MM-DDTHH.json + cross-hour outage"
    local t2="$work/t2"
    setup_vpn_fixture "$t2"
    local state2="$t2/proc/42/root/run/vpn"
    printf '  wg0: 200 0 0 0 0 0 0 0 300 0 0 0 0 0 0 0\n' > "$t2/proc/42/net/dev"
    printf '%s\n' '{"generation":1,"last_rx_bytes":100,"last_tx_bytes":150,"cumulative_rx_bytes":1000,"cumulative_tx_bytes":1500}' > "$state2/wg-counters.json"
    jq -cn '{ts:0,event:"coverage"}, {ts:3320,event:"re-establishing tunnel"}' > "$state2/telemetry-events.jsonl"
    printf '1970-01-01T00:00:00Z vpn-sidecar: startup complete\n1970-01-01T00:55:20Z vpn-sidecar: handshake stale, re-establishing tunnel\n' > "$t2/logs"
    printf '%s\n' '{"schema_version":3,"handshake_fresh":true,"data_plane_healthy":false,"pf_enabled":true,"pf_lease_valid":true,"port_file_present":true,"daemon_port_match":true,"active_outage_started_unix_s":3300,"revision":"unknown"}' > "$t2/live.json"
    local h1_ok=0
    rc=0
    set +e
    (
        set -euo pipefail
        export FIXTURE="$t2" TELEMETRY_PATH="$t2/bin:$PATH" TELEMETRY_PROC="$t2/proc"
        export TELEMETRY_ROOT="$t2/out" TELEMETRY_MOUNT="$t2" TELEMETRY_APPDATA="$t2"
        export TELEMETRY_LOCK="$t2/lock" TELEMETRY_NOW=3600 TELEMETRY_DAY=1969-12-31
        export MOCK_HS_TS=3590 MOCK_STARTED_AT="1970-01-01T00:00:00Z" MOCK_CREATED_AT="1970-01-01T00:00:00Z"
        unset TELEMETRY_WINDOW_S
        MODE="hourly"
        run_collect
    )
    rc=$?
    set -e
    if (( rc == 0 )) && [[ -f "$t2/out/snapshots/1970-01-01/1970-01-01T01.json" ]] \
      && [[ "$(file_mode "$t2/out/snapshots/1970-01-01/1970-01-01T01.json")" == "600" ]] \
      && jq -e '.schema_version == 3 and .utc_date == "1970-01-01" and .window_s == 3600 and .generation == 1 and .cumulative_rx_bytes == 1100 and .cumulative_tx_bytes == 1650 and .transitions.open_outage and .transitions.unhealthy_secs_total == 300 and .transitions.last_outage_started_unix_s == 3300 and .transitions.last_outage_ended_unix_s == null' "$t2/out/snapshots/1970-01-01/1970-01-01T01.json" >/dev/null; then
        h1_ok=1
    fi

    # Hour 02: container reset + recovery at 3900 (01:05:00Z)
    printf '  wg0: 80 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0\n' > "$t2/proc/42/net/dev"
    printf '%s\n' '{"generation":1,"last_rx_bytes":200,"last_tx_bytes":300,"cumulative_rx_bytes":1100,"cumulative_tx_bytes":1650}' > "$state2/wg-counters.json"
    local ev2='outage_transition {"started_unix_s":3300,"duration_s":600,"detection_delay_s":20,"trigger":"stale_handshake","outcome":"recovered","reestablishes":1,"reestablish_failures":0}'
    jq -cn --arg event "$ev2" '{ts:0,event:"coverage"}, {ts:3320,event:"re-establishing tunnel"}, {ts:3900,event:$event}' > "$state2/telemetry-events.jsonl"
    printf '1970-01-01T00:00:00Z vpn-sidecar: startup complete\n1970-01-01T00:55:20Z vpn-sidecar: handshake stale, re-establishing tunnel\n1970-01-01T01:05:00Z vpn-sidecar: handshake fresh, tunnel recovered\n1970-01-01T01:05:00Z vpn-sidecar: %s\n' "$ev2" > "$t2/logs"
    printf '%s\n' '{"schema_version":3,"handshake_fresh":true,"data_plane_healthy":true,"pf_enabled":true,"pf_lease_valid":true,"port_file_present":true,"daemon_port_match":true,"active_outage_started_unix_s":null,"revision":"unknown"}' > "$t2/live.json"
    local h2_ok=0
    rc=0
    set +e
    (
        set -euo pipefail
        export FIXTURE="$t2" TELEMETRY_PATH="$t2/bin:$PATH" TELEMETRY_PROC="$t2/proc"
        export TELEMETRY_ROOT="$t2/out" TELEMETRY_MOUNT="$t2" TELEMETRY_APPDATA="$t2"
        export TELEMETRY_LOCK="$t2/lock" TELEMETRY_NOW=7200 TELEMETRY_DAY=1969-12-31
        export MOCK_HS_TS=7190 MOCK_HEALTH="healthy" MOCK_STARTED_AT="1970-01-01T00:00:00Z" MOCK_CREATED_AT="1970-01-01T00:00:00Z"
        unset TELEMETRY_WINDOW_S
        MODE="hourly"
        run_collect
    )
    rc=$?
    set -e
    if (( rc == 0 )) && [[ -f "$t2/out/snapshots/1970-01-01/1970-01-01T02.json" ]] \
      && jq -e '.schema_version == 3 and .utc_date == "1970-01-01" and .window_s == 3600 and .generation == 2 and .cumulative_rx_bytes == 1180 and .cumulative_tx_bytes == 1750 and (.transitions.open_outage|not) and .transitions.unhealthy_secs_total == 300 and .transitions.last_outage_started_unix_s == 3600 and .transitions.last_outage_ended_unix_s == 3900' "$t2/out/snapshots/1970-01-01/1970-01-01T02.json" >/dev/null; then
        h2_ok=1
    fi
    if (( h1_ok == 1 && h2_ok == 1 )); then
        pass=$((pass + 1))
    else
        echo "FAIL [selftest 2]: h1_ok=$h1_ok h2_ok=$h2_ok" >&2
        fail=$((fail + 1))
    fi

    # Selftest 3: preserve-last-good & zero IP leakage on validation failure
    echo "[selftest 3] preserve-last-good on validation failure + symlink refusal"
    local snap_h2="$t2/out/snapshots/1970-01-01/1970-01-01T02.json"
    local preserve_ok=0
    local schema_preserve_ok=0
    if [[ -f "$snap_h2" ]]; then
        local before_cksum after_cksum
        before_cksum="$(cksum "$snap_h2" | awk '{print $1":"$2}')"
        # First force a jq -e schema validation failure (invalid health value) to verify set -e aborts before mv
        rc=0
        set +e
        (
            set -euo pipefail
            export FIXTURE="$t2" TELEMETRY_PATH="$t2/bin:$PATH" TELEMETRY_PROC="$t2/proc"
            export TELEMETRY_ROOT="$t2/out" TELEMETRY_MOUNT="$t2" TELEMETRY_APPDATA="$t2"
            export TELEMETRY_LOCK="$t2/lock" TELEMETRY_NOW=7200
            export MOCK_HS_TS=7190 MOCK_HEALTH="bogus_health"
            MODE="hourly"
            run_collect
        ) 2>/dev/null
        rc=$?
        set -e
        if (( rc != 0 )); then
            after_cksum="$(cksum "$snap_h2" | awk '{print $1":"$2}')"
            if [[ "$before_cksum" == "$after_cksum" ]]; then
                schema_preserve_ok=1
            fi
        fi

        # Force an invalid docker inspect output so collection fails before overwriting snap_h2
        cat > "$t2/bin/docker" <<'MOCK'
#!/bin/bash
exit 1
MOCK
        chmod +x "$t2/bin/docker"
        rc=0
        set +e
        (
            set -euo pipefail
            export FIXTURE="$t2" TELEMETRY_PATH="$t2/bin:$PATH" TELEMETRY_PROC="$t2/proc"
            export TELEMETRY_ROOT="$t2/out" TELEMETRY_MOUNT="$t2" TELEMETRY_APPDATA="$t2"
            export TELEMETRY_LOCK="$t2/lock" TELEMETRY_NOW=7200
            MODE="hourly"
            run_collect
        ) 2>/dev/null
        rc=$?
        set -e
        if (( rc != 0 )); then
            after_cksum="$(cksum "$snap_h2" | awk '{print $1":"$2}')"
            if [[ "$before_cksum" == "$after_cksum" ]]; then
                preserve_ok=1
            fi
        fi
    fi

    # Symlink target refusal
    ln -s "$t2/symlink_target" "$t2/out/snapshots/1970-01-01/1970-01-01T03.json"
    local symlink_ok=0
    rc=0
    set +e
    (
        set -euo pipefail
        export FIXTURE="$t2" TELEMETRY_PATH="$t2/bin:$PATH" TELEMETRY_PROC="$t2/proc"
        export TELEMETRY_ROOT="$t2/out" TELEMETRY_MOUNT="$t2" TELEMETRY_APPDATA="$t2"
        export TELEMETRY_LOCK="$t2/lock" TELEMETRY_NOW=10800
        MODE="hourly"
        run_collect
    ) 2>/dev/null
    rc=$?
    set -e
    if (( rc != 0 )) && [[ ! -e "$t2/symlink_target" ]]; then
        symlink_ok=1
    fi
    if (( schema_preserve_ok == 1 && preserve_ok == 1 && symlink_ok == 1 )); then
        pass=$((pass + 1))
    else
        echo "FAIL [selftest 3]: schema_preserve_ok=$schema_preserve_ok preserve_ok=$preserve_ok symlink_ok=$symlink_ok" >&2
        fail=$((fail + 1))
    fi

    rm -rf "$work"
    echo "SELFTEST RESULT: $pass passed, $fail failed"
    if (( fail > 0 )); then
        return 1
    fi
    return 0
}

if [[ -n "$SELFTEST_DIR" ]]; then
    run_selftest "$SELFTEST_DIR"
else
    run_collect
fi
