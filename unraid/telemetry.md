# VPN diagnostics

Tower runs the [host collector](collect-telemetry.sh) on an hourly cadence via
the Unraid Dynamix cron fragment `/boot/config/plugins/dynamix/rusty-vpn-telemetry.cron`
(legacy daily mode runs at 23:00 local time). Run the installed script manually
to refresh snapshots in `/mnt/user/appdata/rusty-vpn-telemetry`.
The collector atomically replaces validated snapshots with mode 0600. A failed
collection leaves the previous file in place.

## Capture Modes & Layout

- `--mode hourly`: writes UTC-keyed hourly snapshots to
  `/mnt/user/appdata/rusty-vpn-telemetry/snapshots/YYYY-MM-DD/YYYY-MM-DDTHH.json`
  with `window_s=3600` (overridable via `TELEMETRY_WINDOW_S`).
- `--mode daily` (default, backwards-compatible): writes local-date daily
  snapshots to `/mnt/user/appdata/rusty-vpn-telemetry/YYYY-MM-DD.json` with
  `window_s=86400` (overridable via `TELEMETRY_WINDOW_S`).
- `--selftest <tmpdir>`: runs self-contained mock verification for daily mode,
  hourly cross-hour outage/counter continuity, preserve-last-good, and symlink
  refusal.

Recommended Tower hourly cron fragment (`/boot/config/plugins/dynamix/rusty-vpn-telemetry.cron`):

```cron
0 * * * * /bin/bash /boot/config/custom/rusty-vpn-telemetry.sh --mode hourly >/dev/null 2>&1
```

## Schema 3

- utc_date is the UTC YYYY-MM-DD date derived from captured_unix_s (distinct
  from the local-date filename).
- handshake_fresh is true for ages up to 180 seconds and future skew up to
  five seconds. handshake_state also distinguishes stale, never, missing,
  and clock_skew. healthy requires both handshake_fresh and data_plane_healthy,
  matching the health check. The data plane can degrade after consecutive
  PF transport errors or when outbound traffic continues for at least
  30 seconds and at least 4 KiB is transmitted without RX progress.
- pf_enabled, pf_lease_valid, and port_file_present are independent PF
  observations. daemon_port_match compares the published port file with the
  sidecar supervisor's active PF port. Unavailable lease or port comparisons
  are null.
- wg_rx_bytes and wg_tx_bytes are raw byte counters. generation increases
  when recreation is observed or either counter drops. last_rx_bytes and
  last_tx_bytes are the latest samples. cumulative_rx_bytes and
  cumulative_tx_bytes add byte deltas across generations.
- transitions covers `[window_start_unix_s, window_end_unix_s]` (the previous
  86,400 seconds in `--mode daily`, or 3,600 seconds in `--mode hourly`), with effective retained coverage bounds
  `log_coverage_start_unix_s` and `log_coverage_secs`. It includes
  stale episodes, recovered and open outages (plus `last_outage_started_unix_s`
  and `last_outage_ended_unix_s`), unhealthy seconds, the longest
  outage, handshake read errors, missing-interface observations, exhausted
  retries, and PF rollback failures. It separately counts re-establish
  attempts, re-establish failures, transient PF failures, and closed PF
  failures. Structured transitions fill log gaps and reconcile with ordinary
  lines (including `"handshake fresh, tunnel established"` after restarts).
  Older structured records may lack a PF breakdown. Backdated outages
  are clipped to the capture window and overlapping seconds count once.
  partial_log_coverage remains true when neither logs nor the journal cover
  the requested window.
- Structured events include detection_delay_s, last_rx_age_s, a redacted
  server ID, and wan_reachable. Recent RX or a new handshake confirms
  reachability. An unusable next-hop neighbour indicates failure when there
  is no recent traffic evidence. A usable cached neighbour alone leaves
  reachability unknown. Events and snapshots omit raw addresses, hostnames,
  and forwarded ports.

Run docker exec rusty-vpn-sidecar vpn-sidecar telemetry for the supervisor's
RSS and FD count, recent watchdog state, and build revision. The supervisor
uses /var/lib/vpn-sidecar for telemetry.sock, supervisor.pid, and the health
marker, all mode 0600. When that directory is unwritable, it uses the parent
of PIA_PORT_FILE, which defaults to /run/vpn. VPN_TELEMETRY_RUNTIME_DIR
overrides both locations. If the socket is unavailable or its snapshot is
more than 30 seconds old, the CLI finds the supervisor through /proc and
combines its process metrics with wg0 counters and persisted history. The
fallback exits nonzero if it cannot find the supervisor or wg0.

The supervisor stores telemetry-events.jsonl and wg-counters.json beside
PIA_PORT_FILE (by default under /run/vpn). The files are mode 0600. The
journal retains one rotated .1 backup with a 64 KiB limit per file.
Set VPN_TELEMETRY_DIR to use a different state directory. When the preferred
directory is absent or unwritable, the supervisor uses its runtime directory.
History across container recreates requires a volume mounted at the selected
state directory. The Unraid collector reads through the running container's
/proc/<pid>/root by default. Set TELEMETRY_STATE_DIR to read the same state
from a host path, including when the container is stopped.

## Mock collector test

Run from the worktree root to exercise log rotation, deduplication, counter
resets, degraded data-plane health, and a restart during an outage.

```bash
set -euo pipefail
fixture=$(python3 ../ai-docs/bin/tmpdir.py new telemetry-collector-test)
trap 'python3 ../ai-docs/bin/tmpdir.py rm "$fixture"' EXIT
mkdir -p "$fixture/bin" "$fixture/proc/42/"{net,ns,fd,root/run/vpn} "$fixture/proc/self/ns"
ln -s net42 "$fixture/proc/42/ns/net"
ln -s net0 "$fixture/proc/self/ns/net"
printf 'VmRSS:\t2048 kB\n' > "$fixture/proc/42/status"
printf '  wg0: 5 0 0 0 0 0 0 0 9 0 0 0 0 0 0 0\n' > "$fixture/proc/42/net/dev"
state="$fixture/proc/42/root/run/vpn"
printf '%s\n' '{"generation":2,"last_rx_bytes":30,"last_tx_bytes":50,"cumulative_rx_bytes":100,"cumulative_tx_bytes":150}' > "$state/wg-counters.json"
event='outage_transition {"started_unix_s":1100,"duration_s":80,"detection_delay_s":30,"trigger":"rx_stall","outcome":"recovered","reestablishes":2,"reestablish_failures":1,"pf_transient_failures":1,"pf_closed_failures":1}'
jq -cn --arg event "$event" '{ts:900,event:"coverage"}, {ts:1130,event:"re-establishing tunnel"}, {ts:1180,event:$event}' > "$state/telemetry-events.jsonl.1"
printf '1970-01-01T00:19:20Z vpn-sidecar: wg0 RX stalled while TX active, re-establishing tunnel\n1970-01-01T00:19:40Z vpn-sidecar: handshake fresh, tunnel recovered\n1970-01-01T00:19:40Z vpn-sidecar: %s\n' "$event" > "$fixture/logs"
printf '#!/bin/bash\nexit 0\n' > "$fixture/bin/flock"
cp "$fixture/bin/flock" "$fixture/bin/mountpoint"
printf '#!/bin/bash\nshift\nexec "$@"\n' > "$fixture/bin/timeout"
printf '#!/bin/bash\nprintf "redacted-key 1270\\n"\n' > "$fixture/bin/nsenter"
cp "$fixture/bin/flock" "$fixture/bin/wg"
printf '%s\n' '{"schema_version":3,"handshake_fresh":true,"data_plane_healthy":false,"pf_enabled":true,"pf_lease_valid":true,"port_file_present":true,"daemon_port_match":false,"active_outage_started_unix_s":1260,"revision":"unknown"}' > "$fixture/live.json"
cat > "$fixture/bin/docker" <<'MOCK'
#!/bin/bash
case "$1:$2" in
  logs:*) cat "$FIXTURE/logs" ;;
  exec:*) cat "$FIXTURE/live.json" ;;
  inspect:-f)
    case "$3" in
      *State.Status*) printf '42 running unhealthy 1 1970-01-01T00:18:20Z 1970-01-01T00:18:20Z unknown\n' ;;
      *Config.Env*) printf 'VPN_MODE=pia\n' ;;
      *) [[ "$4" != rusty-transmission ]] && printf '42\n' ;;
    esac ;;
esac
MOCK
chmod +x "$fixture/bin/"*
collect() {
  FIXTURE="$fixture" TELEMETRY_PATH="$fixture/bin:$PATH" TELEMETRY_PROC="$fixture/proc" \
    TELEMETRY_ROOT="$fixture/$1" TELEMETRY_MOUNT="$fixture" TELEMETRY_APPDATA="$fixture" \
    TELEMETRY_LOCK="$fixture/lock" TELEMETRY_NOW=1280 TELEMETRY_WINDOW_S=280 TELEMETRY_DAY=1970-01-01 \
    bash unraid/collect-telemetry.sh
}
collect output
jq -e '.schema_version == 3 and .handshake_fresh and (.healthy|not) and .pf_lease_valid
  and .port_file_present and (.daemon_port_match|not) and .process_rss_kib == 2048
  and .generation == 3 and .cumulative_rx_bytes == 105 and .cumulative_tx_bytes == 159
  and (.transitions | (.partial_log_coverage|not) and .stale_episodes == 1 and .fresh_recoveries == 1
    and .open_outage and .reestablish_attempts == 2 and .reestablish_failures == 1
    and .pf_transient_failures == 1 and .pf_closed_failures == 1
    and .unhealthy_secs_total == 100 and .longest_outage_secs == 80)' "$fixture/output/1970-01-01.json"
printf '1970-01-01T00:20:00Z vpn-sidecar: handshake stale, re-establishing tunnel\n1970-01-01T00:20:30Z vpn-sidecar: startup complete\n' >> "$fixture/logs"
jq '.data_plane_healthy = true | .active_outage_started_unix_s = null' "$fixture/live.json" > "$fixture/restarted.json"
mv "$fixture/restarted.json" "$fixture/live.json"
collect restart-output
jq -e '.healthy and (.transitions | (.open_outage|not) and .stale_episodes == 2
  and .fresh_recoveries == 1 and .unhealthy_secs_total == 110 and .longest_outage_secs == 80)' \
  "$fixture/restart-output/1970-01-01.json"
```
