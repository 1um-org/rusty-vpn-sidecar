# Daily VPN diagnostics

Tower runs `/bin/bash /boot/config/custom/rusty-vpn-telemetry.sh` at 23:00
local time via `/boot/config/plugins/dynamix/rusty-vpn-telemetry.cron`.
The installed copy comes from [collect-telemetry.sh](collect-telemetry.sh).
This runs on the host, so it works with older sidecar images too. Run the
same command manually to refresh today's file. Output is validated against the
schema and allowlist before an atomic `0600` rename replaces today's JSON; any
failed or malformed collection leaves the last good snapshot untouched.
Failures go to syslog under `rusty-vpn-telemetry`.

Files are local to `/mnt/user/appdata/rusty-vpn-telemetry/YYYY-MM-DD.json`
(mode `0600`). There is no automatic deletion or external upload. Avoid
exposing appdata as a public share. To disable collection, remove just the
cron fragment and run `update_cron`. No container change is needed.

- **Capture-time observations** (`schema_version: 2`): `status`, `health`,
  `uptime_s`, `docker_restart_count`, `handshake_state`, `handshake_age_s`,
  `healthy`, `wg_rx_bytes`, `wg_tx_bytes`, `pf_enabled`, `port_file_present`,
  `transmission_same_netns`, `process_rss_kib` (from `/proc/<pid>/status`
  `VmRSS`), and `process_fd_count` (from `/proc/<pid>/fd`). A `null` reading
  means unavailable or not applicable (for example, `port_file_present` is
  `null` when `pf_enabled` is `false`, and WireGuard readings are `null` if
  `nsenter` or `wg` is absent). Handshake freshness matches `src/health.rs`:
  fresh `<= 180s` (including future skew `<= 5s`), stale `>= 181s`, future skew
  `> 5s` reported as `clock_skew` (`healthy: false`). Byte counts reset with
  the WireGuard interface.
- **State-transition metrics** (`transitions`, covering the previous 86,400 s):
  - `stale_episodes`: transitions into a stale/skewed outage (normal startup
    `"delete stale wg0"` is ignored, and repeated re-establish logs within one
    outage do not double-count).
  - `fresh_recoveries`: outages closed by a fresh handshake (`<= 180s`, not
    future-skewed `> 5s`); reapply or `wg0` recreate alone never closes an
    outage.
  - `unhealthy_secs_total` and `longest_outage_secs`: total and longest
    unhealthy seconds within the window, including any still-open outage up to
    capture time (`open_outage: true`).
  - `handshake_read_errors`, `missing_interface`, `exhausted_retries` (includes
    consecutive re-establish exhaustion, flap-loop give-up, and zombie
    data-plane give-up), and `pf_rollback_failures`: each fatal exit is counted
    once even when both the watchdog and top-level error handler log it.
  - `partial_log_coverage`: `true` when container creation, log rotation, empty
    logs, or unparseable timestamps shorten retained log coverage inside the
    window.
- **Redaction and allowlist**: the collector only persists aggregate allowlisted
  measurements and normal sidecar logs redact VPN endpoint IPs/hostnames and
  forwarded port numbers. No keys, IP addresses, hostnames, port values, peer
  identities, credentials, or raw log messages are stored.
- Builds with native telemetry also support
  `docker exec rusty-vpn-sidecar vpn-sidecar telemetry`. This reads `wg0` and
  `/proc/self` RSS/FD counts and prints one JSON object. Check the `healthy`
  field for tunnel state. A nonzero exit means the measurement failed. No HTTP
  listener is involved.
