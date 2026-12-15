# Daily VPN diagnostics

Tower runs `/bin/bash /boot/config/custom/rusty-vpn-telemetry.sh` at 23:00
local time via `/boot/config/plugins/dynamix/rusty-vpn-telemetry.cron`.
The installed copy comes from [collect-telemetry.sh](collect-telemetry.sh).
This runs on the host, so it works with the older sidecar image too. Run the
same command manually to refresh today's file. A successful run atomically
replaces only today's JSON. Failures go to syslog under rusty-vpn-telemetry.

Files are local to `/mnt/user/appdata/rusty-vpn-telemetry/YYYY-MM-DD.json`.
There is no automatic deletion or external upload. Avoid exposing appdata as a
public share. To disable collection, remove just the cron fragment and run
`update_cron`. No container change is needed.

- Health, uptime, handshake age, traffic counters, forwarding file presence and
  the shared network namespace flag are observations at capture time. A null
  reading means unavailable. Byte counts reset with the WireGuard interface.
  Docker restart count does not count every manual restart.
- Log counts cover the previous 86,400 seconds of retained logs on the current
  container. Rotation and recreation can shorten that window. Counts are events,
  not outage durations. A null log_counts means logs could not be read.
- The collector only persists aggregate measurements. It does not store VPN
  keys, addresses, port values, peer identities, credentials or log messages.
- Builds with native telemetry also support
  `docker exec rusty-vpn-sidecar vpn-sidecar telemetry`. This reads wg0 and
  prints one JSON object. Check the healthy field for tunnel state. A nonzero
  exit means the measurement failed. No HTTP listener is involved.
