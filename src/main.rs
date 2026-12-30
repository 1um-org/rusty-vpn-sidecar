//! vpn-sidecar entry point. No arguments: bring the tunnel up from static
//! config (`/config/wg0.conf` or `WG_CONFIG_PATH`) or PIA ENV and stay running.
//! `health`: check the tunnel and exit.

#[cfg(target_os = "linux")]
async fn shutdown_cleanup(
    prefix: &str,
    pf_path: Option<&std::path::Path>,
    netns_path: Option<&std::path::Path>,
) {
    use vpn_sidecar::tunnel::KernelTunnel;
    use vpn_sidecar::{firewall, health, netns, pia, telemetry, telemetry_counters};

    let wg_sample = telemetry::read_interface_counters("wg0");
    health::set_data_plane_degraded(false);
    if let Some(path) = netns_path {
        if let Err(e) = netns::remove(path) {
            eprintln!("vpn-sidecar: {prefix}: netns file remove failed: {e}");
        }
    }
    if let Some(path) = pf_path {
        match pia::pf::remove_port_file(path) {
            Ok(()) => eprintln!("vpn-sidecar: {prefix}: PIA port file removed"),
            Err(e) => eprintln!("vpn-sidecar: {prefix}: PIA port file remove failed: {e}"),
        }
    }
    let mut tunnel = KernelTunnel::new("wg0");
    match tunnel.down().await {
        Ok(()) => eprintln!("vpn-sidecar: {prefix}: wg0 deleted"),
        Err(e) => eprintln!("vpn-sidecar: {prefix}: wg0 delete failed: {e}"),
    }
    match firewall::apply_drop_all() {
        Ok(()) => eprintln!("vpn-sidecar: {prefix}: drop-all firewall applied"),
        Err(e) => eprintln!("vpn-sidecar: {prefix}: drop-all firewall failed: {e}"),
    }
    if let Some(sample) = wg_sample {
        telemetry_counters::persist_sample_best_effort_default(
            sample,
            std::time::Duration::from_millis(250),
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    use std::process::ExitCode;

    use tokio::signal::unix::{signal, SignalKind};
    use vpn_sidecar::{health, run, startup};

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => {}
        [arg] if arg == "telemetry" => {
            let Some(snapshot) = vpn_sidecar::telemetry_persist::snapshot().await else {
                eprintln!("vpn-sidecar: supervisor or WireGuard telemetry unavailable");
                return ExitCode::FAILURE;
            };
            println!("{snapshot}");
            return ExitCode::SUCCESS;
        }
        [arg] if arg == "health" => {
            return match health::check().await {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("vpn-sidecar: unhealthy: {e}");
                    ExitCode::from(1)
                }
            };
        }
        _ => {
            eprintln!("usage: vpn-sidecar [health|telemetry]");
            return ExitCode::from(2);
        }
    }

    let (mut term, mut int) = match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(t), Ok(i)) => (t, i),
        _ => {
            eprintln!("vpn-sidecar: error: install handler for SIGTERM/SIGINT failed");
            return ExitCode::from(1);
        }
    };

    // Clear any stale data-plane marker left by a killed previous process.
    health::set_data_plane_degraded(false);

    // Published before PIA login so a file left by a killed sidecar never outlives a slow or failing
    // startup. Only PIA mode gives up on a dead tunnel: a restart there brings a fresh session.
    let netns_file = vpn_sidecar::netns::path_from_env();
    let give_up = netns_file.is_some();
    if let Some(path) = netns_file.as_deref() {
        match vpn_sidecar::netns::publish(path) {
            Ok(id) => eprintln!("vpn-sidecar: network namespace {id} published"),
            Err(e) => eprintln!(
                "vpn-sidecar: netns file not written, companions will not re-join on their own: {e}"
            ),
        }
    }

    let mut port_file: Option<std::path::PathBuf> = None;
    let mut started = false;
    let session = async {
        let mut steps = startup::LinuxSteps::from_env();
        let mut log = |line: &str| eprintln!("vpn-sidecar: {line}");
        let cfg = startup::startup(&mut steps, &mut log).await?;
        started = true;
        let pf_cfg = steps.take_pf_config();
        port_file = steps.port_file().map(std::path::Path::to_path_buf);
        let next_hop = steps
            .next_hop()
            .ok_or_else(|| "no endpoint next hop recorded".to_string())?;
        let outer_iface = steps
            .outer_iface()
            .ok_or_else(|| "no outer interface recorded".to_string())?
            .to_string();
        run::run_with_server(
            &cfg,
            next_hop,
            &outer_iface,
            pf_cfg,
            give_up,
            steps.server_id(),
            &mut log,
        )
        .await
    };

    let outcome = tokio::select! {
        res = session => Some(res),
        _ = term.recv() => None,
        _ = int.recv() => None,
    };

    match outcome {
        Some(Ok(())) => ExitCode::SUCCESS,
        Some(Err(e)) => {
            eprintln!("vpn-sidecar: error: {e}");
            if started || port_file.is_some() {
                shutdown_cleanup("cleanup", port_file.as_deref(), netns_file.as_deref()).await;
            } else if let Some(path) = netns_file.as_deref() {
                if let Err(e) = vpn_sidecar::netns::remove(path) {
                    eprintln!("vpn-sidecar: cleanup: netns file remove failed: {e}");
                }
            }
            ExitCode::from(1)
        }
        None => {
            shutdown_cleanup("signal", port_file.as_deref(), netns_file.as_deref()).await;
            ExitCode::from(1)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("vpn-sidecar: Linux only");
    std::process::ExitCode::from(1)
}
