//! vpn-sidecar entry point. No arguments: bring the tunnel up from static
//! config (`/config/wg0.conf` or `WG_CONFIG_PATH`) or PIA ENV and stay running.
//! `health`: check the tunnel and exit.

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    use std::process::ExitCode;

    use tokio::signal::unix::{signal, SignalKind};
    use vpn_sidecar::tunnel::KernelTunnel;
    use vpn_sidecar::{firewall, health, run, startup};

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => {}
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
            eprintln!("usage: vpn-sidecar [health]");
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

    let session = async {
        let mut steps = startup::LinuxSteps::from_env();
        let mut log = |line: &str| eprintln!("vpn-sidecar: {line}");
        let cfg = startup::startup(&mut steps, &mut log).await?;
        let next_hop = steps
            .next_hop()
            .ok_or_else(|| "no endpoint next hop recorded".to_string())?;
        let outer_iface = steps
            .outer_iface()
            .ok_or_else(|| "no outer interface recorded".to_string())?
            .to_string();
        run::run(&cfg, next_hop, &outer_iface, &mut log).await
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
            ExitCode::from(1)
        }
        None => {
            let mut tunnel = KernelTunnel::new("wg0");
            match tunnel.down().await {
                Ok(()) => eprintln!("vpn-sidecar: signal: wg0 deleted"),
                Err(e) => eprintln!("vpn-sidecar: signal: wg0 delete failed: {e}"),
            }
            match firewall::apply_drop_all() {
                Ok(()) => eprintln!("vpn-sidecar: signal: drop-all firewall applied"),
                Err(e) => eprintln!("vpn-sidecar: signal: drop-all firewall failed: {e}"),
            }
            ExitCode::from(1)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("vpn-sidecar: Linux only");
    std::process::ExitCode::from(1)
}
