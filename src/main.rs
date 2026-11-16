//! vpn-sidecar entry point. No arguments: bring the tunnel up from
//! /config/wg0.conf and stay running. `health`: check the tunnel and exit.

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    use tokio::signal::unix::{signal, SignalKind};
    use vpn_sidecar::tunnel::{KernelTunnel, Tunnel};
    use vpn_sidecar::{health, run, startup};

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => {}
        [arg] if arg == "health" => match health::check().await {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("vpn-sidecar: unhealthy: {e}");
                std::process::exit(1);
            }
        },
        _ => {
            eprintln!("usage: vpn-sidecar [health]");
            std::process::exit(2);
        }
    }

    let (mut term, mut int) = match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(t), Ok(i)) => (t, i),
        _ => {
            eprintln!("vpn-sidecar: error: install handler for SIGTERM/SIGINT failed");
            std::process::exit(1);
        }
    };

    let session = async {
        let mut steps = startup::LinuxSteps::new("/config/wg0.conf");
        let mut log = |line: &str| eprintln!("vpn-sidecar: {line}");
        let cfg = match startup::startup(&mut steps, &mut log).await {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!("vpn-sidecar: error: {e}");
                std::process::exit(1);
            }
        };
        let Some(next_hop) = steps.next_hop() else {
            eprintln!("vpn-sidecar: error: no endpoint next hop recorded");
            std::process::exit(1);
        };
        run::run(&cfg, next_hop, &mut log).await
    };

    let signalled = tokio::select! {
        _ = session => false,
        _ = term.recv() => true,
        _ = int.recv() => true,
    };
    if signalled {
        // Delete only the wg0 link. The firewall table is never touched
        // (SPEC 4: never remove the firewall rules, including on shutdown).
        // Routes via wg0 go with the link.
        let mut tunnel = KernelTunnel::new("wg0");
        match tunnel.down().await {
            Ok(()) => eprintln!("vpn-sidecar: signal: wg0 deleted"),
            Err(e) => eprintln!("vpn-sidecar: signal: wg0 delete failed: {e}"),
        }
        std::process::exit(0);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("vpn-sidecar: Linux only");
    std::process::exit(1);
}
