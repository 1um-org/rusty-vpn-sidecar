//! vpn-sidecar entry point. No arguments: bring the tunnel up from
//! /config/wg0.conf and stay running. `health`: check the tunnel and exit.

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    use vpn_sidecar::{health, startup};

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

    let text = match std::fs::read_to_string("/config/wg0.conf") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("vpn-sidecar: error: read /config/wg0.conf: {e}");
            std::process::exit(1);
        }
    };

    let mut steps = startup::LinuxSteps::new();
    let mut log = |line: &str| eprintln!("vpn-sidecar: {line}");
    match startup::startup(&mut steps, &text, &mut log).await {
        Ok(_) => std::future::pending::<()>().await,
        Err(e) => {
            eprintln!("vpn-sidecar: error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("vpn-sidecar: Linux only");
    std::process::exit(1);
}
