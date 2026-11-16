//! vpn-sidecar entry point. No arguments: bring the tunnel up from
//! /config/wg0.conf and stay running. `health`: check the tunnel and exit.

/// Signal handler: only calls the async-signal-safe `_exit`.
#[cfg(target_os = "linux")]
extern "C" fn exit_on_signal(_sig: libc::c_int) {
    unsafe { libc::_exit(0) }
}

/// Exit leaves the firewall, routes and wg0 in place (SPEC 4: never remove
/// the rules, including on shutdown).
#[cfg(target_os = "linux")]
fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = exit_on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        for sig in [libc::SIGTERM, libc::SIGINT] {
            if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
                eprintln!("vpn-sidecar: error: install handler for signal {sig} failed");
                std::process::exit(1);
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    install_signal_handlers();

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

    let mut steps = startup::LinuxSteps::new("/config/wg0.conf");
    let mut log = |line: &str| eprintln!("vpn-sidecar: {line}");
    let cfg = match startup::startup(&mut steps, &mut log).await {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("vpn-sidecar: error: {e}");
            std::process::exit(1);
        }
    };
    let Some(gateway) = steps.gateway() else {
        eprintln!("vpn-sidecar: error: no IPv4 gateway recorded");
        std::process::exit(1);
    };
    run::run(&cfg, gateway, &mut log).await
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("vpn-sidecar: Linux only");
    std::process::exit(1);
}
