//! CLI: `list` | `all` | `t1 .. t11`. Contract: tests/harness/DESIGN.md section 4.
use harness::tests::{all, TestDef};
use std::io::Write;
use std::panic;
use std::process::exit;

fn panic_text(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        format!("panic: {s}")
    } else if let Some(s) = payload.downcast_ref::<String>() {
        format!("panic: {s}")
    } else {
        "panic".to_string()
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let defs = all();

    if args.len() == 1 && args[0] == "list" {
        for d in &defs {
            println!("{}  {}", d.id.to_lowercase(), d.name);
        }
        return;
    }
    if args.is_empty() {
        eprintln!("usage: harness list | all | t1 .. t11");
        exit(2);
    }

    let selected: Vec<&TestDef> = if args.iter().any(|a| a == "all") {
        defs.iter().collect()
    } else {
        let mut sel = Vec::new();
        for a in &args {
            match defs.iter().find(|d| d.id.eq_ignore_ascii_case(a)) {
                Some(d) => sel.push(d),
                None => {
                    eprintln!("[harness] unknown test id: {a} (expected list, all, or t1 .. t11)");
                    exit(2);
                }
            }
        }
        sel
    };

    let mut all_passed = true;
    for d in selected {
        let outcome = panic::catch_unwind(d.run).unwrap_or_else(|p| Err(panic_text(p)));
        match outcome {
            Ok(()) => println!("{} PASS", d.id),
            Err(reason) => {
                all_passed = false;
                println!("{} FAIL: {}", d.id, reason.replace(['\n', '\r'], " "));
            }
        }
        let _ = std::io::stdout().flush();
    }
    exit(if all_passed { 0 } else { 1 });
}
