use std::env;
use std::fs;
use std::process::ExitCode;

use ci_check::{check_control, check_deps, check_elf, check_expect, check_image, Failure};

enum Outcome {
    Check(Failure),
    Usage(String),
}

const USAGE: &str = "usage: ci-check expect <harness-output> <exit-code-file>\n       ci-check control <control-output>\n       ci-check image <amd64|arm64> <file-txt> <files-txt>\n       ci-check elf <binary>\n       ci-check deps <cargo-tree-txt>";

fn read_bytes(path: &str) -> Result<Vec<u8>, Outcome> {
    fs::read(path).map_err(|e| Outcome::Usage(format!("cannot read {path}: {e}")))
}

fn read_input(path: &str) -> Result<String, Outcome> {
    read_bytes(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

fn dispatch(args: &[String]) -> Result<String, Outcome> {
    let usage = |m: &str| Outcome::Usage(format!("{m}\n{USAGE}"));
    let Some((cmd, rest)) = args.split_first() else {
        return Err(usage("missing subcommand"));
    };
    match (cmd.as_str(), rest) {
        ("expect", [out, code]) => {
            let output = read_input(out)?;
            let exit_code = read_input(code)?;
            let expect_pass = env::var("EXPECT_PASS").unwrap_or_default();
            let expect_missing = env::var("EXPECT_MISSING_IMAGE").unwrap_or_default();
            check_expect(&output, &exit_code, &expect_pass, &expect_missing).map_err(Outcome::Check)
        }
        ("control", [out]) => {
            let output = read_input(out)?;
            check_control(&output).map_err(Outcome::Check)
        }
        ("image", [arch, file_txt, files_txt]) => {
            let file = read_input(file_txt)?;
            let files = read_input(files_txt)?;
            check_image(arch, &file, &files).map_err(Outcome::Check)
        }
        ("elf", [binary]) => {
            let bytes = read_bytes(binary)?;
            check_elf(&bytes).map_err(Outcome::Check)
        }
        ("deps", [tree_txt]) => {
            let tree = read_input(tree_txt)?;
            check_deps(&tree).map_err(Outcome::Check)
        }
        _ => Err(usage("bad arguments")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(Outcome::Check(failure)) => {
            for msg in &failure.errors {
                println!("::error::{msg}");
            }
            if !failure.trailer.is_empty() {
                println!("{}", failure.trailer);
            }
            ExitCode::from(1)
        }
        Err(Outcome::Usage(msg)) => {
            eprintln!("ci-check: {msg}");
            ExitCode::from(2)
        }
    }
}
