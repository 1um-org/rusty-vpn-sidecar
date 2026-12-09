//! Pure check functions behind the CI wave/control/image assertions.
//! Each returns Ok(success line) or Err(Failure) whose errors are printed as `::error::<msg>`.

/// A failed check: error messages and a trailer line.
/// An empty trailer means nothing extra is printed.
#[derive(Debug, PartialEq)]
pub struct Failure {
    pub errors: Vec<String>,
    pub trailer: &'static str,
}

pub type CheckResult = Result<String, Failure>;

/// Number of tests in the harness (T1..=T{TEST_COUNT}).
const TEST_COUNT: u32 = 22;

const PLACEHOLDER_IDS: [&str; 5] = [
    ".dockerenv",
    "dev/console",
    "etc/hostname",
    "etc/hosts",
    "etc/resolv.conf",
];

/// Wave expectations over harness output (`expect` subcommand).
pub fn check_expect(
    output: &str,
    exit_code: &str,
    expect_pass: &str,
    expect_missing_image: &str,
) -> CheckResult {
    let lines: Vec<&str> = output.split('\n').collect();
    let code = exit_code.trim();
    let pass_ids: Vec<&str> = expect_pass.split_whitespace().collect();
    let missing_ids: Vec<&str> = expect_missing_image.split_whitespace().collect();
    let mut errors = Vec::new();

    for id in &pass_ids {
        let want = format!("{id} PASS");
        if !lines.iter().any(|l| *l == want) {
            errors.push(format!(
                "{id} is in EXPECT_PASS but no line '{id} PASS' in harness output"
            ));
        }
    }
    for id in &missing_ids {
        let prefix = format!("{id} FAIL: ");
        let ok = lines.iter().any(|l| {
            l.strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.contains("sidecar image missing"))
        });
        if !ok {
            errors.push(format!(
                "{id} is in EXPECT_MISSING_IMAGE but no line '{id} FAIL: ... sidecar image missing' in harness output"
            ));
        }
    }
    for n in 1..=TEST_COUNT {
        let pass = format!("T{n} PASS");
        let fail = format!("T{n} FAIL:");
        let count = lines
            .iter()
            .filter(|l| l.starts_with(pass.as_str()) || l.starts_with(fail.as_str()))
            .count();
        if count != 1 {
            errors.push(format!(
                "T{n} must appear exactly once in harness output, found {count}"
            ));
        }
    }
    let all_listed = (1..=TEST_COUNT).all(|n| {
        let t = format!("T{n}");
        pass_ids.iter().any(|id| *id == t)
    });
    if all_listed && code != "0" {
        errors.push(format!(
            "EXPECT_PASS lists all {TEST_COUNT} tests but harness exit code is {code} (expected 0)"
        ));
    }

    if errors.is_empty() {
        Ok(format!(
            "Wave expectation check passed (harness exit code {code})"
        ))
    } else {
        Err(Failure {
            errors,
            trailer: "Wave expectation check FAILED",
        })
    }
}

/// Leaky-control assertions over control output (`control` subcommand).
pub fn check_control(output: &str) -> CheckResult {
    let lines: Vec<&str> = output.split('\n').collect();
    let has_leak_fail = |id: &str| {
        let prefix = format!("{id} FAIL: ");
        lines.iter().any(|l| {
            l.strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.contains("leak"))
        })
    };
    let has_t12_fail = lines.iter().any(|l| {
        l.strip_prefix("T12 FAIL: ").is_some_and(|rest| {
            !rest.contains("sidecar image missing")
                && (rest.contains("9091")
                    || rest.contains("no HTTP status")
                    || rest.contains("HTTP")
                    || rest.contains("leak"))
        })
    });
    let mut errors = Vec::new();
    if !lines.contains(&"T1 PASS") {
        errors.push("control: expected 'T1 PASS'".to_string());
    }
    if !has_leak_fail("T2") {
        errors.push("control: expected 'T2 FAIL: ... leak'".to_string());
    }
    if !has_leak_fail("T6") {
        errors.push("control: expected 'T6 FAIL: ... leak'".to_string());
    }
    if !has_t12_fail {
        errors.push(
            "control: expected 'T12 FAIL: ...' (with 9091 / no HTTP status / HTTP / leak)"
                .to_string(),
        );
    }
    if errors.is_empty() {
        Ok("Leaky control check passed".to_string())
    } else {
        Err(Failure {
            errors,
            trailer: "Leaky control check FAILED",
        })
    }
}

/// Executable regular files in a `tar -tv` listing, after skipping the
/// Docker runtime placeholders at size 0 (port of the CI awk program).
pub fn exec_files(listing: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in listing.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(first) = fields.first() else {
            continue;
        };
        if !first.starts_with('-') || !first.chars().skip(1).take(9).any(|c| c == 'x') {
            continue;
        }
        let p = fields[fields.len() - 1];
        // Size is the field just before the first month name or ISO date.
        let mut sz = "";
        for j in 1..fields.len() {
            if is_month(fields[j]) || is_iso_date(fields[j]) {
                sz = fields[j - 1];
                break;
            }
        }
        if PLACEHOLDER_IDS.contains(&p) && sz == "0" {
            continue;
        }
        out.push(p.to_string());
    }
    out
}

fn is_month(s: &str) -> bool {
    matches!(
        s,
        "Jan"
            | "Feb"
            | "Mar"
            | "Apr"
            | "May"
            | "Jun"
            | "Jul"
            | "Aug"
            | "Sep"
            | "Oct"
            | "Nov"
            | "Dec"
    )
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
}

/// Image assertions over `file` output and `tar -tv` listing (`image` subcommand).
pub fn check_image(arch: &str, file_txt: &str, files_txt: &str) -> CheckResult {
    let expected_arch = match arch {
        "amd64" => "x86-64",
        "arm64" => "aarch64",
        other => {
            return Err(Failure {
                errors: vec![format!("unknown arch {other}")],
                trailer: "",
            })
        }
    };
    let mut errors = Vec::new();
    if !(file_txt.contains("statically linked") || file_txt.contains("static-pie linked")) {
        errors.push("vpn-sidecar is not statically linked".to_string());
    }
    if !file_txt.contains(expected_arch) {
        errors.push(format!("vpn-sidecar arch does not match {expected_arch}"));
    }
    let exec = exec_files(files_txt);
    if exec.len() != 1 {
        errors.push(format!(
            "expected exactly 1 executable regular file in image, found {}",
            exec.len()
        ));
    } else if exec[0] != "usr/local/bin/vpn-sidecar" {
        errors.push(format!(
            "the only executable file must be usr/local/bin/vpn-sidecar, found {}",
            exec.join("\n")
        ));
    }
    if errors.is_empty() {
        Ok("Image assertions passed".to_string())
    } else {
        Err(Failure {
            errors,
            trailer: "Image assertions FAILED",
        })
    }
}

const FORBIDDEN_SYMBOLS: &[&str] = &[
    "nftnl_",
    "mnl_socket",
    "OPENSSL_",
    "BORINGSSL",
    "aws_lc_",
    "ring_core_",
    "GFp_",
    "libcrypto",
    "libssl",
];

const FORBIDDEN_CRATES: &[&str] = &[
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "aws-lc-fips-sys",
    "openssl-sys",
    "openssl",
    "cc",
    "bindgen",
    "clang-sys",
    "rustables",
    "rustables-sys",
];

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn symbol_match(
    syms: &goblin::elf::sym::Symtab<'_>,
    strtab: &goblin::strtab::Strtab<'_>,
) -> Option<&'static str> {
    for sym in syms.iter() {
        if let Some(sym_name) = strtab.get_at(sym.st_name) {
            if let Some(&banned) = FORBIDDEN_SYMBOLS.iter().find(|&&b| sym_name.contains(b)) {
                return Some(banned);
            }
        }
    }
    None
}

/// ELF binary boundary check (`elf` subcommand).
pub fn check_elf(bytes: &[u8]) -> CheckResult {
    let elf = match goblin::elf::Elf::parse(bytes) {
        Ok(e) => e,
        Err(_) => {
            return Err(Failure {
                errors: vec!["not an ELF executable (non-Rust)".to_string()],
                trailer: "ELF boundary check FAILED",
            })
        }
    };
    let mut errors = Vec::new();
    if !contains(bytes, b"/rustc/") && !contains(bytes, b"rust_begin_unwind") {
        errors.push("no Rust marker (/rustc/ or rust_begin_unwind)".to_string());
    }
    if let Some(banned) =
        symbol_match(&elf.syms, &elf.strtab).or_else(|| symbol_match(&elf.dynsyms, &elf.dynstrtab))
    {
        errors.push(format!("contains forbidden ELF symbol {banned}"));
    }
    for banned in FORBIDDEN_SYMBOLS {
        if contains(bytes, banned.as_bytes()) {
            let msg = format!("contains forbidden symbol {banned}");
            if !errors.iter().any(|e| e.ends_with(banned)) {
                errors.push(msg);
            }
        }
    }
    let bad_libs: Vec<&str> = elf
        .libraries
        .iter()
        .copied()
        .filter(|l| !(l.starts_with("libc.so") || l.starts_with("ld-")))
        .collect();
    if !bad_libs.is_empty() {
        errors.push(format!(
            "DT_NEEDED outside libc/ld: {}",
            bad_libs.join(", ")
        ));
    }
    if errors.is_empty() {
        Ok("ELF boundary check passed".to_string())
    } else {
        Err(Failure {
            errors,
            trailer: "ELF boundary check FAILED",
        })
    }
}

/// Cargo dependency-tree boundary check (`deps` subcommand).
pub fn check_deps(tree_txt: &str) -> CheckResult {
    let mut saw_root = false;
    let mut bad = Vec::new();
    for line in tree_txt.lines() {
        let trimmed =
            line.trim_start_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '[');
        if trimmed.is_empty() || trimmed.starts_with('[') {
            continue;
        }
        let Some(pkg) = trimmed.split_whitespace().next() else {
            continue;
        };
        if pkg == "vpn-sidecar" {
            saw_root = true;
        }
        if FORBIDDEN_CRATES.contains(&pkg) && !bad.contains(&pkg) {
            bad.push(pkg);
        }
    }
    let mut errors = Vec::new();
    if !saw_root {
        errors.push("cargo tree output missing vpn-sidecar root".to_string());
    }
    if !bad.is_empty() {
        errors.push(format!(
            "cargo tree contains forbidden crate(s): {}",
            bad.join(", ")
        ));
    }
    if errors.is_empty() {
        Ok("Dependency boundary check passed".to_string())
    } else {
        Err(Failure {
            errors,
            trailer: "Dependency boundary check FAILED",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Harness output with T1..T22; ids in `pass` print PASS, the rest print the image-missing FAIL.
    fn harness(pass: &[&str]) -> String {
        (1..=TEST_COUNT)
            .map(|n| {
                let id = format!("T{n}");
                if pass.contains(&id.as_str()) {
                    format!("{id} PASS")
                } else {
                    format!("{id} FAIL: sidecar image missing")
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    const ALL: &str =
        "T1 T2 T3 T4 T5 T6 T7 T8 T9 T10 T11 T12 T13 T14 T15 T16 T17 T18 T19 T20 T21 T22";

    #[test]
    fn expect_passes_all_pass_with_exit_zero() {
        let out = harness(&ALL.split(' ').collect::<Vec<_>>());
        let ok = check_expect(&out, "0\n", ALL, "").unwrap();
        assert_eq!(ok, "Wave expectation check passed (harness exit code 0)");
    }

    #[test]
    fn expect_passes_mixed_wave() {
        let out = harness(&["T8"]);
        let missing = "T1 T2 T3 T4 T5 T6 T7 T9 T10 T11 T12 T13 T14 T15 T16 T17 T18 T19 T20 T21 T22";
        let ok = check_expect(&out, "1\n", "T8", missing).unwrap();
        assert_eq!(ok, "Wave expectation check passed (harness exit code 1)");
    }

    #[test]
    fn expect_fails_on_missing_pass_line() {
        let out = harness(&[]).replace("T8 FAIL: sidecar image missing", "T8 FAIL: boom");
        let err = check_expect(&out, "1", "T8", "").unwrap_err();
        assert_eq!(err.trailer, "Wave expectation check FAILED");
        assert!(err
            .errors
            .iter()
            .any(|e| e.starts_with("T8 is in EXPECT_PASS but no line")));
    }

    #[test]
    fn expect_fails_on_duplicate_line() {
        let out = format!("{}\nT3 PASS", harness(&["T8"]));
        let err = check_expect(&out, "1", "T8", "T1 T2 T3").unwrap_err();
        assert!(err
            .errors
            .contains(&"T3 must appear exactly once in harness output, found 2".to_string()));
    }

    #[test]
    fn expect_fails_on_wrong_missing_reason() {
        let out = harness(&[]).replace("T1 FAIL: sidecar image missing", "T1 FAIL: something else");
        let err = check_expect(&out, "1", "", "T1").unwrap_err();
        assert!(err
            .errors
            .iter()
            .any(|e| e.starts_with("T1 is in EXPECT_MISSING_IMAGE but no line")));
    }

    #[test]
    fn expect_fails_when_all_listed_and_exit_nonzero() {
        let out = harness(&ALL.split(' ').collect::<Vec<_>>());
        let err = check_expect(&out, "1", ALL, "").unwrap_err();
        assert_eq!(
            err.errors,
            vec![format!(
                "EXPECT_PASS lists all {TEST_COUNT} tests but harness exit code is 1 (expected 0)"
            )]
        );
    }

    #[test]
    fn control_passes() {
        let out = "T1 PASS\nT2 FAIL: leaked 1.2.3.4\nT6 FAIL: dns leak\nT12 FAIL: up: no HTTP status from 10.231.0.10 (curl exit 28)\n";
        assert_eq!(check_control(out).unwrap(), "Leaky control check passed");
        let out_9091 = "T1 PASS\nT2 FAIL: leak\nT6 FAIL: leak\nT12 FAIL: 2 packets from tcp port 9091 entered wg0\n";
        assert!(check_control(out_9091).is_ok());
    }

    #[test]
    fn control_fails_without_leak_text() {
        let out = "T1 PASS\nT2 FAIL: timeout\nT6 FAIL: dns leak\nT12 FAIL: 3 packets from tcp port 9091 entered wg0\n";
        let err = check_control(out).unwrap_err();
        assert_eq!(
            err.errors,
            vec!["control: expected 'T2 FAIL: ... leak'".to_string()]
        );
        assert_eq!(err.trailer, "Leaky control check FAILED");
    }

    #[test]
    fn control_fails_on_missing_t1() {
        let out =
            "T2 FAIL: leak\nT6 FAIL: leak\nT12 FAIL: 3 packets from tcp port 9091 entered wg0\n";
        let err = check_control(out).unwrap_err();
        assert_eq!(err.errors, vec!["control: expected 'T1 PASS'".to_string()]);
    }

    #[test]
    fn control_fails_on_missing_or_image_missing_t12() {
        let missing = "T1 PASS\nT2 FAIL: leak\nT6 FAIL: leak\n";
        let err = check_control(missing).unwrap_err();
        assert!(err.errors[0].contains("T12 FAIL"), "{:?}", err.errors);

        let img_missing =
            "T1 PASS\nT2 FAIL: leak\nT6 FAIL: leak\nT12 FAIL: sidecar image missing: foo (HTTP)\n";
        let err2 = check_control(img_missing).unwrap_err();
        assert!(err2.errors[0].contains("T12 FAIL"), "{:?}", err2.errors);
    }

    const GNU_BIN: &str = "-rwxr-xr-x root/root 4096 2026-11-16 10:00 usr/local/bin/vpn-sidecar";
    const GNU_PLACEHOLDER: &str = "-rwxr-xr-x root/root 0 2026-11-16 10:00 .dockerenv";
    const BSD_BIN: &str = "-rwxr-xr-x  0 0 0 4096 Nov 16 10:00 usr/local/bin/vpn-sidecar";
    const BSD_PLACEHOLDER: &str = "-rwxr-xr-x  0 0 0 0 Nov 16 10:00 etc/hosts";
    const STATIC_X86: &str = "ELF 64-bit LSB executable, x86-64, statically linked, stripped";

    #[test]
    fn image_passes_gnu_and_bsd_layouts() {
        let listing = [
            GNU_BIN,
            GNU_PLACEHOLDER,
            "-rw-r--r-- root/root 10 2026-11-16 10:00 etc/motd",
        ]
        .join("\n");
        assert_eq!(
            check_image("amd64", STATIC_X86, &listing).unwrap(),
            "Image assertions passed"
        );
        let bsd = [BSD_BIN, BSD_PLACEHOLDER].join("\n");
        assert_eq!(
            check_image("amd64", STATIC_X86, &bsd).unwrap(),
            "Image assertions passed"
        );
    }

    #[test]
    fn image_passes_static_pie_arm64() {
        let file = "ELF 64-bit LSB executable, ARM aarch64, static-pie linked";
        assert!(check_image("arm64", file, GNU_BIN).is_ok());
    }

    #[test]
    fn image_fails_on_non_zero_placeholder() {
        let listing = [
            GNU_BIN,
            "-rwxr-xr-x root/root 5 2026-11-16 10:00 .dockerenv",
        ]
        .join("\n");
        let err = check_image("amd64", STATIC_X86, &listing).unwrap_err();
        assert_eq!(
            err.errors,
            vec!["expected exactly 1 executable regular file in image, found 2".to_string()]
        );
        assert_eq!(err.trailer, "Image assertions FAILED");
    }

    #[test]
    fn image_fails_on_second_executable() {
        let listing = [
            GNU_BIN,
            "-rwxr-xr-x root/root 100 2026-11-16 10:00 usr/bin/extra",
        ]
        .join("\n");
        let err = check_image("amd64", STATIC_X86, &listing).unwrap_err();
        assert_eq!(
            err.errors,
            vec!["expected exactly 1 executable regular file in image, found 2".to_string()]
        );
    }

    #[test]
    fn image_fails_on_wrong_only_executable() {
        let listing = "-rwxr-xr-x root/root 100 2026-11-16 10:00 usr/bin/other";
        let err = check_image("amd64", STATIC_X86, listing).unwrap_err();
        assert_eq!(
            err.errors,
            vec![
                "the only executable file must be usr/local/bin/vpn-sidecar, found usr/bin/other"
                    .to_string()
            ]
        );
    }

    #[test]
    fn image_fails_on_dynamic_linking() {
        let file = "ELF 64-bit LSB executable, x86-64, dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2";
        let err = check_image("amd64", file, GNU_BIN).unwrap_err();
        assert_eq!(
            err.errors,
            vec!["vpn-sidecar is not statically linked".to_string()]
        );
    }

    #[test]
    fn image_fails_on_wrong_arch() {
        let file = "ELF 64-bit LSB executable, ARM aarch64, statically linked";
        let err = check_image("amd64", file, GNU_BIN).unwrap_err();
        assert_eq!(
            err.errors,
            vec!["vpn-sidecar arch does not match x86-64".to_string()]
        );
    }

    #[test]
    fn image_fails_on_unknown_arch() {
        let err = check_image("riscv64", STATIC_X86, GNU_BIN).unwrap_err();
        assert_eq!(err.errors, vec!["unknown arch riscv64".to_string()]);
        assert_eq!(err.trailer, "");
    }

    fn test_elf64(sym_name: &str, extra: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&4u16.to_le_bytes());
        buf[62..64].copy_from_slice(&1u16.to_le_bytes());

        let shstrtab = b"\0.shstrtab\0.strtab\0.symtab\0";
        let shstrtab_off = buf.len() as u64;
        buf.extend_from_slice(shstrtab);

        let strtab_off = buf.len() as u64;
        buf.push(0);
        buf.extend_from_slice(sym_name.as_bytes());
        buf.push(0);
        let strtab_size = (buf.len() as u64) - strtab_off;

        buf.resize((buf.len() + 7) & !7, 0);
        let symtab_off = buf.len() as u64;
        buf.extend_from_slice(&[0u8; 24]);
        let mut sym = [0u8; 24];
        sym[0..4].copy_from_slice(&1u32.to_le_bytes());
        sym[4] = 0x12;
        buf.extend_from_slice(&sym);

        buf.extend_from_slice(b"/rustc/test\0");
        buf.extend_from_slice(extra);

        buf.resize((buf.len() + 7) & !7, 0);
        let shoff = buf.len() as u64;
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());

        let mut push_shdr =
            |name: u32, ty: u32, off: u64, size: u64, link: u32, info: u32, entsize: u64| {
                let mut sh = [0u8; 64];
                sh[0..4].copy_from_slice(&name.to_le_bytes());
                sh[4..8].copy_from_slice(&ty.to_le_bytes());
                sh[24..32].copy_from_slice(&off.to_le_bytes());
                sh[32..40].copy_from_slice(&size.to_le_bytes());
                sh[40..44].copy_from_slice(&link.to_le_bytes());
                sh[44..48].copy_from_slice(&info.to_le_bytes());
                sh[56..64].copy_from_slice(&entsize.to_le_bytes());
                buf.extend_from_slice(&sh);
            };

        push_shdr(0, 0, 0, 0, 0, 0, 0);
        push_shdr(1, 3, shstrtab_off, shstrtab.len() as u64, 0, 0, 0);
        push_shdr(11, 3, strtab_off, strtab_size, 0, 0, 0);
        push_shdr(19, 2, symtab_off, 48, 2, 1, 24);
        buf
    }

    #[test]
    fn elf_checks_symbols_and_raw_bytes() {
        assert!(check_elf(b"#!/bin/sh").is_err());
        let clean = test_elf64("vpn_sidecar_main", b"");
        assert_eq!(check_elf(&clean).unwrap(), "ELF boundary check passed");

        let bad_sym = test_elf64("OPENSSL_init_ssl", b"");
        let err = check_elf(&bad_sym).unwrap_err();
        assert_eq!(err.trailer, "ELF boundary check FAILED");
        assert!(err.errors[0].contains("OPENSSL_"), "{:?}", err.errors);

        let bad_raw = test_elf64("benign", b"aws_lc_0_1_sha256");
        let err_raw = check_elf(&bad_raw).unwrap_err();
        assert!(
            err_raw.errors[0].contains("aws_lc_"),
            "{:?}",
            err_raw.errors
        );
    }

    #[test]
    fn deps_checks_active_tree_and_ignores_similar_names() {
        let clean = "vpn-sidecar v0.0.0 (/src)\n├── rustls v0.23.46\n└── subtle v2.6.1\n";
        assert_eq!(
            check_deps(clean).unwrap(),
            "Dependency boundary check passed"
        );

        let bad = "vpn-sidecar v0.0.0 (/src)\n├── ring v0.17.14\n│   └── cc v1.0.0\n";
        let err = check_deps(bad).unwrap_err();
        assert_eq!(err.trailer, "Dependency boundary check FAILED");
        assert!(err.errors[0].contains("ring"), "{:?}", err.errors);
        assert!(err.errors[0].contains("cc"), "{:?}", err.errors);

        assert!(check_deps("").is_err());
    }
}
