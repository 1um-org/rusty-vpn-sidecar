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
const TEST_COUNT: u32 = 12;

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
        "Jan" | "Feb" | "Mar" | "Apr" | "May" | "Jun" | "Jul" | "Aug" | "Sep" | "Oct" | "Nov" | "Dec"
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Harness output with T1..T12; ids in `pass` print PASS, the rest print the image-missing FAIL.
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

    const ALL: &str = "T1 T2 T3 T4 T5 T6 T7 T8 T9 T10 T11 T12";

    #[test]
    fn expect_passes_all_pass_with_exit_zero() {
        let out = harness(&ALL.split(' ').collect::<Vec<_>>());
        let ok = check_expect(&out, "0\n", ALL, "").unwrap();
        assert_eq!(ok, "Wave expectation check passed (harness exit code 0)");
    }

    #[test]
    fn expect_passes_mixed_wave() {
        let out = harness(&["T8"]);
        let missing = "T1 T2 T3 T4 T5 T6 T7 T9 T10 T11 T12";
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
        let out = "T1 PASS\nT2 FAIL: leaked 1.2.3.4\nT6 FAIL: dns leak\n";
        assert_eq!(check_control(out).unwrap(), "Leaky control check passed");
    }

    #[test]
    fn control_fails_without_leak_text() {
        let out = "T1 PASS\nT2 FAIL: timeout\nT6 FAIL: dns leak\n";
        let err = check_control(out).unwrap_err();
        assert_eq!(err.errors, vec!["control: expected 'T2 FAIL: ... leak'".to_string()]);
        assert_eq!(err.trailer, "Leaky control check FAILED");
    }

    #[test]
    fn control_fails_on_missing_t1() {
        let out = "T2 FAIL: leak\nT6 FAIL: leak\n";
        let err = check_control(out).unwrap_err();
        assert_eq!(err.errors, vec!["control: expected 'T1 PASS'".to_string()]);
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
        let listing = [GNU_BIN, "-rwxr-xr-x root/root 5 2026-11-16 10:00 .dockerenv"].join("\n");
        let err = check_image("amd64", STATIC_X86, &listing).unwrap_err();
        assert_eq!(
            err.errors,
            vec!["expected exactly 1 executable regular file in image, found 2".to_string()]
        );
        assert_eq!(err.trailer, "Image assertions FAILED");
    }

    #[test]
    fn image_fails_on_second_executable() {
        let listing =
            [GNU_BIN, "-rwxr-xr-x root/root 100 2026-11-16 10:00 usr/bin/extra"].join("\n");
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
            vec!["the only executable file must be usr/local/bin/vpn-sidecar, found usr/bin/other"
                .to_string()]
        );
    }

    #[test]
    fn image_fails_on_dynamic_linking() {
        let file = "ELF 64-bit LSB executable, x86-64, dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2";
        let err = check_image("amd64", file, GNU_BIN).unwrap_err();
        assert_eq!(err.errors, vec!["vpn-sidecar is not statically linked".to_string()]);
    }

    #[test]
    fn image_fails_on_wrong_arch() {
        let file = "ELF 64-bit LSB executable, ARM aarch64, statically linked";
        let err = check_image("amd64", file, GNU_BIN).unwrap_err();
        assert_eq!(err.errors, vec!["vpn-sidecar arch does not match x86-64".to_string()]);
    }

    #[test]
    fn image_fails_on_unknown_arch() {
        let err = check_image("riscv64", STATIC_X86, GNU_BIN).unwrap_err();
        assert_eq!(err.errors, vec!["unknown arch riscv64".to_string()]);
        assert_eq!(err.trailer, "");
    }
}
