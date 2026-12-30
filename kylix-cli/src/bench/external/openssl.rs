use anyhow::{bail, Context, Result};
use std::process::Command;

use super::{warn_if_incomplete, ExternalBenchResult, ExternalTool};

const SPEED_SECONDS: &str = "1";

pub(super) fn detect_openssl() -> Option<ExternalTool> {
    let candidates: Vec<std::path::PathBuf> = {
        let mut paths = vec![];

        let exe_name = format!("openssl{}", std::env::consts::EXE_SUFFIX);
        if let Ok(openssl_dir) =
            std::env::var("OPENSSL_DIR").or_else(|_| std::env::var("OPENSSL_ROOT_DIR"))
        {
            let base = std::path::PathBuf::from(openssl_dir);
            paths.push(base.join("bin").join(&exe_name));
        }

        if let Ok(p) = which::which("openssl") {
            paths.push(p);
        }

        #[cfg(not(target_os = "windows"))]
        {
            paths.push(std::path::PathBuf::from("/opt/homebrew/bin/openssl"));
            paths.push(std::path::PathBuf::from("/usr/local/bin/openssl"));
        }

        paths
    };

    let mut rejected = Vec::new();

    for path in candidates {
        if !path.exists() {
            continue;
        }

        let output = match Command::new(&path).arg("version").output() {
            Ok(o) => o,
            Err(_) => continue,
        };
        let version_str = String::from_utf8_lossy(&output.stdout);

        let is_supported_version = {
            fn parse_version_number(s: &str) -> Option<u64> {
                let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
                s[..end].parse::<u64>().ok()
            }

            let mut supported = false;
            let mut tokens = version_str.split_whitespace();
            while let Some(token) = tokens.next() {
                if token == "OpenSSL" {
                    if let Some(ver_token) = tokens.next() {
                        let mut parts = ver_token.split('.');
                        let major = parts.next().and_then(parse_version_number);
                        let minor = parts.next().and_then(parse_version_number);
                        if let (Some(maj), Some(min)) = (major, minor) {
                            supported = maj > 3 || (maj == 3 && min >= 5);
                        }
                    }
                    break;
                }
            }
            supported
        };

        if !is_supported_version {
            rejected.push(format!(
                "{} reports '{}'; OpenSSL 3.5 or newer is required",
                path.display(),
                version_str.trim()
            ));
            continue;
        }

        let list_output = match Command::new(&path)
            .args(["list", "-kem-algorithms"])
            .output()
        {
            Ok(o) => o,
            Err(_) => continue,
        };
        let kem_list = String::from_utf8_lossy(&list_output.stdout);

        if kem_list.contains("ML-KEM") {
            return Some(ExternalTool {
                name: "OpenSSL".to_string(),
                path,
                version: version_str.trim().to_string(),
            });
        }
        rejected.push(format!("{} does not list ML-KEM", path.display()));
    }

    for reason in rejected {
        eprintln!("Warning: OpenSSL skipped: {}", reason);
    }

    None
}

pub(super) fn run_openssl_benchmark(
    tool: &ExternalTool,
    algo: &str,
    is_kem: bool,
) -> Result<Vec<ExternalBenchResult>> {
    let output = Command::new(&tool.path)
        .args(["speed", "-seconds", SPEED_SECONDS, "-mr", algo])
        .output()
        .context("Failed to run openssl speed")?;

    // With -mr, the per-operation records go to stderr and stdout has only the +F summary.
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        if stderr.contains("Unknown algorithm") {
            bail!(
                "{} is not supported by this OpenSSL ({}): `openssl speed` cannot benchmark it",
                algo,
                tool.version
            );
        }
        bail!("openssl speed failed for {}: {}", algo, stderr.trim());
    }

    let results: Vec<ExternalBenchResult> = parse_speed_mr(&stderr, algo)
        .into_iter()
        .map(|(operation, mean_us)| ExternalBenchResult {
            tool_name: tool.name.clone(),
            algorithm: algo.to_string(),
            operation: operation.to_string(),
            mean_us,
        })
        .collect();

    let expected: &[&str] = if is_kem {
        &["keygen", "encaps", "decaps"]
    } else {
        &["keygen", "sign", "verify"]
    };
    warn_if_incomplete("OpenSSL `speed -mr`", algo, expected, &results);
    Ok(results)
}

fn speed_operation(label: &str) -> Option<&'static str> {
    match label {
        "keygen" => Some("keygen"),
        "encaps" => Some("encaps"),
        "decaps" => Some("decaps"),
        "signs" | "sign" => Some("sign"),
        "verify" => Some("verify"),
        _ => None,
    }
}

// The +R<n> tag numbers differ between KEM and signature runs, so the operation
// is taken from the preceding `+DTP:<alg>:<op>:<seconds>` record instead.
fn parse_speed_mr(stderr: &str, algo: &str) -> Vec<(&'static str, f64)> {
    let mut results = Vec::new();
    let mut pending: Option<&'static str> = None;

    for line in stderr.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("+DTP:") {
            let fields: Vec<&str> = rest.split(':').collect();
            pending = match fields.as_slice() {
                [name, op, _seconds] if *name == algo => speed_operation(op),
                _ => None,
            };
        } else if line.starts_with("+R") {
            let Some(operation) = pending.take() else {
                continue;
            };
            let fields: Vec<&str> = line.split(':').collect();
            let [_tag, count, name, elapsed] = fields.as_slice() else {
                continue;
            };
            if *name != algo {
                continue;
            }
            let (Ok(count), Ok(elapsed)) = (count.parse::<u64>(), elapsed.parse::<f64>()) else {
                continue;
            };
            if count == 0 || !elapsed.is_finite() || elapsed <= 0.0 {
                continue;
            }
            results.push((operation, elapsed * 1_000_000.0 / count as f64));
        }
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    const ML_KEM_768_MR: &str = "\
+DTP:ML-KEM-768:keygen:1
+R15:30719:ML-KEM-768:1.00
+DTP:ML-KEM-768:encaps:1
+R16:49959:ML-KEM-768:0.97
+DTP:ML-KEM-768:decaps:1
+R17:33307:ML-KEM-768:1.02
";

    const ML_DSA_44_MR: &str = "\
+DTP:ML-DSA-44:keygen:1
+R18:14542:ML-DSA-44:1.00
+DTP:ML-DSA-44:signs:1
+R19:2722:ML-DSA-44:0.98
+DTP:ML-DSA-44:verify:1
+R20:14053:ML-DSA-44:1.00
";

    fn assert_parsed(actual: &[(&str, f64)], expected: &[(&str, f64)]) {
        assert_eq!(actual.len(), expected.len(), "{:?}", actual);
        for ((op, mean), (want_op, want_mean)) in actual.iter().zip(expected) {
            assert_eq!(op, want_op);
            assert!((mean - want_mean).abs() < 1e-9, "{}: {}", op, mean);
        }
    }

    #[test]
    fn parse_speed_mr_reads_kem_operations() {
        assert_parsed(
            &parse_speed_mr(ML_KEM_768_MR, "ML-KEM-768"),
            &[
                ("keygen", 1.00e6 / 30719.0),
                ("encaps", 0.97e6 / 49959.0),
                ("decaps", 1.02e6 / 33307.0),
            ],
        );
    }

    #[test]
    fn parse_speed_mr_reads_signature_operations() {
        assert_parsed(
            &parse_speed_mr(ML_DSA_44_MR, "ML-DSA-44"),
            &[
                ("keygen", 1.00e6 / 14542.0),
                ("sign", 0.98e6 / 2722.0),
                ("verify", 1.00e6 / 14053.0),
            ],
        );
    }

    #[test]
    fn parse_speed_mr_skips_records_it_does_not_understand() {
        let output = "\
+R15:100:ML-KEM-768:1.00
+DTP:ML-KEM-768:keygen:1
+R15:0:ML-KEM-768:1.00
+DTP:ML-KEM-768:rekey:1
+R16:100:ML-KEM-768:1.00
+DTP:ML-KEM-512:encaps:1
+R16:100:ML-KEM-512:1.00
+DTP:ML-KEM-768:decaps:1
+R17:abc:ML-KEM-768:1.00
";

        assert!(parse_speed_mr(output, "ML-KEM-768").is_empty());
        assert!(parse_speed_mr("speed: Unknown algorithm X", "ML-KEM-768").is_empty());
    }
}
