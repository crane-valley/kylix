use anyhow::{anyhow, bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{warn_if_incomplete, ExternalBenchResult, ExternalTool};

fn duration_seconds(iterations: u64) -> u64 {
    (iterations / 10_000).max(1)
}

pub(super) fn detect_liboqs() -> Option<ExternalTool> {
    let candidates: Vec<std::path::PathBuf> = {
        let mut paths = vec![];

        if let Ok(p) = std::env::var("LIBOQS_SPEED_KEM") {
            paths.push(std::path::PathBuf::from(p));
        }

        if let Ok(liboqs_dir) = std::env::var("LIBOQS_DIR") {
            let base = std::path::PathBuf::from(&liboqs_dir);
            let exe_name = format!("speed_kem{}", std::env::consts::EXE_SUFFIX);
            for subdir in ["bin", "build/tests", "tests"] {
                paths.push(base.join(subdir).join(&exe_name));
            }
        }

        if let Ok(p) = which::which("speed_kem") {
            paths.push(p);
        }

        #[cfg(target_os = "windows")]
        {
            if let Ok(vcpkg_root) = std::env::var("VCPKG_ROOT") {
                let base = std::path::PathBuf::from(&vcpkg_root).join("buildtrees\\liboqs\\src");
                if let Ok(entries) = std::fs::read_dir(&base) {
                    for entry in entries.flatten() {
                        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                            for build_type in ["x64-Release", "x64-Debug"] {
                                let speed_kem = entry
                                    .path()
                                    .join("out\\build")
                                    .join(build_type)
                                    .join("tests\\speed_kem.exe");
                                if speed_kem.exists() {
                                    paths.push(speed_kem);
                                }
                            }
                        }
                    }
                }
            }
        }

        paths
    };

    for path in candidates {
        if !path.exists() {
            continue;
        }

        let output = match Command::new(&path).arg("--help").output() {
            Ok(o) => o,
            Err(_) => continue,
        };
        let stdout_text = String::from_utf8_lossy(&output.stdout);
        let stderr_text = String::from_utf8_lossy(&output.stderr);
        let help_text = format!("{}{}", stdout_text, stderr_text);

        if help_text.contains("speed_kem") {
            return Some(ExternalTool {
                name: "liboqs".to_string(),
                path,
                version: "detected".to_string(),
            });
        }
    }

    None
}

pub(super) fn run_liboqs_kem_benchmark(
    tool: &ExternalTool,
    algo: &str,
    iterations: u64,
) -> Result<Vec<ExternalBenchResult>> {
    let liboqs_algo = match algo {
        "ML-KEM-512" => "ML-KEM-512",
        "ML-KEM-768" => "ML-KEM-768",
        "ML-KEM-1024" => "ML-KEM-1024",
        _ => bail!("{} is not covered by the liboqs comparison", algo),
    };

    let duration = duration_seconds(iterations);

    let output = Command::new(&tool.path)
        .args(["-d", &duration.to_string(), liboqs_algo])
        .output()
        .context("Failed to run liboqs speed_kem")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!(
            "liboqs speed_kem failed for {}: {}",
            algo,
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let results = parse_liboqs_output(&stdout, &tool.name, algo)?;
    warn_if_incomplete(
        "liboqs speed_kem",
        algo,
        &["keygen", "encaps", "decaps"],
        &results,
    );
    Ok(results)
}

pub(super) fn run_liboqs_sig_benchmark(
    tool: &ExternalTool,
    algo: &str,
    iterations: u64,
) -> Result<Vec<ExternalBenchResult>> {
    let liboqs_algo = match algo {
        "ML-DSA-44" => "ML-DSA-44",
        "ML-DSA-65" => "ML-DSA-65",
        "ML-DSA-87" => "ML-DSA-87",
        _ => bail!("{} is not covered by the liboqs comparison", algo),
    };

    let sig_path = find_speed_sig(&tool.path, || which::which("speed_sig").ok())?;

    let duration = duration_seconds(iterations);

    let output = Command::new(&sig_path)
        .args(["-d", &duration.to_string(), liboqs_algo])
        .output()
        .context("Failed to run liboqs speed_sig")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!(
            "liboqs speed_sig failed for {}: {}",
            algo,
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let results = parse_liboqs_output(&stdout, &tool.name, algo)?;
    warn_if_incomplete(
        "liboqs speed_sig",
        algo,
        &["keygen", "sign", "verify"],
        &results,
    );
    Ok(results)
}

fn find_speed_sig<F>(speed_kem_path: &Path, fallback: F) -> Result<PathBuf>
where
    F: FnOnce() -> Option<PathBuf>,
{
    let speed_sig_name = if cfg!(windows) {
        "speed_sig.exe"
    } else {
        "speed_sig"
    };

    speed_kem_path
        .parent()
        .map(|parent| parent.join(speed_sig_name))
        .filter(|path| path.exists())
        .or_else(fallback)
        .ok_or_else(|| anyhow!("liboqs speed_sig executable not found"))
}

fn parse_liboqs_output(
    output: &str,
    tool_name: &str,
    algo: &str,
) -> Result<Vec<ExternalBenchResult>> {
    let mut results = Vec::new();

    for line in output.lines() {
        let mut columns = line.split('|').map(str::trim);
        let operation = match columns.next() {
            Some("keypair") => "keygen",
            Some(op @ ("keygen" | "encaps" | "decaps" | "sign" | "verify")) => op,
            _ => continue,
        };
        if let Some(mean_us) = columns.nth(2).and_then(|mean| mean.parse().ok()) {
            results.push(ExternalBenchResult {
                tool_name: tool_name.to_string(),
                algorithm: algo.to_string(),
                operation: operation.to_string(),
                mean_us,
            });
        }
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn liboqs_time_budget_matches_ci() {
        assert_eq!(duration_seconds(1), 1);
        assert_eq!(duration_seconds(30_000), 3);
    }

    #[test]
    fn parses_speed_sig_keypair_as_keygen() {
        let output = "  keypair | 100 | 3.0 | 30.125 | 0.2\nsignature bytes | 1 | 2 | 3";
        let results = parse_liboqs_output(output, "liboqs", "ML-DSA-44").unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].operation, "keygen");
        assert_eq!(results[0].mean_us, 30.125);
    }

    #[test]
    fn find_speed_sig_reports_a_missing_executable() {
        let temp_dir = tempfile::tempdir().unwrap();
        let speed_kem = temp_dir.path().join("speed_kem");

        let error = find_speed_sig(&speed_kem, || None).unwrap_err();

        assert_eq!(error.to_string(), "liboqs speed_sig executable not found");
    }

    #[test]
    fn parse_liboqs_output_accepts_all_supported_operations() {
        let output = r#"
Operation | Iterations | Total time (s) | Time (us): mean | pop. stdev
  keygen | 1 | 1.0 | 10.25 | 100.0
encaps | 2 | 2.0 | 20.5 | 200.0
decaps | 3 | 3.0 | 30.75 | 300.0
sign | 4 | 4.0 | 40.125 | 400.0
verify | 5 | 5.0 | 50.625 | 500.0
"#;

        let results = parse_liboqs_output(output, "liboqs", "ML-KEM-768").unwrap();

        assert_eq!(results.len(), 5);
        for (result, (operation, mean_us)) in results.iter().zip([
            ("keygen", 10.25),
            ("encaps", 20.5),
            ("decaps", 30.75),
            ("sign", 40.125),
            ("verify", 50.625),
        ]) {
            assert_eq!(result.tool_name, "liboqs");
            assert_eq!(result.algorithm, "ML-KEM-768");
            assert_eq!(result.operation, operation);
            assert_eq!(result.mean_us, mean_us);
        }
    }

    #[test]
    fn parse_liboqs_output_ignores_unrecognized_and_malformed_rows() {
        let output = r#"
unknown | 1 | 1.0 | 99.0
keygen | 1 | 1.0
encaps | 1 | 1.0 | not-a-number
verify without delimiters
"#;

        assert!(parse_liboqs_output(output, "liboqs", "ML-KEM-768")
            .unwrap()
            .is_empty());
        assert!(parse_liboqs_output("", "liboqs", "ML-KEM-768")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn parse_liboqs_output_uses_the_fourth_column() {
        let output = "keygen | 123 | 456.0 | 789.25 | 999.0";

        let results = parse_liboqs_output(output, "liboqs", "ML-KEM-768").unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].mean_us, 789.25);
    }
}
