mod liboqs;
mod openssl;

use std::path::PathBuf;

use super::CompareTool;
use liboqs::{detect_liboqs, run_liboqs_kem_benchmark, run_liboqs_sig_benchmark};
use openssl::{detect_openssl, run_openssl_benchmark};

#[derive(Debug, Clone)]
pub(super) struct ExternalTool {
    pub(super) name: String,
    pub(super) path: PathBuf,
    pub(super) version: String,
}

#[derive(Debug, Clone)]
pub(super) struct ExternalBenchResult {
    pub(super) tool_name: String,
    pub(super) algorithm: String,
    pub(super) operation: String,
    pub(super) mean_us: f64,
}

pub(super) fn detect_external_tools(filter: Option<&Vec<CompareTool>>) -> Vec<ExternalTool> {
    let mut tools = Vec::new();

    let should_include = |tool: CompareTool| -> bool { filter.is_none_or(|f| f.contains(&tool)) };

    if should_include(CompareTool::Liboqs) {
        if let Some(tool) = detect_liboqs() {
            tools.push(tool);
        }
    }

    if should_include(CompareTool::Openssl) {
        if let Some(tool) = detect_openssl() {
            tools.push(tool);
        }
    }

    tools
}

pub(super) fn run_external_benchmarks(
    tools: &[ExternalTool],
    algo: &str,
    is_kem: bool,
    iterations: u64,
) -> Vec<ExternalBenchResult> {
    let mut results = Vec::new();

    for tool in tools {
        let tool_results = if tool.name == "liboqs" {
            if is_kem {
                run_liboqs_kem_benchmark(tool, algo, iterations)
            } else {
                run_liboqs_sig_benchmark(tool, algo, iterations)
            }
        } else if tool.name == "OpenSSL" {
            run_openssl_benchmark(tool, algo, is_kem)
        } else {
            Ok(vec![])
        };

        match tool_results {
            Ok(r) => results.extend(r),
            Err(e) => eprintln!(
                "Warning: benchmark for tool '{}' on algorithm '{}' failed: {}",
                tool.name, algo, e
            ),
        }
    }

    results
}

fn warn_if_incomplete(
    source: &str,
    algo: &str,
    expected: &[&str],
    results: &[ExternalBenchResult],
) {
    let missing: Vec<&str> = expected
        .iter()
        .copied()
        .filter(|op| !results.iter().any(|r| r.operation == *op))
        .collect();
    if !missing.is_empty() {
        eprintln!(
            "Warning: could not read {} output for {}: expected {}, missing {}",
            source,
            algo,
            expected.join(", "),
            missing.join(", ")
        );
    }
}
