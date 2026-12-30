use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkResult {
    pub algorithm: String,
    pub operation: String,
    pub iterations: u64,
    pub total_time: Duration,
    pub mean: Duration,
    pub std_dev: Duration,
    pub throughput: f64,
}

impl BenchmarkResult {
    pub fn new(algorithm: &str, operation: &str, iterations: u64, times: &[Duration]) -> Self {
        let total_time: Duration = times.iter().sum();
        let mean_nanos = total_time.as_nanos() as f64 / iterations as f64;
        let mean = Duration::from_nanos(mean_nanos as u64);

        let variance = times
            .iter()
            .map(|t| {
                let diff = t.as_nanos() as f64 - mean_nanos;
                diff * diff
            })
            .sum::<f64>()
            / times.len() as f64;
        let std_dev = Duration::from_nanos(variance.sqrt() as u64);

        let throughput = iterations as f64 / total_time.as_secs_f64();

        Self {
            algorithm: algorithm.to_string(),
            operation: operation.to_string(),
            iterations,
            total_time,
            mean,
            std_dev,
            throughput,
        }
    }

    pub fn format(&self) -> String {
        format!(
            "{} {}: {:.2} µs/op ({:.0} ops/sec)",
            self.algorithm,
            self.operation,
            self.mean.as_nanos() as f64 / 1000.0,
            self.throughput
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub library: String,
    pub timestamp: String,
    pub system: SystemInfo,
    pub results: Vec<BenchmarkResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub os: String,
    pub arch: String,
    pub num_cpus: usize,
}

impl SystemInfo {
    pub fn current() -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            num_cpus: std::thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(1),
        }
    }
}

impl BenchmarkReport {
    pub fn new(library: &str) -> Self {
        Self {
            library: library.to_string(),
            timestamp: unix_timestamp(),
            system: SystemInfo::current(),
            results: Vec::new(),
        }
    }

    pub fn add_result(&mut self, result: BenchmarkResult) {
        self.results.push(result);
    }

    pub fn save_json(&self, path: &str) -> std::io::Result<()> {
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        std::fs::write(path, json)
    }

    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        md.push_str(&format!("# {} Benchmark Results\n\n", self.library));
        md.push_str(&format!("**Date:** {}\n\n", self.timestamp));
        md.push_str(&format!(
            "**System:** {} ({}, {} CPUs)\n\n",
            self.system.os, self.system.arch, self.system.num_cpus
        ));
        md.push_str("## Results\n\n");
        md.push_str(
            "| Algorithm | Operation | Mean (µs) | Std Dev (µs) | Throughput (ops/sec) |\n",
        );
        md.push_str(
            "|-----------|-----------|-----------|--------------|----------------------|\n",
        );

        for result in &self.results {
            md.push_str(&format!(
                "| {} | {} | {:.2} | {:.2} | {:.0} |\n",
                result.algorithm,
                result.operation,
                result.mean.as_nanos() as f64 / 1000.0,
                result.std_dev.as_nanos() as f64 / 1000.0,
                result.throughput
            ));
        }

        md
    }
}

fn unix_timestamp() -> String {
    use std::time::SystemTime;
    let duration = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}", duration.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_benchmark_result_creation() {
        let times: Vec<Duration> = (0..100).map(|_| Duration::from_micros(50)).collect();
        let result = BenchmarkResult::new("ML-KEM-768", "keygen", 100, &times);

        assert_eq!(result.algorithm, "ML-KEM-768");
        assert_eq!(result.operation, "keygen");
        assert_eq!(result.iterations, 100);
        assert!(result.throughput > 0.0);
    }

    #[test]
    fn test_system_info() {
        let info = SystemInfo::current();
        assert!(!info.os.is_empty());
        assert!(!info.arch.is_empty());
        assert!(info.num_cpus > 0);
    }

    #[test]
    fn test_report_markdown() {
        let mut report = BenchmarkReport::new("kylix-ml-kem");
        let times: Vec<Duration> = (0..10).map(|_| Duration::from_micros(50)).collect();
        report.add_result(BenchmarkResult::new("ML-KEM-768", "keygen", 10, &times));

        let md = report.to_markdown();
        assert!(md.contains("ML-KEM-768"));
        assert!(md.contains("keygen"));
    }
}
