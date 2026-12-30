use anyhow::Result;
use kylix_bench::BenchmarkResult;
use kylix_pqc::keys::{Algorithm, Family};
use kylix_pqc::ml_dsa::{self, Signer};
use kylix_pqc::ml_kem::{self, Kem};
use kylix_pqc::slh_dsa;
use rand::rng;
use std::time::{Duration, Instant};

fn run_benchmark<F>(iterations: u64, mut f: F) -> Vec<Duration>
where
    F: FnMut(),
{
    for _ in 0..iterations.min(10) {
        f();
    }

    let mut times = Vec::with_capacity(iterations.min(super::MAX_ITERATIONS) as usize);
    for _ in 0..iterations {
        let start = Instant::now();
        f();
        times.push(start.elapsed());
    }
    times
}

fn bench_kem_variant<K: Kem>(algo_name: &str, iterations: u64) -> Vec<BenchmarkResult> {
    let mut results = Vec::new();

    {
        let mut bench_rng = rng();
        let times = run_benchmark(iterations, || {
            K::keygen(&mut bench_rng).unwrap();
        });
        results.push(BenchmarkResult::new(
            algo_name, "keygen", iterations, &times,
        ));
    }

    {
        let mut setup_rng = rng();
        let (_dk, ek) = K::keygen(&mut setup_rng).unwrap();
        let mut bench_rng = rng();
        let times = run_benchmark(iterations, || {
            K::encaps(&ek, &mut bench_rng).unwrap();
        });
        results.push(BenchmarkResult::new(
            algo_name, "encaps", iterations, &times,
        ));
    }

    {
        let mut setup_rng = rng();
        let (dk, ek) = K::keygen(&mut setup_rng).unwrap();
        let (ct, _) = K::encaps(&ek, &mut setup_rng).unwrap();
        let times = run_benchmark(iterations, || {
            K::decaps(&dk, &ct).unwrap();
        });
        results.push(BenchmarkResult::new(
            algo_name, "decaps", iterations, &times,
        ));
    }

    results
}

fn bench_dsa_variant<S: Signer>(algo: Algorithm, iterations: u64) -> Vec<BenchmarkResult> {
    let algo_name = algo.as_str();
    let mut results = Vec::new();
    // liboqs speed_sig signs 50 bytes.
    let message: &[u8] = if algo.family() == Family::SlhDsa {
        b"The quick brown fox jumps over the lazy dog"
    } else {
        &[0; 50]
    };

    {
        let mut bench_rng = rng();
        let times = run_benchmark(iterations, || {
            S::keygen(&mut bench_rng).unwrap();
        });
        results.push(BenchmarkResult::new(
            algo_name, "keygen", iterations, &times,
        ));
    }

    {
        let mut setup_rng = rng();
        let (sk, _vk) = S::keygen(&mut setup_rng).unwrap();
        let mut input = message.to_vec();
        let mut counter = 0_u64;
        let times = run_benchmark(iterations, || {
            // Deterministic ML-DSA would repeat one rejection sequence for the entire trial.
            if algo.family() != Family::SlhDsa {
                counter += 1;
                input[..8].copy_from_slice(&counter.to_le_bytes());
            }
            S::sign(&sk, &input).unwrap();
        });
        results.push(BenchmarkResult::new(algo_name, "sign", iterations, &times));
    }

    {
        let mut setup_rng = rng();
        let (sk, vk) = S::keygen(&mut setup_rng).unwrap();
        let sig = S::sign(&sk, message).unwrap();
        let times = run_benchmark(iterations, || {
            S::verify(&vk, message, &sig).unwrap();
        });
        results.push(BenchmarkResult::new(
            algo_name, "verify", iterations, &times,
        ));
    }

    results
}

pub(super) fn bench_algorithm(algo: Algorithm, iterations: u64) -> Result<Vec<BenchmarkResult>> {
    macro_rules! bench_kem {
        ($module:ident, $scheme:ident) => {
            bench_kem_variant::<ml_kem::$scheme>(algo.as_str(), iterations)
        };
    }
    macro_rules! bench_ml_dsa {
        ($module:ident, $scheme:ident) => {
            bench_dsa_variant::<ml_dsa::$scheme>(algo, iterations)
        };
    }
    macro_rules! bench_slh_dsa {
        ($module:ident, $scheme:ident) => {
            bench_dsa_variant::<slh_dsa::$scheme>(algo, iterations)
        };
    }

    Ok(if algo.family() == Family::MlKem {
        dispatch_kem!(algo, bench_kem)
    } else {
        dispatch_signature!(algo, bench_ml_dsa, bench_slh_dsa)
    })
}
