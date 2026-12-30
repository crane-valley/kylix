use kylix_bench::BenchmarkResult;
use kylix_pqc::ml_dsa::{MlDsa44, MlDsa65, MlDsa87, Signer};
use kylix_pqc::ml_kem::{Kem, MlKem1024, MlKem512, MlKem768};
use kylix_pqc::slh_dsa::{
    SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f,
    SlhDsaShake256s,
};
use rand::rng;
use std::time::{Duration, Instant};

use crate::cli::Algorithm;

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
    let algo_name = algo.to_string();
    let algo_name = algo_name.as_str();
    let mut results = Vec::new();
    // liboqs speed_sig signs 50 bytes.
    let message: &[u8] = if algo.is_slh_dsa() {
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
            if !algo.is_slh_dsa() {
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

pub(super) fn bench_algorithm(algo: Algorithm, iterations: u64) -> Vec<BenchmarkResult> {
    let algo_name = algo.to_string();

    match algo {
        Algorithm::MlKem512 => bench_kem_variant::<MlKem512>(&algo_name, iterations),
        Algorithm::MlKem768 => bench_kem_variant::<MlKem768>(&algo_name, iterations),
        Algorithm::MlKem1024 => bench_kem_variant::<MlKem1024>(&algo_name, iterations),
        Algorithm::MlDsa44 => bench_dsa_variant::<MlDsa44>(algo, iterations),
        Algorithm::MlDsa65 => bench_dsa_variant::<MlDsa65>(algo, iterations),
        Algorithm::MlDsa87 => bench_dsa_variant::<MlDsa87>(algo, iterations),
        Algorithm::SlhDsaShake128s => bench_dsa_variant::<SlhDsaShake128s>(algo, iterations),
        Algorithm::SlhDsaShake128f => bench_dsa_variant::<SlhDsaShake128f>(algo, iterations),
        Algorithm::SlhDsaShake192s => bench_dsa_variant::<SlhDsaShake192s>(algo, iterations),
        Algorithm::SlhDsaShake192f => bench_dsa_variant::<SlhDsaShake192f>(algo, iterations),
        Algorithm::SlhDsaShake256s => bench_dsa_variant::<SlhDsaShake256s>(algo, iterations),
        Algorithm::SlhDsaShake256f => bench_dsa_variant::<SlhDsaShake256f>(algo, iterations),
    }
}
