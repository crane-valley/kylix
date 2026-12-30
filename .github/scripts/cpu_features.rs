use kylix_core::lanes::Engine;

kylix_core::define_has_avx2!();

#[cfg(target_arch = "x86_64")]
fn backends() -> Vec<(&'static str, bool)> {
    use std::arch::is_x86_feature_detected as cpu_has;
    vec![
        ("AVX2 arithmetic", has_avx2()),
        ("AVX2 Keccak, 4 lanes", Engine::<4>::detect().is_some()),
        ("AVX-512F Keccak, 8 lanes", Engine::<8>::detect().is_some()),
        ("AVX-512VL", cpu_has!("avx512vl")),
        ("AVX-512BW", cpu_has!("avx512bw")),
        ("AVX-512VBMI", cpu_has!("avx512vbmi")),
    ]
}

#[cfg(target_arch = "aarch64")]
fn backends() -> Vec<(&'static str, bool)> {
    vec![
        ("NEON arithmetic", has_neon()),
        (
            "SHA-3 Keccak, 2 lanes",
            Engine::<2>::detect().is_some_and(Engine::is_extended),
        ),
        ("SHA-3 at compile time", cfg!(target_feature = "sha3")),
    ]
}

fn main() {
    println!("Backends that Kylix detects on this runner:\n");
    for (name, detected) in backends() {
        println!("- {name}: {}", if detected { "yes" } else { "no" });
    }
}
