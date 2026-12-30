use clap::builder::{PossibleValue, PossibleValuesParser, TypedValueParser};
use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use kylix_pqc::keys::{Algorithm, Family};
use std::path::PathBuf;

pub(crate) struct ParameterSet {
    pub(crate) algorithm: Algorithm,
    pub(crate) level: u8,
    pub(crate) detail: &'static str,
}

const fn parameter_set(algorithm: Algorithm, level: u8, detail: &'static str) -> ParameterSet {
    ParameterSet {
        algorithm,
        level,
        detail,
    }
}

pub(crate) const PARAMETER_SETS: [ParameterSet; 12] = [
    parameter_set(Algorithm::MlKem512, 1, "128-bit"),
    parameter_set(Algorithm::MlKem768, 3, "192-bit"),
    parameter_set(Algorithm::MlKem1024, 5, "256-bit"),
    parameter_set(Algorithm::MlDsa44, 2, "128-bit"),
    parameter_set(Algorithm::MlDsa65, 3, "192-bit"),
    parameter_set(Algorithm::MlDsa87, 5, "256-bit"),
    parameter_set(Algorithm::SlhDsaShake128s, 1, "small signatures"),
    parameter_set(Algorithm::SlhDsaShake128f, 1, "fast signing"),
    parameter_set(Algorithm::SlhDsaShake192s, 3, "small signatures"),
    parameter_set(Algorithm::SlhDsaShake192f, 3, "fast signing"),
    parameter_set(Algorithm::SlhDsaShake256s, 5, "small signatures"),
    parameter_set(Algorithm::SlhDsaShake256f, 5, "fast signing"),
];

pub(crate) fn supported_algorithms() -> impl Iterator<Item = Algorithm> {
    PARAMETER_SETS.iter().map(|set| set.algorithm)
}

pub(crate) fn argument_name(algorithm: Algorithm) -> String {
    algorithm.as_str().to_ascii_lowercase()
}

fn algorithm_parser(offers: fn(Family) -> bool) -> impl TypedValueParser<Value = Algorithm> {
    let values = PARAMETER_SETS
        .iter()
        .filter(|set| offers(set.algorithm.family()))
        .map(|set| {
            PossibleValue::new(argument_name(set.algorithm)).help(format!(
                "{} (NIST Security Level {}, {})",
                set.algorithm, set.level, set.detail
            ))
        });
    PossibleValuesParser::new(values).try_map(|name| {
        supported_algorithms()
            .find(|algorithm| argument_name(*algorithm) == name)
            .ok_or("unknown algorithm")
    })
}

/// Post-quantum cryptography CLI tool
#[derive(Parser)]
#[command(name = "kylix")]
#[command(author, version, about, long_about = None)]
pub(crate) struct Cli {
    /// Enable verbose output
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Generate a new key pair
    Keygen {
        /// Algorithm to use
        #[arg(short, long, value_parser = algorithm_parser(|_| true), default_value = "ml-kem-768")]
        algo: Algorithm,

        /// Output file prefix (creates `<prefix>.pub` and `<prefix>.sec`)
        #[arg(short, long)]
        output: String,

        /// Encoding format for the key files: standard PEM, or its DER content in hex or base64.
        /// When omitted, output defaults to PEM.
        #[arg(short, long, value_enum)]
        format: Option<OutputFormat>,
    },

    /// Encapsulate a shared secret using a public key
    Encaps {
        /// Path to the public key file
        #[arg(long = "pub")]
        pubkey: PathBuf,

        /// Output file for ciphertext (writes to stdout if not specified)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Write the shared secret to this file (readable by the current user only).
        /// When omitted, it is printed to stderr only if stderr is a terminal, as
        /// "Shared secret: <value>" (with -f pem, a "Shared secret:" line followed by the PEM
        /// block); otherwise the command fails before producing any output.
        /// The shared secret is never written to stdout.
        #[arg(long = "secret-file")]
        secret_file: Option<PathBuf>,

        /// Encoding format for the ciphertext and the shared secret.
        /// When omitted, output defaults to hex.
        #[arg(short, long, value_enum)]
        format: Option<OutputFormat>,

        /// Encoding format for the key file. When omitted, it is auto-detected.
        #[arg(long, value_enum)]
        key_format: Option<OutputFormat>,
    },

    /// Decapsulate a shared secret using a secret key
    Decaps {
        /// Path to the secret key file
        #[arg(long = "key")]
        key: PathBuf,

        /// Path to the ciphertext file (reads from stdin if not specified)
        #[arg(short, long)]
        input: Option<PathBuf>,

        /// Write the shared secret to this file (readable by the current user only).
        /// When omitted, it is printed to stderr only if both stderr and stdout are terminals, as
        /// "Shared secret: <value>" (with -f pem, a "Shared secret:" line followed by the PEM
        /// block); otherwise the command fails before producing any output.
        /// The shared secret is never written to stdout.
        #[arg(long = "secret-file")]
        secret_file: Option<PathBuf>,

        /// Encoding format for the ciphertext and the shared secret.
        /// When specified, the ciphertext must match this format (no auto-detect fallback).
        /// When omitted, the ciphertext is auto-detected and output defaults to hex.
        #[arg(short, long, value_enum)]
        format: Option<OutputFormat>,

        /// Encoding format for the key file. When omitted, it is auto-detected.
        #[arg(long, value_enum)]
        key_format: Option<OutputFormat>,
    },

    /// Sign a file using ML-DSA or SLH-DSA
    Sign {
        /// Path to the signing key file
        #[arg(long = "key")]
        key: PathBuf,

        /// Input file to sign
        #[arg(short, long)]
        input: PathBuf,

        /// Output file for signature
        #[arg(short, long)]
        output: PathBuf,

        /// Encoding format for the signature. When omitted, output defaults to hex.
        #[arg(short, long, value_enum)]
        format: Option<OutputFormat>,

        /// Encoding format for the key file. When omitted, it is auto-detected.
        #[arg(long, value_enum)]
        key_format: Option<OutputFormat>,

        /// Signature algorithm (only needed for SLH-DSA key files in the old format)
        #[arg(long, value_parser = algorithm_parser(|family| family != Family::MlKem))]
        algo: Option<Algorithm>,
    },

    /// Verify a signature using ML-DSA or SLH-DSA
    Verify {
        /// Path to the verification (public) key file
        #[arg(long = "pub")]
        pubkey: PathBuf,

        /// Input file that was signed
        #[arg(short, long)]
        input: PathBuf,

        /// Signature file
        #[arg(short, long)]
        signature: PathBuf,

        /// Encoding format for the signature file.
        /// When specified, the signature must match this format (no auto-detect fallback).
        /// When omitted, input is auto-detected.
        #[arg(short, long, value_enum)]
        format: Option<OutputFormat>,

        /// Encoding format for the key file. When omitted, it is auto-detected.
        #[arg(long, value_enum)]
        key_format: Option<OutputFormat>,

        /// Signature algorithm (only needed for SLH-DSA key files in the old format)
        #[arg(long, value_parser = algorithm_parser(|family| family != Family::MlKem))]
        algo: Option<Algorithm>,
    },

    /// Display information about supported algorithms
    Info,

    /// Generate shell completion scripts
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: Shell,
    },

    /// Run performance benchmarks
    #[cfg(feature = "bench")]
    Bench {
        /// Algorithm to benchmark (default: all ML-KEM and ML-DSA variants). Select SLH-DSA explicitly.
        #[arg(short, long, value_parser = algorithm_parser(|_| true))]
        algo: Option<Algorithm>,

        /// Number of iterations
        #[arg(
            short,
            long,
            default_value = "1000",
            value_parser = clap::value_parser!(u64).range(1..=crate::bench::MAX_ITERATIONS)
        )]
        iterations: u64,

        /// Output file for results (stdout if not specified)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Output format
        #[arg(long, value_enum, default_value = "text")]
        report: crate::bench::ReportFormat,

        /// Compare with external PQC implementations (OpenSSL, liboqs)
        #[arg(long)]
        compare: bool,

        /// Specific tools to compare with (comma-separated)
        #[arg(long, value_enum, value_delimiter = ',', requires = "compare")]
        with: Option<Vec<crate::bench::CompareTool>>,
    },
}

#[derive(Copy, Clone, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum OutputFormat {
    /// Hexadecimal encoding
    #[default]
    Hex,
    /// Base64 encoding
    Base64,
    /// PEM format
    Pem,
}
