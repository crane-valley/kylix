use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use std::fs;
use std::path::Path;

pub fn write_old_key_pair(dir: &Path, name: &str, algo: &str, format: &str) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/keys-0.5.3");
    for kind in ["pub", "sec"] {
        let pem = fs::read_to_string(fixtures.join(format!("{algo}.{kind}"))).unwrap();
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let text = match format {
            "pem" => pem,
            "base64" => body,
            "hex" => hex::encode(BASE64.decode(body).unwrap()),
            _ => panic!("unknown format {format}"),
        };
        fs::write(dir.join(format!("{name}.{kind}")), text).unwrap();
    }
}
