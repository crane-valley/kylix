use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use kylix_pqc::keys::{Algorithm, Family};
use rand::rngs::SysRng;
use rand::TryRng;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::cli::OutputFormat;

#[cfg(windows)]
mod windows_secret;
#[cfg(windows)]
use windows_secret::create_new_owner_only;

const PEM_LINE_WIDTH: usize = 64;
const PEM_BYTES_PER_LINE: usize = PEM_LINE_WIDTH / 4 * 3;
const PEM_BEGIN: &str = "-----BEGIN ";
const PEM_END: &str = "-----END ";
const PEM_DASHES: &str = "-----";

const MESSAGE_CHUNK_SIZE: usize = 64 * 1024;

pub(crate) fn stream_message(
    mut reader: impl Read,
    mut update: impl FnMut(&[u8]),
) -> io::Result<u64> {
    let mut buffer = Zeroizing::new(vec![0u8; MESSAGE_CHUNK_SIZE]);
    let mut total = 0u64;
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(total),
            Ok(n) => {
                total = total
                    .checked_add(n as u64)
                    .ok_or_else(|| io::Error::other("Input too long"))?;
                update(&buffer[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

pub(crate) const CIPHERTEXT_LABEL: &str = "ML-KEM CIPHERTEXT";

pub(crate) fn signature_label(algorithm: Algorithm) -> &'static str {
    if algorithm.family() == Family::SlhDsa {
        "SLH-DSA SIGNATURE"
    } else {
        "ML-DSA SIGNATURE"
    }
}

pub(crate) fn encode_output(data: &[u8], format: OutputFormat, label: &str) -> Zeroizing<String> {
    match format {
        OutputFormat::Hex => Zeroizing::new(hex::encode(data)),
        OutputFormat::Base64 => Zeroizing::new(BASE64.encode(data)),
        OutputFormat::Pem => encode_pem(data, label),
    }
}

struct FixedWriter<'a> {
    rest: &'a mut [u8],
}

impl<'a> FixedWriter<'a> {
    fn reserve(&mut self, len: usize) -> &'a mut [u8] {
        let (front, back) = std::mem::take(&mut self.rest).split_at_mut(len);
        self.rest = back;
        front
    }

    fn put(&mut self, bytes: &[u8]) {
        self.reserve(bytes.len()).copy_from_slice(bytes);
    }
}

// The text is written into one allocation of its final size. A String grown with format! or
// push_str reallocates and leaves unzeroized copies of secret key material in freed blocks,
// and Engine::encode_string goes through an unzeroized stack buffer.
fn encode_pem(data: &[u8], label: &str) -> Zeroizing<String> {
    let encoded_len =
        |len: usize| base64::encoded_len(len, true).expect("PEM body length overflows usize");
    let body_len = encoded_len(data.len());
    let line_breaks = body_len.div_ceil(PEM_LINE_WIDTH).saturating_sub(1);
    let total = PEM_BEGIN.len()
        + PEM_END.len()
        + 2 * (label.len() + PEM_DASHES.len())
        + 2
        + body_len
        + line_breaks;

    let mut buf = Zeroizing::new(vec![0u8; total]);
    let allocation = (buf.as_ptr(), buf.capacity());
    {
        let mut out = FixedWriter {
            rest: buf.as_mut_slice(),
        };
        out.put(PEM_BEGIN.as_bytes());
        out.put(label.as_bytes());
        out.put(PEM_DASHES.as_bytes());
        out.put(b"\n");
        for (index, chunk) in data.chunks(PEM_BYTES_PER_LINE).enumerate() {
            if index > 0 {
                out.put(b"\n");
            }
            BASE64
                .encode_slice(chunk, out.reserve(encoded_len(chunk.len())))
                .expect("PEM line buffer has the encoded length");
        }
        out.put(b"\n");
        out.put(PEM_END.as_bytes());
        out.put(label.as_bytes());
        out.put(PEM_DASHES.as_bytes());
        debug_assert!(out.rest.is_empty());
    }

    let text = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *buf)).expect("PEM text is valid UTF-8"),
    );
    debug_assert_eq!((text.as_ptr(), text.capacity()), allocation);
    text
}

fn is_all_hex_digits(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn looks_like_hex(s: &str) -> bool {
    is_all_hex_digits(s) && s.len() % 2 == 0
}

#[derive(Debug)]
struct WrongPemLabel(String);

impl std::fmt::Display for WrongPemLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WrongPemLabel {}

const MAX_REPORTED_LABEL_CHARS: usize = 64;

fn printable_label(label: &str) -> String {
    let mut shown: String = label
        .chars()
        .take(MAX_REPORTED_LABEL_CHARS)
        .map(|c| {
            if c == ' ' || c.is_ascii_graphic() {
                c
            } else {
                '?'
            }
        })
        .collect();
    if label.chars().nth(MAX_REPORTED_LABEL_CHARS).is_some() {
        shown.push_str("...");
    }
    shown
}

fn wrong_pem_label(what: &str, accepted: &[&str], found: &str) -> anyhow::Error {
    let expected = accepted
        .iter()
        .map(|label| format!("'{label}'"))
        .collect::<Vec<_>>()
        .join(" or ");
    let hint = if found == "ENCRYPTED PRIVATE KEY" {
        ". Encrypted keys are not supported"
    } else {
        ""
    };
    anyhow::Error::new(WrongPemLabel(format!(
        "Wrong PEM label for {what}: expected {expected}, found '{}'{hint}",
        printable_label(found)
    )))
}

pub(crate) fn require_pem_label(
    what: &str,
    found: Option<&'static str>,
    expected: &'static str,
) -> Result<()> {
    match found {
        Some(found) if found != expected => Err(wrong_pem_label(what, &[expected], found)),
        _ => Ok(()),
    }
}

fn decode_pem(
    data: &str,
    what: &str,
    input: InputFormat,
    accepted: &[&'static str],
) -> Result<(Vec<u8>, &'static str)> {
    let owned;
    let data = if data.contains('\r') {
        owned = Zeroizing::new(data.replace('\r', ""));
        owned.as_str()
    } else {
        data
    };
    let lines: Vec<&str> = data.lines().collect();
    if lines.len() < 3 {
        bail!("Invalid PEM format: expected -----BEGIN header, body lines, and -----END footer");
    }

    let begin_line = lines[0];
    let label = begin_line
        .strip_prefix(PEM_BEGIN)
        .and_then(|s| s.strip_suffix(PEM_DASHES))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Invalid PEM header: expected line of the form '-----BEGIN <LABEL>-----'"
            )
        })?;
    if label.is_empty() {
        bail!("Invalid PEM header: empty label");
    }

    if !label
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == ' ' || c == '-')
    {
        bail!("Invalid PEM label: contains disallowed characters");
    }

    let label = *accepted
        .iter()
        .find(|candidate| **candidate == label)
        .ok_or_else(|| wrong_pem_label(what, accepted, label))?;

    let end_line = lines.last().unwrap();
    let expected_end = format!("{PEM_END}{label}{PEM_DASHES}");
    if *end_line != expected_end {
        bail!("Invalid PEM footer: expected '{}'", expected_end);
    }

    let b64 = Zeroizing::new(lines[1..lines.len() - 1].join(""));
    let bytes = BASE64
        .decode(b64.as_bytes())
        .map_err(|err| decoder_error(err, input, what, "base64"))
        .context("Failed to decode PEM base64 content")?;
    Ok((bytes, label))
}

const SUPPORTED_ENCODINGS: &str = "hex, base64, pem";

fn format_mismatch_msg(format: &str) -> String {
    format!("Failed to decode as {format}. If the input uses a different encoding, remove --format or set it to the encoding used by the input: {SUPPORTED_ENCODINGS}.")
}

#[derive(Clone, Copy)]
enum FormatFlag {
    Format,
    KeyFormat,
}

impl FormatFlag {
    fn name(self) -> &'static str {
        match self {
            FormatFlag::Format => "--format",
            FormatFlag::KeyFormat => "--key-format",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct InputFormat {
    format: Option<OutputFormat>,
    flag: FormatFlag,
    secret: bool,
}

impl InputFormat {
    pub(crate) fn artifact(format: Option<OutputFormat>) -> Self {
        Self {
            format,
            flag: FormatFlag::Format,
            secret: false,
        }
    }

    pub(crate) fn key(key_format: Option<OutputFormat>, secret: bool) -> Self {
        Self {
            format: key_format,
            flag: FormatFlag::KeyFormat,
            secret,
        }
    }

    pub(crate) fn accepts_pem(self) -> bool {
        matches!(self.format, None | Some(OutputFormat::Pem))
    }
}

// Decoder errors quote the offending character, which in a secret key is key material.
fn decoder_error<E>(err: E, input: InputFormat, what: &str, encoding: &str) -> anyhow::Error
where
    E: std::error::Error + Send + Sync + 'static,
{
    if input.secret {
        anyhow::anyhow!("The {what} is not valid {encoding}")
    } else {
        err.into()
    }
}

pub(crate) struct Decoded {
    pub(crate) bytes: Vec<u8>,
    pub(crate) pem_label: Option<&'static str>,
    pub(crate) hex_hint: HexHint,
}

// Hex digits are valid base64, so hex input under an explicit base64 format decodes without
// error and the mistake only shows up as a key of the wrong size.
#[derive(Clone, Copy)]
pub(crate) struct HexHint(Option<(&'static str, FormatFlag)>);

impl HexHint {
    pub(crate) fn explain(self, size_error: anyhow::Error) -> anyhow::Error {
        match self.0 {
            Some((what, flag)) => {
                let flag = flag.name();
                size_error.context(format!(
                    "The {what} looks like hex, but {flag} base64 was given. \
                     Pass {flag} hex if it is hex-encoded."
                ))
            }
            None => size_error,
        }
    }
}

pub(crate) fn decode_input(
    data: &str,
    what: &'static str,
    input: InputFormat,
    pem_labels: &[&'static str],
) -> Result<Decoded> {
    let data = data.trim();

    if data.is_empty() {
        bail!("Input is empty. Expected hex, base64, or PEM encoded data.");
    }

    let explicit_failure = |err: anyhow::Error, format: &str| match input.flag {
        FormatFlag::KeyFormat => anyhow::anyhow!(
            "Failed to decode {what}. Check that --key-format matches the key file encoding."
        ),
        FormatFlag::Format => err.context(format_mismatch_msg(format)),
    };

    let mut hex_hint = HexHint(None);
    let (bytes, pem_label) = match input.format {
        Some(OutputFormat::Pem) => {
            let (bytes, label) = decode_pem(data, what, input, pem_labels).map_err(|err| {
                if err.is::<WrongPemLabel>() {
                    err
                } else {
                    explicit_failure(err, "pem")
                }
            })?;
            (bytes, Some(label))
        }
        Some(OutputFormat::Hex) => {
            let bytes = hex::decode(data)
                .map_err(|err| explicit_failure(decoder_error(err, input, what, "hex"), "hex"))?;
            (bytes, None)
        }
        Some(OutputFormat::Base64) => {
            let bytes = BASE64.decode(data).map_err(|err| {
                explicit_failure(decoder_error(err, input, what, "base64"), "base64")
            })?;
            if looks_like_hex(data) {
                hex_hint = HexHint(Some((what, input.flag)));
            }
            (bytes, None)
        }
        None => {
            if data.starts_with("-----BEGIN") {
                let (bytes, label) = decode_pem(data, what, input, pem_labels).map_err(|err| {
                    if err.is::<WrongPemLabel>() {
                        err
                    } else {
                        err.context("Auto-detected PEM format, but failed to decode")
                    }
                })?;
                (bytes, Some(label))
            } else if looks_like_hex(data) {
                let bytes = hex::decode(data)
                    .map_err(|err| decoder_error(err, input, what, "hex"))
                    .context("Auto-detected hex format, but failed to decode")?;
                (bytes, None)
            } else {
                let bytes = BASE64
                    .decode(data)
                    .map_err(|err| decoder_error(err, input, what, "base64"))
                    .with_context(|| {
                        format!(
                            "Auto-detected base64 format, but failed to decode. If you know the input format, try specifying it with {}.",
                            input.flag.name()
                        )
                    })?;
                (bytes, None)
            }
        }
    };
    Ok(Decoded {
        bytes,
        pem_label,
        hex_hint,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KemCommand {
    Encaps,
    Decaps,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotATerminal {
    Stderr,
    Stdout,
}

impl std::fmt::Display for NotATerminal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = match self {
            NotATerminal::Stderr => "stderr is not a terminal",
            NotATerminal::Stdout => {
                "stdout is not a terminal, and the shared secret is never written to stdout"
            }
        };
        write!(
            f,
            "Refusing to print the shared secret: {reason}. \
             Pass --secret-file <path> to write it to a file instead."
        )
    }
}

impl std::error::Error for NotATerminal {}

pub(crate) fn shared_secret_sink(
    command: KemCommand,
    secret_file: bool,
    stderr_is_terminal: bool,
    stdout_is_terminal: bool,
) -> Result<(), NotATerminal> {
    if secret_file {
        return Ok(());
    }
    if !stderr_is_terminal {
        return Err(NotATerminal::Stderr);
    }
    if command == KemCommand::Decaps && !stdout_is_terminal {
        return Err(NotATerminal::Stdout);
    }
    Ok(())
}

fn is_regular_file(file: &File) -> io::Result<bool> {
    // Device and pipe handles on Windows need not support file metadata.
    #[cfg(windows)]
    {
        let kind = winapi_util::file::typ(file)?;
        if kind.is_char() || kind.is_pipe() {
            return Ok(false);
        }
    }
    Ok(file.metadata()?.is_file())
}

pub(crate) struct ArtifactOutput<'a> {
    path: &'a Path,
    inputs: Vec<(&'static str, same_file::Handle)>,
}

impl<'a> ArtifactOutput<'a> {
    pub(crate) fn new(
        path: &'a Path,
        inputs: impl IntoIterator<Item = (&'static str, File)>,
    ) -> Result<Self> {
        let mut output = Self {
            path,
            inputs: Vec::new(),
        };
        for (flag, file) in inputs {
            let inspect_error = || format!("Failed to inspect {flag} file");
            if is_regular_file(&file).with_context(inspect_error)? {
                let handle = same_file::Handle::from_file(file).with_context(inspect_error)?;
                output.inputs.push((flag, handle));
            }
        }

        // Errors are ignored because a write-only output cannot be opened for reading. `write`
        // repeats the check on the handle that it writes to.
        if path.is_file() {
            if let Ok(existing) = same_file::Handle::from_path(path) {
                output.check(&existing)?;
            }
        }
        Ok(output)
    }

    fn check(&self, output: &same_file::Handle) -> Result<()> {
        for (flag, input) in &self.inputs {
            if output == input {
                bail!(
                    "--output and {flag} refer to the same file: {}",
                    self.path.display()
                );
            }
        }
        Ok(())
    }

    pub(crate) fn write(self, data: &[u8]) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.path)?;
        if !is_regular_file(&file)? {
            file.write_all(data)?;
            return Ok(());
        }

        // The path may have changed since `new`. Check and truncate the same open file, so that a
        // replaced path cannot redirect the write.
        let mut output = same_file::Handle::from_file(file)?;
        self.check(&output)?;
        let file = output.as_file_mut();
        file.set_len(0)?;
        file.write_all(data)?;
        Ok(())
    }
}

fn comparable_path(path: &Path) -> Result<PathBuf> {
    let Some(name) = path.file_name() else {
        bail!("Path does not contain a valid filename: {}", path.display());
    };
    if let Ok(resolved) = fs::canonicalize(path) {
        return Ok(resolved);
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Ok(match fs::canonicalize(parent) {
        Ok(dir) => dir.join(name),
        Err(_) => path.to_path_buf(),
    })
}

// Best effort: a path that does not exist yet is compared as written, which misses aliases such
// as non-ASCII case or Windows trailing dots.
fn is_same_file(first: &Path, second: &Path) -> Result<bool> {
    let first = comparable_path(first)?;
    let second = comparable_path(second)?;
    Ok(if cfg!(any(windows, target_os = "macos")) {
        first.as_os_str().eq_ignore_ascii_case(second.as_os_str())
    } else {
        first == second
    })
}

pub(crate) fn ensure_distinct_from_secret_file(
    secret_file: &Path,
    flag: &str,
    other: &Path,
) -> Result<()> {
    if is_same_file(secret_file, other)? {
        bail!(
            "--secret-file and {flag} refer to the same file: {}",
            secret_file.display()
        );
    }
    Ok(())
}

pub(crate) fn write_secret_to_stderr(label: &str, secret: &str) -> io::Result<()> {
    // Not eprintln!/format!: a failed write must not panic, and the secret must not be copied into
    // another heap buffer.
    let mut stderr = io::stderr().lock();
    stderr.write_all(label.as_bytes())?;
    let separator: &[u8] = if secret.contains('\n') { b":\n" } else { b": " };
    stderr.write_all(separator)?;
    stderr.write_all(secret.as_bytes())?;
    stderr.write_all(b"\n")
}

const TEMP_NAME_ATTEMPTS: usize = 16;

#[derive(Clone, Copy)]
enum Protection {
    OwnerOnly,
    Inherited,
}

#[cfg(unix)]
fn create_new_owner_only(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(any(unix, windows)))]
fn create_new_owner_only(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(unix)]
fn keep_existing_mode(temp: &File, dest: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    match fs::metadata(dest) {
        Ok(existing) if existing.is_file() => {
            let mode = existing.permissions().mode() & 0o777;
            temp.set_permissions(fs::Permissions::from_mode(mode))
        }
        _ => Ok(()),
    }
}

struct TempFile {
    path: PathBuf,
    file: Option<File>,
    renamed: bool,
}

impl TempFile {
    fn create(dir: &Path, protection: Protection) -> io::Result<Self> {
        for _ in 0..TEMP_NAME_ATTEMPTS {
            let suffix = SysRng.try_next_u64().map_err(io::Error::other)?;
            let path = dir.join(format!(".kylix-{suffix:016x}.tmp"));
            let opened = match protection {
                Protection::OwnerOnly => create_new_owner_only(&path),
                Protection::Inherited => {
                    OpenOptions::new().write(true).create_new(true).open(&path)
                }
            };
            match opened {
                Ok(file) => {
                    return Ok(Self {
                        path,
                        file: Some(file),
                        renamed: false,
                    })
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no unused temporary file name found",
        ))
    }

    fn write_and_close(&mut self, content: &[u8]) -> io::Result<()> {
        if let Some(mut file) = self.file.take() {
            file.write_all(content)?;
            file.sync_all()?;
        }
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        // Windows cannot delete the file while this handle is open.
        drop(self.file.take());
        if !self.renamed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) struct PendingFile {
    temp: TempFile,
    dest: PathBuf,
}

impl PendingFile {
    pub(crate) fn secret(dest: &Path, content: &str) -> Result<Self> {
        ReservedSecretFile::create(dest)?.write(content)
    }

    pub(crate) fn public(dest: &Path, content: &str) -> Result<Self> {
        let temp = Self::reserve(dest, Protection::Inherited)?;
        Self::filled(temp, dest, content.as_bytes())
    }

    fn reserve(dest: &Path, protection: Protection) -> Result<TempFile> {
        let parent = dest.parent().ok_or_else(|| {
            anyhow::anyhow!(
                "Cannot determine parent directory for output path: {}",
                dest.display()
            )
        })?;
        if dest.file_name().is_none() {
            bail!("Path does not contain a valid filename: {}", dest.display());
        }
        if dest.is_dir() {
            bail!("Output path is a directory: {}", dest.display());
        }
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };

        let temp = TempFile::create(dir, protection)
            .with_context(|| format!("Failed to create temp file in: {}", dir.display()))?;
        #[cfg(windows)]
        {
            let protected = match protection {
                Protection::OwnerOnly => temp
                    .file
                    .as_ref()
                    .is_some_and(windows_secret::volume_enforces_acls),
                Protection::Inherited => true,
            };
            if !protected {
                eprintln!(
                    "Warning: file permissions cannot be restricted on this file system. Secret file '{}' may be readable by other users.",
                    dest.display()
                );
            }
        }
        #[cfg(unix)]
        {
            if let (Protection::Inherited, Some(file)) = (protection, temp.file.as_ref()) {
                keep_existing_mode(file, dest).with_context(|| {
                    format!("Failed to set permissions on: {}", temp.path.display())
                })?;
            }
        }
        Ok(temp)
    }

    fn filled(mut temp: TempFile, dest: &Path, content: &[u8]) -> Result<Self> {
        temp.write_and_close(content)
            .with_context(|| format!("Failed to write temp file: {}", temp.path.display()))?;
        Ok(Self {
            temp,
            dest: dest.to_path_buf(),
        })
    }

    pub(crate) fn commit(mut self) -> Result<()> {
        fs::rename(&self.temp.path, &self.dest)
            .with_context(|| format!("Failed to rename temp file to: {}", self.dest.display()))?;
        self.temp.renamed = true;
        Ok(())
    }
}

pub(crate) struct ReservedSecretFile {
    temp: TempFile,
    dest: PathBuf,
}

impl ReservedSecretFile {
    pub(crate) fn create(dest: &Path) -> Result<Self> {
        #[cfg(not(any(unix, windows)))]
        eprintln!(
            "Warning: file permissions cannot be restricted on this platform. Secret file '{}' may be readable by other users.",
            dest.display()
        );
        let temp = PendingFile::reserve(dest, Protection::OwnerOnly)
            .with_context(|| format!("Failed to write secret file: {}", dest.display()))?;
        Ok(Self {
            temp,
            dest: dest.to_path_buf(),
        })
    }

    pub(crate) fn write(self, content: &str) -> Result<PendingFile> {
        PendingFile::filled(self.temp, &self.dest, content.as_bytes())
            .with_context(|| format!("Failed to write secret file: {}", self.dest.display()))
    }
}

pub(crate) fn write_secret_file(path: &Path, content: &str) -> Result<()> {
    PendingFile::secret(path, content)?.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_message_bounds_reads_and_preserves_the_last_partial_chunk() {
        let input: Vec<u8> = (0..2 * MESSAGE_CHUNK_SIZE + 1)
            .map(|i| (i % 251) as u8)
            .collect();
        let mut chunks = Vec::new();
        let mut received = Vec::new();
        let count = stream_message(input.as_slice(), |chunk| {
            chunks.push(chunk.len());
            received.extend_from_slice(chunk);
        })
        .unwrap();
        assert_eq!(chunks, [MESSAGE_CHUNK_SIZE, MESSAGE_CHUNK_SIZE, 1]);
        assert_eq!(received, input);
        assert_eq!(count, input.len() as u64);
    }

    #[test]
    fn stream_message_retries_interruptions_and_propagates_late_errors() {
        struct PartialReader(usize);
        impl Read for PartialReader {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 | 3 => {
                        out[0] = self.0 as u8;
                        Ok(1)
                    }
                    2 => Err(io::ErrorKind::Interrupted.into()),
                    _ => Err(io::ErrorKind::InvalidData.into()),
                }
            }
        }
        let mut received = Vec::new();
        let err = stream_message(PartialReader(0), |chunk| received.extend_from_slice(chunk))
            .unwrap_err();
        assert_eq!(received, [1, 3]);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    const SAMPLE_BYTES: &[u8] = &[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x23];
    const SAMPLE_HEX: &str = "deadbeef0123";
    const SAMPLE_BASE64: &str = "3q2+7wEj";

    const TEST_LABELS: &[&str] = &["TEST KEY", "KEY", "LARGE KEY", "FOO"];

    fn decode(data: &str, format: Option<OutputFormat>) -> Result<Vec<u8>> {
        decode_input(data, "input", InputFormat::artifact(format), TEST_LABELS)
            .map(|decoded| decoded.bytes)
    }

    fn sample_pem() -> String {
        format!(
            "-----BEGIN TEST KEY-----\n{}\n-----END TEST KEY-----",
            SAMPLE_BASE64
        )
    }

    #[test]
    fn decode_explicit_hex() {
        let result = decode(SAMPLE_HEX, Some(OutputFormat::Hex)).unwrap();
        assert_eq!(result, SAMPLE_BYTES);
    }

    #[test]
    fn decode_explicit_base64() {
        let result = decode(SAMPLE_BASE64, Some(OutputFormat::Base64)).unwrap();
        assert_eq!(result, SAMPLE_BYTES);
    }

    #[test]
    fn decode_explicit_pem() {
        let pem = sample_pem();
        let result = decode(&pem, Some(OutputFormat::Pem)).unwrap();
        assert_eq!(result, SAMPLE_BYTES);
    }

    #[test]
    fn decode_explicit_hex_rejects_base64() {
        let err = decode(SAMPLE_BASE64, Some(OutputFormat::Hex)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("hex"), "Error should mention hex: {}", msg);
    }

    #[test]
    fn decode_explicit_base64_rejects_invalid() {
        let err = decode("not-valid-base64!!!", Some(OutputFormat::Base64)).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("base64"),
            "Error should mention base64: {}",
            msg
        );
    }

    #[test]
    fn decode_explicit_base64_accepts_hex_looking_input() {
        let size_error = |decoded: &Decoded| {
            format!(
                "{:#}",
                decoded.hex_hint.explain(anyhow::anyhow!("wrong key size"))
            )
        };
        let decode_key = |data, input| match decode_input(data, "secret key", input, TEST_LABELS) {
            Ok(decoded) => decoded,
            Err(err) => panic!("{data} is valid base64: {err:#}"),
        };

        let format = InputFormat::artifact(Some(OutputFormat::Base64));
        let decoded = decode_key(SAMPLE_HEX, format);
        assert_eq!(decoded.bytes, BASE64.decode(SAMPLE_HEX).unwrap());
        let msg = size_error(&decoded);
        assert!(msg.contains("secret key looks like hex"), "{}", msg);
        assert!(msg.contains("Pass --format hex"), "{}", msg);
        assert!(msg.ends_with("wrong key size"), "{}", msg);

        let key_format = InputFormat::key(Some(OutputFormat::Base64), false);
        let msg = size_error(&decode_key(SAMPLE_HEX, key_format));
        assert!(msg.contains("Pass --key-format hex"), "{}", msg);

        assert_eq!(
            size_error(&decode_key(SAMPLE_BASE64, format)),
            "wrong key size"
        );
        assert_eq!(
            size_error(&decode_key(SAMPLE_HEX, InputFormat::artifact(None))),
            "wrong key size"
        );
    }

    #[test]
    fn decode_auto_detect_pem() {
        let pem = sample_pem();
        let result = decode(&pem, None).unwrap();
        assert_eq!(result, SAMPLE_BYTES);
    }

    #[test]
    fn decode_auto_detect_hex() {
        let result = decode(SAMPLE_HEX, None).unwrap();
        assert_eq!(result, SAMPLE_BYTES);
    }

    #[test]
    fn decode_auto_detect_base64() {
        let data = &[0xFF, 0x00, 0xAB];
        let b64 = BASE64.encode(data);
        let result = decode(&b64, None).unwrap();
        assert_eq!(result, data);
    }

    #[test]
    fn decode_pem_with_crlf_line_endings() {
        let pem = format!(
            "-----BEGIN TEST KEY-----\r\n{}\r\n-----END TEST KEY-----\r\n",
            SAMPLE_BASE64
        );
        let result = decode(&pem, Some(OutputFormat::Pem)).unwrap();
        assert_eq!(result, SAMPLE_BYTES);
    }

    #[test]
    fn decode_empty_input_returns_error() {
        let err = decode("", None).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("empty"),
            "Error should mention empty input: {}",
            msg
        );
    }

    #[test]
    fn decode_whitespace_only_input_returns_error() {
        let err = decode("  \n\t  ", None).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("empty"),
            "Error should mention empty input: {}",
            msg
        );
    }

    #[test]
    fn encode_hex_roundtrip() {
        let encoded = encode_output(SAMPLE_BYTES, OutputFormat::Hex, "UNUSED");
        assert_eq!(encoded.as_str(), SAMPLE_HEX);
        let decoded = decode(&encoded, Some(OutputFormat::Hex)).unwrap();
        assert_eq!(decoded, SAMPLE_BYTES);
    }

    #[test]
    fn encode_base64_roundtrip() {
        let encoded = encode_output(SAMPLE_BYTES, OutputFormat::Base64, "UNUSED");
        assert_eq!(encoded.as_str(), SAMPLE_BASE64);
        let decoded = decode(&encoded, Some(OutputFormat::Base64)).unwrap();
        assert_eq!(decoded, SAMPLE_BYTES);
    }

    #[test]
    fn encode_pem_roundtrip() {
        let encoded = encode_output(SAMPLE_BYTES, OutputFormat::Pem, "TEST KEY");
        assert!(encoded.starts_with("-----BEGIN TEST KEY-----"));
        assert!(encoded.ends_with("-----END TEST KEY-----"));
        let decoded = decode(&encoded, Some(OutputFormat::Pem)).unwrap();
        assert_eq!(decoded, SAMPLE_BYTES);
    }

    #[test]
    fn encode_pem_wraps_base64_at_64_columns() {
        for len in [0, 1, 47, 48, 49, 96, 100, 2560] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let b64 = BASE64.encode(&data);
            let body = b64
                .as_bytes()
                .chunks(64)
                .map(|line| std::str::from_utf8(line).unwrap())
                .collect::<Vec<_>>()
                .join(
                    "
",
                );
            let expected = format!(
                "-----BEGIN TEST KEY-----
{body}
-----END TEST KEY-----"
            );

            let encoded = encode_output(&data, OutputFormat::Pem, "TEST KEY");

            assert_eq!(encoded.as_str(), expected, "length {len}");
        }
    }

    #[test]
    fn decode_pem_empty_body() {
        let pem = "-----BEGIN KEY-----\n-----END KEY-----";
        let err = decode(pem, Some(OutputFormat::Pem)).unwrap_err();
        let msg = format!("{:#}", err);
        assert!(
            msg.contains("expected -----BEGIN header, body lines, and -----END footer"),
            "Should reject PEM with fewer than 3 lines: {}",
            msg
        );
    }

    #[test]
    fn decode_pem_invalid_base64_body() {
        let pem = "-----BEGIN KEY-----\n!!!invalid!!!\n-----END KEY-----";
        let err = decode(pem, Some(OutputFormat::Pem)).unwrap_err();
        let msg = format!("{:#}", err);
        assert!(
            msg.contains("base64") || msg.contains("decode"),
            "Should report base64 decode failure: {}",
            msg
        );
    }

    #[test]
    fn decode_pem_label_with_control_chars() {
        let pem = "-----BEGIN TEST\x1bKEY-----\nabc=\n-----END TEST\x1bKEY-----";
        let err = decode(pem, Some(OutputFormat::Pem)).unwrap_err();
        let msg = format!("{:#}", err);
        assert!(
            msg.contains("disallowed characters"),
            "Should reject label with control chars: {}",
            msg
        );
    }

    #[test]
    fn decode_pem_mismatched_labels() {
        let pem = "-----BEGIN FOO-----\nabc=\n-----END BAR-----";
        let err = decode(pem, Some(OutputFormat::Pem)).unwrap_err();
        let msg = format!("{:#}", err);
        assert!(
            msg.contains("footer"),
            "Should report mismatched BEGIN/END labels: {}",
            msg
        );
    }

    #[test]
    fn decode_pem_multiline_body() {
        let data = vec![0xABu8; 100];
        let encoded = encode_output(&data, OutputFormat::Pem, "LARGE KEY");
        let decoded = decode(&encoded, Some(OutputFormat::Pem)).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn shared_secret_is_only_printed_to_a_terminal() {
        use KemCommand::{Decaps, Encaps};

        for command in [Encaps, Decaps] {
            for (stderr, stdout) in [(false, false), (false, true), (true, false), (true, true)] {
                assert_eq!(shared_secret_sink(command, true, stderr, stdout), Ok(()));
            }
            assert_eq!(shared_secret_sink(command, false, true, true), Ok(()));
            for stdout in [false, true] {
                assert_eq!(
                    shared_secret_sink(command, false, false, stdout),
                    Err(NotATerminal::Stderr)
                );
            }
        }
        assert_eq!(shared_secret_sink(Encaps, false, true, false), Ok(()));
        assert_eq!(
            shared_secret_sink(Decaps, false, true, false),
            Err(NotATerminal::Stdout)
        );
    }

    #[test]
    fn artifact_rechecks_the_open_output_before_truncating() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("input");
        let dest = dir.path().join("output");
        fs::write(&input, b"original").unwrap();
        let output =
            ArtifactOutput::new(&dest, [("--input", File::open(&input).unwrap())]).unwrap();
        fs::hard_link(&input, &dest).unwrap();

        let err = output.write(b"replacement").unwrap_err();
        assert!(err.to_string().contains("--output and --input"));
        assert_eq!(fs::read(input).unwrap(), b"original");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn artifact_allows_a_shared_null_device() {
        let null = Path::new(if cfg!(windows) { "NUL" } else { "/dev/null" });
        let input = File::open(null).unwrap();
        ArtifactOutput::new(null, [("--input", input)])
            .unwrap()
            .write(b"discarded")
            .unwrap();
    }

    #[test]
    fn same_file_is_recognized_through_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("existing"), "").unwrap();
        let through_sub = |name: &str| root.join("sub").join("..").join(name);
        let same = |first: PathBuf, second: PathBuf| is_same_file(&first, &second).unwrap();

        assert!(same(root.join("existing"), through_sub("existing")));
        assert!(same(root.join("new"), through_sub("new")));
        assert!(same(
            root.join("missing").join("new"),
            root.join("missing").join("new")
        ));
        assert!(!same(root.join("new"), root.join("existing")));
        assert!(!same(root.join("new"), root.join("other")));
        assert!(!same(root.join("new"), root.join("sub").join("new")));
        assert_eq!(
            same(root.join("new"), root.join("NEW")),
            cfg!(any(windows, target_os = "macos"))
        );
        assert!(is_same_file(&root.join(".."), &root.join("new")).is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("sub"), root.join("link")).unwrap();
            assert!(same(
                root.join("sub").join("new"),
                root.join("link").join("new")
            ));
        }
    }

    fn entry_count(dir: &Path) -> usize {
        fs::read_dir(dir).unwrap().count()
    }

    #[test]
    fn temp_file_dropped_while_open_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let temp = TempFile::create(dir.path(), Protection::OwnerOnly).unwrap();
        assert_eq!(entry_count(dir.path()), 1);

        drop(temp);

        assert_eq!(entry_count(dir.path()), 0);
    }

    #[test]
    fn pending_file_dropped_before_commit_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("secret");
        let pending = PendingFile::secret(&dest, "content").unwrap();
        assert_eq!(entry_count(dir.path()), 1);

        drop(pending);

        assert_eq!(entry_count(dir.path()), 0);
    }

    #[test]
    fn failed_commit_removes_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("secret");
        let pending = PendingFile::secret(&dest, "content").unwrap();
        fs::create_dir(&dest).unwrap();

        pending.commit().unwrap_err();

        assert!(dest.is_dir());
        assert_eq!(entry_count(dir.path()), 1);
    }
}
