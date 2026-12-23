//! Byte-level signals: Shannon entropy and magic numbers.
//! Ported from the old `ag-engine/src/funnel/{entropy,magic}.rs`.

/// Entropy above this (bits per byte) indicates encrypted or compressed data.
const ENCRYPTED_ENTROPY_THRESHOLD: f64 = 7.5;
/// Shorter inputs are never classified as encrypted.
const MIN_ENCRYPTED_DETECT_LEN: usize = 32;

/// Shannon entropy in bits per byte, from 0.0 (one repeated byte) to 8.0.
#[must_use]
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in data {
        if let Some(slot) = freq.get_mut(usize::from(b)) {
            *slot += 1;
        }
    }
    let len = data.len() as f64;
    freq.iter().filter(|&&c| c > 0).fold(0.0, |e, &c| {
        let p = c as f64 / len;
        e - p * p.log2()
    })
}

/// True if the data looks encrypted or compressed.
#[must_use]
pub fn is_likely_encrypted(data: &[u8]) -> bool {
    data.len() >= MIN_ENCRYPTED_DETECT_LEN && shannon_entropy(data) > ENCRYPTED_ENTROPY_THRESHOLD
}

/// Kind of binary content found inside a decoded blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BlobKind {
    /// Windows PE executable.
    Pe,
    /// ELF executable.
    Elf,
    /// Mach-O executable.
    MachO,
    /// Java class file.
    JavaClass,
    /// ZIP archive (also JAR, DOCX…).
    Zip,
    /// Gzip stream that could not be inflated as text.
    Gzip,
    /// PDF document.
    Pdf,
    /// Script with a shebang line.
    Script(ScriptKind),
}

/// Interpreter named on a shebang line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScriptKind {
    /// sh, bash, zsh…
    Shell,
    /// Python.
    Python,
    /// Node.js.
    Node,
    /// Perl.
    Perl,
    /// Ruby.
    Ruby,
    /// Anything else.
    Other,
}

/// Identify binary content by its first bytes.
#[must_use]
pub fn detect_magic(data: &[u8]) -> Option<BlobKind> {
    match data {
        [0x4D, 0x5A, ..] => Some(BlobKind::Pe),
        [0x7F, 0x45, 0x4C, 0x46, ..] => Some(BlobKind::Elf),
        [0xCE | 0xCF, 0xFA, 0xED, 0xFE, ..] => Some(BlobKind::MachO),
        [0xCA, 0xFE, 0xBA, 0xBE, ..] => Some(BlobKind::JavaClass),
        [0x50, 0x4B, 0x03, 0x04, ..] => Some(BlobKind::Zip),
        [0x1F, 0x8B, ..] => Some(BlobKind::Gzip),
        [0x25, 0x50, 0x44, 0x46, ..] => Some(BlobKind::Pdf),
        [b'#', b'!', ..] => {
            let line_end = data
                .iter()
                .position(|&b| b == b'\n')
                .unwrap_or(data.len())
                .min(128);
            let line = String::from_utf8_lossy(data.get(..line_end).unwrap_or_default());
            let kind = if line.contains("python") {
                ScriptKind::Python
            } else if line.contains("node") {
                ScriptKind::Node
            } else if line.contains("perl") {
                ScriptKind::Perl
            } else if line.contains("ruby") {
                ScriptKind::Ruby
            } else if line.contains("sh") {
                ScriptKind::Shell
            } else {
                ScriptKind::Other
            };
            Some(BlobKind::Script(kind))
        }
        _ => None,
    }
}
