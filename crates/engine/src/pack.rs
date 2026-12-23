//! Types shared by everything compiled from pack sources: detectors (§6)
//! and guardrails (§7).

/// One pack file to compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Name for error messages.
    pub name: String,
    /// TOML text.
    pub toml: String,
}

/// A compile error. Any error rejects the whole bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileError {
    /// Source file.
    pub source: String,
    /// Detector or guardrail id, when known.
    pub rule: Option<String>,
    /// What is wrong.
    pub message: String,
}

/// A compile warning (an error when compiling strictly).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileWarning {
    /// Source file.
    pub source: String,
    /// Detector or guardrail id.
    pub rule: String,
    /// What to look at.
    pub message: String,
}

/// How compile warnings are treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Strictness {
    /// Every warning is an error. The default, and what Clampd-managed packs
    /// and bundles use.
    #[default]
    Strict,
    /// Warnings are returned with the result. Community and local packs opt in.
    Lenient,
}

/// Apply `strictness` to a successful compile: strict turns warnings into errors.
pub(crate) fn enforce(
    strictness: Strictness,
    warnings: Vec<CompileWarning>,
) -> Result<Vec<CompileWarning>, Vec<CompileError>> {
    match strictness {
        Strictness::Lenient => Ok(warnings),
        Strictness::Strict if warnings.is_empty() => Ok(warnings),
        Strictness::Strict => Err(warnings
            .into_iter()
            .map(|w| CompileError {
                source: w.source,
                rule: Some(w.rule),
                message: format!(
                    "{} (a warning; strict mode treats warnings as errors)",
                    w.message
                ),
            })
            .collect()),
    }
}

/// A duration such as `30s`, `5m`, `4h` or `1d`, in milliseconds (non-zero).
pub(crate) fn duration_ms(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (n, unit) = (
        s.get(..split).unwrap_or_default(),
        s.get(split..).unwrap_or_default(),
    );
    let n: u64 = n
        .parse()
        .map_err(|_| format!("duration {s:?} must look like 30s, 5m, 4h or 1d"))?;
    let mult = match unit {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return Err(format!("duration {s:?} must look like 30s, 5m, 4h or 1d")),
    };
    n.checked_mul(mult)
        .filter(|ms| *ms > 0)
        .ok_or_else(|| format!("duration {s:?} is out of range"))
}
