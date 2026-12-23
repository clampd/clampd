//! Canonical JSON encodings used by the call bindings (design doc 03 §4).
//!
//! Two encodings exist and must never be mixed:
//!
//! - [`write_legacy`]: the old Clampd encoding behind `b1`. Object keys are
//!   sorted by Unicode code point, there is no whitespace, strings keep raw
//!   UTF-8 with minimal escapes, and numbers use `serde_json`'s formatting.
//!   It is ported unchanged from the old `ag-common/contract_hash.rs`; the
//!   parity vectors in `vectors/binding.json` pin it.
//! - [`write_jcs`]: RFC 8785 (JSON Canonicalization Scheme) behind `b2`. Keys
//!   are sorted by UTF-16 code units and numbers use the ECMAScript
//!   `Number.prototype.toString` format, so any JavaScript implementation
//!   produces the same bytes.

use serde_json::{Number, Value};
use std::fmt::Write as _;

/// Why a value has no canonical form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalError {
    /// An integer outside the range of IEEE 754 doubles that can be
    /// represented exactly. JCS treats every number as a double, so two
    /// implementations could otherwise disagree about its value.
    #[error("number {0} cannot be represented exactly as an IEEE 754 double")]
    UnrepresentableNumber(String),
    /// NaN or infinity. `serde_json` never produces these, but the check is
    /// kept so the encoder is total.
    #[error("non-finite number")]
    NonFiniteNumber,
}

/// Encode `value` in the legacy `b1` canonical form.
pub fn write_legacy(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_legacy(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // `String` ordering is byte order, which for UTF-8 equals code point order.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_legacy(v, out);
            }
            out.push('}');
        }
    }
}

/// Encode `value` as RFC 8785 canonical JSON.
pub fn write_jcs(value: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&jcs_number(n)?),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(Vec<u16>, &String, &Value)> = map
                .iter()
                .map(|(k, v)| (k.encode_utf16().collect(), k, v))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (i, (_, k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_jcs(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// JSON string literal with the minimal escapes required by RFC 8259, which is
/// also exactly what ECMAScript `JSON.stringify` and RFC 8785 produce. Rust
/// strings cannot hold lone surrogates, so that JCS case cannot arise.
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Largest integer magnitude below which every integer is an exact double.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

fn jcs_number(n: &Number) -> Result<String, CanonicalError> {
    let value = if let Some(u) = n.as_u64() {
        int_to_f64(u, false, n)?
    } else if let Some(i) = n.as_i64() {
        int_to_f64(i.unsigned_abs(), i < 0, n)?
    } else {
        n.as_f64().ok_or(CanonicalError::NonFiniteNumber)?
    };
    es6_number_to_string(value)
}

fn int_to_f64(magnitude: u64, negative: bool, n: &Number) -> Result<f64, CanonicalError> {
    #[allow(clippy::cast_precision_loss)] // checked for exactness below
    let f = magnitude as f64;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let exact = magnitude <= MAX_SAFE_INTEGER
        || (f < 18_446_744_073_709_551_616.0 && f as u64 == magnitude);
    if !exact {
        return Err(CanonicalError::UnrepresentableNumber(n.to_string()));
    }
    Ok(if negative { -f } else { f })
}

/// Format a double exactly like ECMAScript `Number.prototype.toString`
/// (ECMA-262 Number::toString, radix 10), as RFC 8785 §3.2.2.3 requires.
///
/// Rust's `{:e}` formatting yields the shortest digit string that round-trips,
/// which is the digit string ECMAScript specifies; only the layout rules
/// below differ.
pub fn es6_number_to_string(value: f64) -> Result<String, CanonicalError> {
    if !value.is_finite() {
        return Err(CanonicalError::NonFiniteNumber);
    }
    if value == 0.0 {
        return Ok("0".to_owned()); // also covers -0
    }
    let mut out = String::new();
    if value < 0.0 {
        out.push('-');
    }
    let sci = format!("{:e}", value.abs()); // e.g. "1.5e0", "1e21", "3.3333333333333335e-7"
    let (mantissa, exponent) = sci.split_once('e').ok_or(CanonicalError::NonFiniteNumber)?;
    let exponent: i32 = exponent
        .parse()
        .map_err(|_| CanonicalError::NonFiniteNumber)?;
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let k = i32::try_from(digits.len()).map_err(|_| CanonicalError::NonFiniteNumber)?;
    let n = exponent + 1; // value = 0.d1d2…dk × 10^n

    if k <= n && n <= 21 {
        out.push_str(&digits);
        out.extend(std::iter::repeat_n('0', (n - k) as usize));
    } else if 0 < n && n <= 21 {
        let (int_part, frac_part) = digits.split_at(n as usize);
        out.push_str(int_part);
        out.push('.');
        out.push_str(frac_part);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-n) as usize));
        out.push_str(&digits);
    } else {
        let mut chars = digits.chars();
        if let Some(first) = chars.next() {
            out.push(first);
        }
        let rest = chars.as_str();
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        let e = n - 1;
        let _ = write!(
            out,
            "e{}{}",
            if e < 0 { '-' } else { '+' },
            e.unsigned_abs()
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn jcs(v: &Value) -> String {
        let mut s = String::new();
        write_jcs(v, &mut s).unwrap();
        s
    }

    #[test]
    fn rfc8785_number_sample() {
        // RFC 8785 §3.2.2 example input and output.
        let v: Value = serde_json::from_str(
            r#"{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001]}"#,
        )
        .unwrap();
        assert_eq!(
            jcs(&v),
            r#"{"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27]}"#
        );
    }

    #[test]
    fn rfc8785_key_order_uses_utf16_code_units() {
        // RFC 8785 §3.2.3: U+1F600 (surrogates D83D DE00) sorts before U+FB33.
        let v: Value = serde_json::from_str(
            r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}"#,
        )
        .unwrap();
        let want = concat!(
            "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",",
            "\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",",
            "\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",",
            "\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
        );
        assert_eq!(jcs(&v), want);
    }

    #[test]
    fn es6_number_layouts() {
        let cases: &[(f64, &str)] = &[
            (0.0, "0"),
            (-0.0, "0"),
            (1.0, "1"),
            (-1.5, "-1.5"),
            (1e21, "1e+21"),
            (1e20, "100000000000000000000"),
            (123456789012345680000.0, "123456789012345680000"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"),
            (1.5e-7, "1.5e-7"),
            (0.1 + 0.2, "0.30000000000000004"),
            (f64::MAX, "1.7976931348623157e+308"),
            (f64::MIN_POSITIVE, "2.2250738585072014e-308"),
            (5e-324, "5e-324"),
            (9_007_199_254_740_992.0, "9007199254740992"),
        ];
        for (v, want) in cases {
            assert_eq!(es6_number_to_string(*v).unwrap(), *want, "value {v:e}");
        }
    }

    #[test]
    fn unsafe_integers_are_rejected_unless_exact() {
        let exact = json!(9_007_199_254_740_992_u64); // 2^53
        assert_eq!(jcs(&exact), "9007199254740992");
        let inexact = json!(9_007_199_254_740_993_u64); // 2^53 + 1
        let mut s = String::new();
        assert!(matches!(
            write_jcs(&inexact, &mut s),
            Err(CanonicalError::UnrepresentableNumber(_))
        ));
        let negative = json!(-9_007_199_254_740_993_i64);
        assert!(write_jcs(&negative, &mut String::new()).is_err());
    }

    #[test]
    fn legacy_and_jcs_differ_only_where_expected() {
        let v = json!({"b": 1.0, "a": "x\u{1}y"});
        let mut legacy = String::new();
        write_legacy(&v, &mut legacy);
        assert_eq!(legacy, r#"{"a":"x\u0001y","b":1.0}"#);
        assert_eq!(jcs(&v), r#"{"a":"x\u0001y","b":1}"#);
    }
}
