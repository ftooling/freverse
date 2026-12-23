// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Bounded ASCII and UTF-16LE string extraction.
//!
//! Strings are inert evidence: they are returned verbatim as data, counted
//! honestly, and bounded by explicit `min_len`, `limit` and per-string length
//! caps rather than silently truncated.

use serde::{Deserialize, Serialize};

use crate::sha256_hex;

/// Default minimum string length in characters.
pub const DEFAULT_MIN_LEN: usize = 5;
/// Smallest accepted `min_len`.
pub const MIN_MIN_LEN: usize = 4;
/// Largest accepted `min_len`.
pub const MAX_MIN_LEN: usize = 64;
/// Default number of strings returned.
pub const DEFAULT_LIMIT: usize = 500;
/// Largest accepted result limit.
pub const MAX_LIMIT: usize = 5000;
/// Maximum characters retained for one extracted string.
pub const MAX_STRING_CHARS: usize = 1024;
/// Maximum input bytes read for string extraction.
pub const MAX_STRING_INPUT_BYTES: u64 = 256 * 1024 * 1024;

/// String encoding selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StringEncoding {
    /// Printable 7-bit ASCII runs.
    Ascii,
    /// UTF-16LE runs of printable ASCII code units.
    #[serde(rename = "utf16le")]
    Utf16Le,
    /// Both ASCII and UTF-16LE merged by file offset.
    Both,
}

impl StringEncoding {
    /// Parse an encoding name case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns a message for unknown encodings.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ascii" => Ok(Self::Ascii),
            "utf16le" | "utf16" | "utf-16le" => Ok(Self::Utf16Le),
            "both" => Ok(Self::Both),
            other => Err(format!(
                "invalid encoding `{other}` (expected ascii|utf16le|both)"
            )),
        }
    }

    /// Wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf16Le => "utf16le",
            Self::Both => "both",
        }
    }
}

/// Validated options for [`extract_strings`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringOptions {
    /// Minimum run length in characters.
    pub min_len: usize,
    /// Encoding selection.
    pub encoding: StringEncoding,
    /// Maximum strings returned.
    pub limit: usize,
}

impl Default for StringOptions {
    fn default() -> Self {
        Self {
            min_len: DEFAULT_MIN_LEN,
            encoding: StringEncoding::Both,
            limit: DEFAULT_LIMIT,
        }
    }
}

impl StringOptions {
    /// Validate option ranges.
    ///
    /// # Errors
    ///
    /// Returns a message when a bound is outside its accepted range.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_MIN_LEN..=MAX_MIN_LEN).contains(&self.min_len) {
            return Err(format!(
                "min_len {} is outside {MIN_MIN_LEN}..={MAX_MIN_LEN}",
                self.min_len
            ));
        }
        if !(1..=MAX_LIMIT).contains(&self.limit) {
            return Err(format!("limit {} is outside 1..={MAX_LIMIT}", self.limit));
        }
        Ok(())
    }
}

/// One extracted string with its byte offset in the input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedString {
    /// Byte offset where the run starts.
    pub offset: u64,
    /// Lowercase hexadecimal byte offset (`0x...`).
    pub offset_hex: String,
    /// Extracted text (bounded to [`MAX_STRING_CHARS`] characters).
    pub value: String,
    /// Encoding label (`ascii` or `utf16le`).
    pub encoding: String,
    /// Full run length in characters before the per-string cap.
    pub char_count: usize,
    /// Whether the run exceeded [`MAX_STRING_CHARS`] characters.
    pub truncated: bool,
}

/// Bounded string extraction result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringsReport {
    /// Result schema version.
    pub schema_version: u32,
    /// SHA-256 of the scanned bytes.
    pub sha256: String,
    /// Input size in bytes.
    pub size: u64,
    /// Minimum run length used.
    pub min_len: usize,
    /// Encoding used.
    pub encoding: String,
    /// Requested result limit.
    pub limit: usize,
    /// Total matching runs found in the whole input.
    pub total_found: usize,
    /// Number of strings returned.
    pub returned: usize,
    /// Whether `total_found` exceeded `returned`.
    pub truncated: bool,
    /// Per-string character cap.
    pub max_string_chars: usize,
    /// Extracted strings sorted by file offset.
    pub strings: Vec<ExtractedString>,
}

fn is_printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

#[allow(clippy::too_many_arguments)]
fn push_candidate(
    candidates: &mut Vec<ExtractedString>,
    total: &mut usize,
    limit: usize,
    offset: usize,
    value: String,
    encoding: &str,
    char_count: usize,
    truncated: bool,
) {
    *total += 1;
    if candidates.len() < limit {
        candidates.push(ExtractedString {
            offset: offset as u64,
            offset_hex: format!("0x{offset:x}"),
            value,
            encoding: encoding.to_string(),
            char_count,
            truncated,
        });
    }
}

fn scan_ascii(
    bytes: &[u8],
    min_len: usize,
    limit: usize,
    candidates: &mut Vec<ExtractedString>,
) -> usize {
    let mut total = 0usize;
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    let mut text = String::new();
    for (index, &byte) in bytes.iter().enumerate() {
        if is_printable(byte) {
            if run_len == 0 {
                run_start = index;
            }
            run_len += 1;
            if text.len() < MAX_STRING_CHARS {
                text.push(char::from(byte));
            }
        } else if run_len > 0 {
            if run_len >= min_len {
                push_candidate(
                    candidates,
                    &mut total,
                    limit,
                    run_start,
                    std::mem::take(&mut text),
                    "ascii",
                    run_len,
                    run_len > MAX_STRING_CHARS,
                );
            }
            text.clear();
            run_len = 0;
        }
    }
    if run_len >= min_len {
        push_candidate(
            candidates,
            &mut total,
            limit,
            run_start,
            text,
            "ascii",
            run_len,
            run_len > MAX_STRING_CHARS,
        );
    }
    total
}

fn scan_utf16le(
    bytes: &[u8],
    min_len: usize,
    limit: usize,
    candidates: &mut Vec<ExtractedString>,
) -> usize {
    let mut total = 0usize;
    let mut index = 0usize;
    while index + 1 < bytes.len() {
        if is_printable(bytes[index]) && bytes[index + 1] == 0 {
            let start = index;
            let mut run_len = 0usize;
            let mut text = String::new();
            while index + 1 < bytes.len() && is_printable(bytes[index]) && bytes[index + 1] == 0 {
                run_len += 1;
                if text.len() < MAX_STRING_CHARS {
                    text.push(char::from(bytes[index]));
                }
                index += 2;
            }
            if run_len >= min_len {
                push_candidate(
                    candidates,
                    &mut total,
                    limit,
                    start,
                    text,
                    "utf16le",
                    run_len,
                    run_len > MAX_STRING_CHARS,
                );
            }
        } else {
            index += 1;
        }
    }
    total
}

/// Extract bounded ASCII and/or UTF-16LE strings from raw bytes.
///
/// # Errors
///
/// Returns a message when [`StringOptions::validate`] rejects a bound.
pub fn extract_strings(bytes: &[u8], options: &StringOptions) -> Result<StringsReport, String> {
    options.validate()?;
    let mut candidates = Vec::new();
    let total = match options.encoding {
        StringEncoding::Ascii => scan_ascii(bytes, options.min_len, options.limit, &mut candidates),
        StringEncoding::Utf16Le => {
            scan_utf16le(bytes, options.min_len, options.limit, &mut candidates)
        }
        StringEncoding::Both => {
            let ascii = scan_ascii(bytes, options.min_len, options.limit, &mut candidates);
            let utf16 = scan_utf16le(bytes, options.min_len, options.limit, &mut candidates);
            ascii + utf16
        }
    };
    candidates.sort_by(|left, right| {
        left.offset
            .cmp(&right.offset)
            .then_with(|| left.encoding.cmp(&right.encoding))
    });
    candidates.truncate(options.limit);
    let returned = candidates.len();
    Ok(StringsReport {
        schema_version: 1,
        sha256: sha256_hex(bytes),
        size: bytes.len() as u64,
        min_len: options.min_len,
        encoding: options.encoding.as_str().to_string(),
        limit: options.limit,
        total_found: total,
        returned,
        truncated: total > returned,
        max_string_chars: MAX_STRING_CHARS,
        strings: candidates,
    })
}

/// Helper for callers that also need the parsed strings error type.
///
/// # Errors
///
/// Returns an error message for invalid options.
pub fn parse_string_options(
    min_len: Option<usize>,
    encoding: Option<&str>,
    limit: Option<usize>,
) -> Result<StringOptions, String> {
    let options = StringOptions {
        min_len: min_len.unwrap_or(DEFAULT_MIN_LEN),
        encoding: match encoding {
            Some(raw) => StringEncoding::parse(raw)?,
            None => StringEncoding::Both,
        },
        limit: limit.unwrap_or(DEFAULT_LIMIT),
    };
    options.validate()?;
    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ascii_utf16_and_offsets_in_offset_order() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"\x00\x00hello world\x00\x01");
        let utf16_offset = bytes.len();
        for ch in "secret".bytes() {
            bytes.push(ch);
            bytes.push(0);
        }
        bytes.extend_from_slice(b"\x00\x00\x00");
        bytes.extend_from_slice(b"tail-string");
        let report = extract_strings(&bytes, &StringOptions::default()).expect("strings");
        assert_eq!(report.sha256.len(), 64);
        assert_eq!(report.size, bytes.len() as u64);
        let values: Vec<(&str, &str, u64)> = report
            .strings
            .iter()
            .map(|item| (item.value.as_str(), item.encoding.as_str(), item.offset))
            .collect();
        assert_eq!(
            values,
            vec![
                ("hello world", "ascii", 2),
                ("secret", "utf16le", utf16_offset as u64),
                ("tail-string", "ascii", (utf16_offset + 15) as u64),
            ]
        );
        assert!(!report.truncated);
        assert_eq!(report.total_found, 3);
    }

    #[test]
    fn enforces_min_len_limit_and_per_string_cap() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"aaa\0bbbb\0");
        bytes.extend(std::iter::repeat_n(b'x', 1500));
        bytes.push(0);
        bytes.extend_from_slice(b"dddddd");
        let options = StringOptions {
            min_len: 4,
            encoding: StringEncoding::Ascii,
            limit: 2,
        };
        let report = extract_strings(&bytes, &options).expect("strings");
        assert_eq!(report.total_found, 3);
        assert_eq!(report.returned, 2);
        assert!(report.truncated);
        assert_eq!(report.strings[0].value, "bbbb");
        assert_eq!(report.strings[1].value.len(), MAX_STRING_CHARS);
        assert_eq!(report.strings[1].char_count, 1500);
        assert!(report.strings[1].truncated);
    }

    #[test]
    fn rejects_out_of_range_options() {
        let bad = StringOptions {
            min_len: 1,
            encoding: StringEncoding::Ascii,
            limit: 10,
        };
        assert!(extract_strings(b"abcdef", &bad).is_err());
        let bad = StringOptions {
            min_len: 5,
            encoding: StringEncoding::Ascii,
            limit: MAX_LIMIT + 1,
        };
        assert!(extract_strings(b"abcdef", &bad).is_err());
        assert!(StringEncoding::parse("ebcdic").is_err());
        assert!(parse_string_options(Some(5), Some("ascii"), Some(10)).is_ok());
    }

    #[test]
    fn binary_bytes_break_ascii_runs_cleanly() {
        let bytes = [
            0xff, b'a', b'b', b'c', b'd', b'e', 0x00, b'f', b'g', b'h', b'i', b'j',
        ];
        let options = StringOptions {
            min_len: 5,
            encoding: StringEncoding::Ascii,
            limit: 10,
        };
        let report = extract_strings(&bytes, &options).expect("strings");
        assert_eq!(report.strings.len(), 2);
        assert_eq!(report.strings[0].value, "abcde");
        assert_eq!(report.strings[0].offset, 1);
        assert_eq!(report.strings[1].value, "fghij");
        assert_eq!(report.strings[1].offset, 7);
    }
}
