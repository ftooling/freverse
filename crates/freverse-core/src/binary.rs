// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Static ELF, PE and Mach-O analysis powered by pure-Rust `goblin`.
//!
//! The parser never executes or maps the artifact. It reports identity
//! (SHA-256, file magic), format/architecture/endianness, entry point,
//! sections with Shannon entropy, bounded imports/exports/symbols, honest
//! security mitigation evidence and packing indicators.

use std::path::Path;

use goblin::Object;
use goblin::elf::dynamic::{DF_1_NOW, DF_BIND_NOW, DT_BIND_NOW};
use goblin::elf::header::{
    EM_386, EM_AARCH64, EM_ARM, EM_MIPS, EM_PPC, EM_PPC64, EM_RISCV, EM_X86_64, ET_CORE, ET_DYN,
    ET_EXEC, ET_REL,
};
use goblin::elf::program_header::{PF_X, PT_GNU_RELRO, PT_GNU_STACK, PT_LOAD};
use goblin::elf::section_header::{SHF_EXECINSTR, SHF_WRITE, SHN_UNDEF};
use goblin::elf::sym::{
    STT_FILE, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT, STT_SECTION, STT_TLS,
};
use goblin::mach::constants::cputype::{
    CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_X86, CPU_TYPE_X86_64,
};
use goblin::mach::constants::{
    S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS, VM_PROT_EXECUTE, VM_PROT_WRITE,
};
use goblin::mach::header::{
    MH_BUNDLE, MH_CORE, MH_DSYM, MH_DYLIB, MH_DYLIB_STUB, MH_DYLINKER, MH_EXECUTE, MH_KEXT_BUNDLE,
    MH_NO_HEAP_EXECUTION, MH_OBJECT, MH_PIE, MH_PRELOAD,
};
use goblin::mach::{Mach, MachO, SingleArch};
use goblin::pe::dll_characteristic::{
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
};
use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE};
use goblin::strtab::Strtab;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sha256_hex;

/// Result schema version for the normalized artifact envelope.
pub const BINARY_SCHEMA_VERSION: u32 = 2;
/// Maximum input bytes analyzed or read for strings.
pub const MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
/// Shannon entropy above which a section is flagged as likely packed/encrypted.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
/// Sections smaller than this are not flagged by entropy alone.
pub const MIN_ENTROPY_SECTION_BYTES: u64 = 1024;
/// Maximum sections retained in one report.
pub const MAX_SECTIONS: usize = 512;
/// Maximum imports retained in one report.
pub const MAX_IMPORTS: usize = 2048;
/// Maximum exports retained in one report.
pub const MAX_EXPORTS: usize = 2048;
/// Maximum symbols retained in one report.
pub const MAX_SYMBOLS: usize = 4096;
/// The `UPX!` marker heuristic only scans the first 4 KiB so literals embedded
/// in ordinary code or data sections do not trigger self false positives.
pub const UPX_MARKER_SCAN_BYTES: usize = 4096;

/// Normalized target kind for an analyzed artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// Native ELF/PE/Mach-O binary.
    #[default]
    Native,
    /// Web bundle (JS/HTML/CSS/assets).
    WebBundle,
    /// WebAssembly module.
    Wasm,
    /// Android package (APK/AAB/DEX).
    Android,
    /// Apple iOS package (IPA/Mach-O app bundle context).
    Ios,
    /// Recognized but unsupported/unknown target.
    Unknown,
}

impl TargetKind {
    /// Stable wire label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::WebBundle => "web_bundle",
            Self::Wasm => "wasm",
            Self::Android => "android",
            Self::Ios => "ios",
            Self::Unknown => "unknown",
        }
    }

    /// Parse a target kind case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns a message for unknown kinds.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "native" => Ok(Self::Native),
            "web_bundle" | "webbundle" | "web" => Ok(Self::WebBundle),
            "wasm" => Ok(Self::Wasm),
            "android" | "apk" | "aab" | "dex" => Ok(Self::Android),
            "ios" | "ipa" => Ok(Self::Ios),
            "unknown" => Ok(Self::Unknown),
            other => Err(format!(
                "invalid target kind `{other}` (expected native|web_bundle|wasm|android|ios|unknown)"
            )),
        }
    }
}

/// Normalized artifact identity fields shared across target kinds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactIdentity {
    /// Original path hint when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// File name when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Lowercase SHA-256 of the artifact bytes.
    pub sha256: String,
    /// Artifact size in bytes.
    pub size: u64,
    /// File magic identification.
    pub magic: MagicInfo,
    /// Normalized format label (`elf64`, `pe32`, `wasm`, `apk`, ...).
    pub format: String,
}

/// Provenance for a normalized report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactProvenance {
    /// Producing tool name.
    pub tool: String,
    /// Adapter/parser name.
    pub adapter: String,
    /// Producing tool version.
    pub version: String,
    /// Budgets/limits applied during analysis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<serde_json::Value>,
}

impl Default for ArtifactProvenance {
    fn default() -> Self {
        Self {
            tool: "freverse".to_string(),
            adapter: "freverse-core".to_string(),
            version: crate::VERSION.to_string(),
            limits: None,
        }
    }
}

/// Native target-specific metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NativeMetadata {
    /// ELF program interpreter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpreter: Option<String>,
    /// ELF/Mach-O soname/install name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soname: Option<String>,
    /// Needed shared libraries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needed_libraries: Vec<String>,
    /// Image base when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_base: Option<u64>,
    /// Entry point virtual address when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<u64>,
}

/// Web bundle target-specific metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WebBundleMetadata {
    /// Detected bundle kind (spa, ssr, extension, unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_kind: Option<String>,
    /// Entrypoint scripts/assets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoints: Vec<String>,
    /// Discovered routes/endpoints.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    /// Source map references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_maps: Vec<String>,
}

/// WebAssembly target-specific metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WasmMetadata {
    /// Imported modules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imported_modules: Vec<String>,
    /// Exported names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_names: Vec<String>,
    /// Detected WASM features/sections.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
}

/// Android target-specific metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AndroidMetadata {
    /// Package name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Manifest components/permissions summary.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<String>,
    /// Declared permissions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    /// Signing/certificate hints.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signing: Vec<String>,
}

/// iOS target-specific metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IosMetadata {
    /// Bundle identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    /// Entitlements/capabilities.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entitlements: Vec<String>,
    /// URL schemes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_schemes: Vec<String>,
    /// Signing hints.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signing: Vec<String>,
}

/// Unknown target-specific metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UnknownMetadata {
    /// Reason the target could not be normalized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Target-specific metadata envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target_kind", rename_all = "snake_case")]
pub enum TargetMetadata {
    /// Native ELF/PE/Mach-O metadata.
    Native(NativeMetadata),
    /// Web bundle metadata.
    WebBundle(WebBundleMetadata),
    /// WebAssembly metadata.
    Wasm(WasmMetadata),
    /// Android metadata.
    Android(AndroidMetadata),
    /// iOS metadata.
    Ios(IosMetadata),
    /// Unknown target metadata.
    Unknown(UnknownMetadata),
}

impl Default for TargetMetadata {
    fn default() -> Self {
        Self::Native(NativeMetadata::default())
    }
}

impl TargetMetadata {
    /// The target kind represented by this metadata.
    #[must_use]
    pub fn kind(&self) -> TargetKind {
        match self {
            Self::Native(_) => TargetKind::Native,
            Self::WebBundle(_) => TargetKind::WebBundle,
            Self::Wasm(_) => TargetKind::Wasm,
            Self::Android(_) => TargetKind::Android,
            Self::Ios(_) => TargetKind::Ios,
            Self::Unknown(_) => TargetKind::Unknown,
        }
    }
}

/// Binary analysis failures.
#[derive(Debug, Error)]
pub enum BinaryError {
    /// The file could not be read.
    #[error("cannot read `{path}`: {source}")]
    Io {
        /// Requested path.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The input exceeded the configured byte budget.
    #[error("input is {size} bytes, limit is {limit} bytes")]
    TooLarge {
        /// Actual size.
        size: u64,
        /// Maximum accepted size.
        limit: u64,
    },
    /// The input is not an ELF, PE or Mach-O artifact.
    #[error("unsupported binary format {label} (first bytes {hex}, sha256 {sha256})")]
    UnsupportedFormat {
        /// Magic label.
        label: String,
        /// First bytes as lowercase hex.
        hex: String,
        /// SHA-256 of the input.
        sha256: String,
    },
    /// The recognized container is malformed.
    #[error("malformed {format} binary: {message}")]
    Malformed {
        /// Container format.
        format: String,
        /// Parser diagnostic.
        message: String,
    },
}

impl BinaryError {
    /// Stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io { .. } => "io_error",
            Self::TooLarge { .. } => "file_too_large",
            Self::UnsupportedFormat { .. } => "unsupported_format",
            Self::Malformed { .. } => "malformed_binary",
        }
    }

    /// Structured error details for MCP and JSON output.
    #[must_use]
    pub fn details(&self) -> serde_json::Value {
        match self {
            Self::Io { path, source } => {
                serde_json::json!({"path": path, "io_error": source.to_string()})
            }
            Self::TooLarge { size, limit } => {
                serde_json::json!({"size": size, "limit": limit})
            }
            Self::UnsupportedFormat { label, hex, sha256 } => {
                serde_json::json!({"magic": label, "first_bytes": hex, "sha256": sha256})
            }
            Self::Malformed { format, message } => {
                serde_json::json!({"format": format, "message": message})
            }
        }
    }
}

/// File magic identification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagicInfo {
    /// Human-readable magic label.
    pub label: String,
    /// First bytes as lowercase hexadecimal.
    pub hex: String,
}

/// Security mitigation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitigationStatus {
    /// Mitigation evidence present.
    Enabled,
    /// Header explicitly disables the mitigation.
    Disabled,
    /// Not enough evidence to conclude either way.
    Unknown,
    /// Concept does not apply to this format.
    NotApplicable,
}

impl MitigationStatus {
    /// Compact wire label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// One mitigation result with its supporting evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mitigation {
    /// Status.
    pub status: MitigationStatus,
    /// Evidence or explanation.
    pub detail: String,
}

/// ELF RELRO state (PE and Mach-O report `not_applicable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelroStatus {
    /// `PT_GNU_RELRO` plus immediate binding (`BIND_NOW`/`DF_1_NOW`).
    Full,
    /// `PT_GNU_RELRO` without immediate binding.
    Partial,
    /// No `PT_GNU_RELRO` program header.
    None,
    /// Not enough evidence.
    Unknown,
    /// Format has no ELF RELRO concept.
    NotApplicable,
}

impl RelroStatus {
    /// Compact wire label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::None => "none",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// RELRO mitigation with evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelroMitigation {
    /// RELRO state.
    pub status: RelroStatus,
    /// Evidence or explanation.
    pub detail: String,
}

/// Mitigation summary for one artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mitigations {
    /// Non-executable memory / stack NX.
    pub nx: Mitigation,
    /// PIE / ASLR-compatible load address.
    pub pie_aslr: Mitigation,
    /// RELRO (ELF only).
    pub relro: RelroMitigation,
    /// Stack canary evidence from symbols/imports.
    pub stack_canary: Mitigation,
}

impl Mitigations {
    /// Compact single-line hardening summary for status panels.
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "PIE:{} NX:{} Canary:{} RELRO:{}",
            self.pie_aslr.status.as_str(),
            self.nx.status.as_str(),
            self.stack_canary.status.as_str(),
            self.relro.status.as_str()
        )
    }
}

/// One section with computed entropy and packing hint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionInfo {
    /// Section name.
    pub name: String,
    /// Virtual address.
    pub address: u64,
    /// File offset.
    pub offset: u64,
    /// Section size in bytes.
    pub size: u64,
    /// Shannon entropy in bits per byte (0.0 for empty/NOBITS sections).
    pub entropy: f64,
    /// Executable permission/flag.
    pub executable: bool,
    /// Writable permission/flag.
    pub writable: bool,
    /// High entropy or packer-style name heuristic fired.
    pub packed_suspected: bool,
}

/// One import, export or symbol entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolInfo {
    /// Symbol name.
    pub name: String,
    /// Virtual address when defined.
    pub address: Option<u64>,
    /// Known symbol size.
    pub size: Option<u64>,
    /// `function`, `object`, `import`, `export`, `notype`, `symbol`, ...
    pub kind: String,
    /// `local`, `global`, `weak`, `external`, ...
    pub binding: String,
    /// Origin table (`dynsym`, `symtab`, `pe_import`, `macho_export`, ...).
    pub source: String,
    /// Owning library for imports when known.
    pub library: Option<String>,
}

/// Explicit budgets and truncation flags for one analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryLimits {
    /// Section cap.
    pub max_sections: usize,
    /// Import cap.
    pub max_imports: usize,
    /// Export cap.
    pub max_exports: usize,
    /// Symbol cap.
    pub max_symbols: usize,
    /// Sections were truncated.
    pub truncated_sections: bool,
    /// Imports were truncated.
    pub truncated_imports: bool,
    /// Exports were truncated.
    pub truncated_exports: bool,
    /// Symbols were truncated.
    pub truncated_symbols: bool,
}

impl Default for BinaryLimits {
    fn default() -> Self {
        Self {
            max_sections: MAX_SECTIONS,
            max_imports: MAX_IMPORTS,
            max_exports: MAX_EXPORTS,
            max_symbols: MAX_SYMBOLS,
            truncated_sections: false,
            truncated_imports: false,
            truncated_exports: false,
            truncated_symbols: false,
        }
    }
}

/// Normalized static artifact report / envelope.
///
/// Preserves the original flat ELF/PE/Mach-O fields for backward
/// compatibility while adding `target_kind`, target-specific metadata,
/// and provenance. `schema_version` 2 is the normalized envelope; older
/// v1-shaped JSON (missing the new fields) deserializes via defaults.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BinaryReport {
    /// Report schema version.
    pub schema_version: u32,
    /// Normalized target kind.
    #[serde(default)]
    pub target_kind: TargetKind,
    /// Lowercase SHA-256 of the artifact bytes.
    pub sha256: String,
    /// Artifact size in bytes.
    pub size: u64,
    /// File magic identification.
    pub magic: MagicInfo,
    /// `elf64`, `elf32`, `pe32+`, `pe32`, `macho64`, `macho32` or `macho_fat`.
    pub format: String,
    /// `executable`, `pie`, `shared_library`, `dll`, `object`, `core`, ...
    pub kind: String,
    /// Normalized architecture name.
    pub arch: String,
    /// `little` or `big`.
    pub endianness: String,
    /// Entry point virtual address when present.
    pub entry_point: Option<u64>,
    /// Preferred image base when known.
    pub image_base: Option<u64>,
    /// ELF program interpreter.
    pub interpreter: Option<String>,
    /// ELF/Mach-O soname/install name.
    pub soname: Option<String>,
    /// Needed shared libraries.
    pub needed_libraries: Vec<String>,
    /// Sections in artifact order (bounded).
    pub sections: Vec<SectionInfo>,
    /// Imported symbols (bounded).
    pub imports: Vec<SymbolInfo>,
    /// Exported symbols (bounded).
    pub exports: Vec<SymbolInfo>,
    /// Defined/local/other symbols (bounded).
    pub symbols: Vec<SymbolInfo>,
    /// Security mitigations.
    pub mitigations: Mitigations,
    /// Whether packer/encryption heuristics fired.
    pub packed_suspected: bool,
    /// Human-readable packing indicators.
    pub packing_indicators: Vec<String>,
    /// Section names flagged by the entropy threshold.
    pub high_entropy_sections: Vec<String>,
    /// Explicit budgets and truncation flags.
    pub limits: BinaryLimits,
    /// Honest parser warnings.
    pub warnings: Vec<String>,
    /// Target-specific normalized metadata.
    #[serde(default)]
    pub target_metadata: TargetMetadata,
    /// Provenance for this report.
    #[serde(default)]
    pub provenance: ArtifactProvenance,
}

/// Normalized artifact report envelope name.
pub type ArtifactReport = BinaryReport;

impl BinaryReport {
    /// Normalized identity view over the flat fields.
    #[must_use]
    pub fn identity(&self) -> ArtifactIdentity {
        ArtifactIdentity {
            path: None,
            name: None,
            sha256: self.sha256.clone(),
            size: self.size,
            magic: self.magic.clone(),
            format: self.format.clone(),
        }
    }

    /// Normalized target kind.
    #[must_use]
    pub fn normalized_target_kind(&self) -> TargetKind {
        self.target_kind
    }

    /// Reconstruct normalized target metadata from the flat report fields.
    #[must_use]
    pub fn metadata_from_flat_fields(&self) -> TargetMetadata {
        TargetMetadata::Native(NativeMetadata {
            interpreter: self.interpreter.clone(),
            soname: self.soname.clone(),
            needed_libraries: self.needed_libraries.clone(),
            image_base: self.image_base,
            entry_point: self.entry_point,
        })
    }

    /// Normalize legacy v1 metadata from the flat report fields.
    #[must_use]
    pub fn normalized_metadata(&self) -> TargetMetadata {
        if self.schema_version < BINARY_SCHEMA_VERSION {
            self.metadata_from_flat_fields()
        } else {
            self.target_metadata.clone()
        }
    }
}

/// Shannon entropy in bits per byte.
#[must_use]
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    let length = bytes.len() as f64;
    let mut value = 0.0;
    for count in counts {
        if count > 0 {
            let probability = count as f64 / length;
            value -= probability * probability.log2();
        }
    }
    value
}

fn hex_prefix(bytes: &[u8], max_bytes: usize) -> String {
    let mut text = String::new();
    for (index, byte) in bytes.iter().take(max_bytes).enumerate() {
        if index > 0 {
            text.push(' ');
        }
        use std::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn starts_with(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.len() >= prefix.len() && &bytes[..prefix.len()] == prefix
}

fn pe_pointer(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 0x40 || !starts_with(bytes, b"MZ") {
        return None;
    }
    let offset = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if offset + 4 <= bytes.len() && &bytes[offset..offset + 4] == b"PE\0\0" {
        Some(offset)
    } else {
        None
    }
}

/// Identify file magic from raw bytes.
#[must_use]
pub fn detect_magic(bytes: &[u8]) -> MagicInfo {
    let label = if bytes.is_empty() {
        "empty".to_string()
    } else if starts_with(bytes, b"\x7fELF") {
        "ELF".to_string()
    } else if pe_pointer(bytes).is_some() {
        "PE".to_string()
    } else if starts_with(bytes, b"MZ") {
        "MZ/DOS".to_string()
    } else if starts_with(bytes, b"\xfe\xed\xfa\xce") {
        "Mach-O 32-bit big-endian".to_string()
    } else if starts_with(bytes, b"\xce\xfa\xed\xfe") {
        "Mach-O 32-bit little-endian".to_string()
    } else if starts_with(bytes, b"\xfe\xed\xfa\xcf") {
        "Mach-O 64-bit big-endian".to_string()
    } else if starts_with(bytes, b"\xcf\xfa\xed\xfe") {
        "Mach-O 64-bit little-endian".to_string()
    } else if starts_with(bytes, b"\xca\xfe\xba\xbe") || starts_with(bytes, b"\xbe\xba\xfe\xca") {
        "Mach-O universal binary".to_string()
    } else if starts_with(bytes, b"\xca\xfe\xba\xbf") {
        "Mach-O universal binary 64".to_string()
    } else if starts_with(bytes, b"PK\x03\x04") || starts_with(bytes, b"PK\x05\x06") {
        "ZIP archive".to_string()
    } else if starts_with(bytes, b"%PDF-") {
        "PDF document".to_string()
    } else if starts_with(bytes, b"\x89PNG\r\n\x1a\n") {
        "PNG image".to_string()
    } else if starts_with(bytes, b"\x1f\x8b") {
        "gzip compressed data".to_string()
    } else if starts_with(bytes, b"\0asm") {
        "WebAssembly module".to_string()
    } else if starts_with(bytes, b"#!") {
        "script".to_string()
    } else {
        "unknown".to_string()
    };
    MagicInfo {
        label,
        hex: hex_prefix(bytes, 8),
    }
}

fn expected_container(magic: &MagicInfo) -> Option<&'static str> {
    if magic.label == "ELF" {
        Some("elf")
    } else if magic.label == "PE" || magic.label == "MZ/DOS" {
        Some("pe")
    } else if magic.label.starts_with("Mach-O") {
        Some("macho")
    } else {
        None
    }
}

/// Read a file with an explicit byte budget.
///
/// # Errors
///
/// Returns [`BinaryError`] when the file is missing, unreadable, not a regular
/// file or larger than `limit`.
pub fn read_file_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, BinaryError> {
    let metadata = std::fs::metadata(path).map_err(|source| BinaryError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(BinaryError::Io {
            path: path.display().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"),
        });
    }
    if metadata.len() > limit {
        return Err(BinaryError::TooLarge {
            size: metadata.len(),
            limit,
        });
    }
    std::fs::read(path).map_err(|source| BinaryError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// Analyze a file with the default input budget.
///
/// # Errors
///
/// Returns [`BinaryError`] on I/O, size or parse failures.
pub fn analyze_file(path: &Path) -> Result<BinaryReport, BinaryError> {
    analyze_file_with_limit(path, MAX_INPUT_BYTES)
}

/// Analyze a file with an explicit input byte limit.
///
/// # Errors
///
/// Returns [`BinaryError`] on I/O, size or parse failures.
pub fn analyze_file_with_limit(path: &Path, limit: u64) -> Result<BinaryReport, BinaryError> {
    let bytes = read_file_bounded(path, limit)?;
    analyze_bytes_with_limit(&bytes, limit)
}

/// Analyze raw bytes with the default input budget.
///
/// # Errors
///
/// Returns [`BinaryError`] on size or parse failures.
pub fn analyze_bytes(bytes: &[u8]) -> Result<BinaryReport, BinaryError> {
    analyze_bytes_with_limit(bytes, MAX_INPUT_BYTES)
}

/// Analyze raw bytes with an explicit input byte limit.
///
/// # Errors
///
/// Returns [`BinaryError`] on size or parse failures.
pub fn analyze_bytes_with_limit(bytes: &[u8], limit: u64) -> Result<BinaryReport, BinaryError> {
    if bytes.len() as u64 > limit {
        return Err(BinaryError::TooLarge {
            size: bytes.len() as u64,
            limit,
        });
    }
    let magic = detect_magic(bytes);
    let sha256 = sha256_hex(bytes);
    let object = match Object::parse(bytes) {
        Ok(object) => object,
        Err(error) => {
            if let Some(format) = expected_container(&magic) {
                return Err(BinaryError::Malformed {
                    format: format.to_string(),
                    message: error.to_string(),
                });
            }
            return Err(BinaryError::UnsupportedFormat {
                label: magic.label,
                hex: magic.hex,
                sha256,
            });
        }
    };
    match object {
        Object::Elf(elf) => Ok(analyze_elf(bytes, &elf, magic, sha256)),
        Object::PE(pe) => Ok(analyze_pe(bytes, &pe, magic, sha256)),
        Object::Mach(mach) => analyze_mach(bytes, &mach, magic, sha256),
        _ => Err(BinaryError::UnsupportedFormat {
            label: magic.label,
            hex: magic.hex,
            sha256,
        }),
    }
}

fn elf_arch(machine: u16) -> String {
    match machine {
        EM_386 => "x86".to_string(),
        EM_X86_64 => "x86_64".to_string(),
        EM_ARM => "arm".to_string(),
        EM_AARCH64 => "aarch64".to_string(),
        EM_RISCV => "riscv".to_string(),
        EM_MIPS => "mips".to_string(),
        EM_PPC => "powerpc".to_string(),
        EM_PPC64 => "powerpc64".to_string(),
        other => format!("machine_0x{other:x}"),
    }
}

fn pe_arch(machine: u16) -> String {
    match machine {
        0x14c => "x86".to_string(),
        0x8664 => "x86_64".to_string(),
        0xaa64 => "aarch64".to_string(),
        0x1c0 | 0x1c2 => "arm".to_string(),
        0x1c4 => "arm".to_string(),
        0x200 => "ia64".to_string(),
        0x5064 => "riscv64".to_string(),
        other => format!("machine_0x{other:x}"),
    }
}

fn mach_arch(cputype: u32, cpusubtype: u32) -> String {
    match cputype {
        CPU_TYPE_X86 => {
            if cpusubtype & 0x00ff_ffff == 3 {
                "i386".to_string()
            } else {
                "x86".to_string()
            }
        }
        CPU_TYPE_X86_64 => "x86_64".to_string(),
        CPU_TYPE_ARM => "arm".to_string(),
        CPU_TYPE_ARM64 => {
            if cpusubtype & 0x00ff_ffff == 2 {
                "arm64e".to_string()
            } else {
                "aarch64".to_string()
            }
        }
        0x0100_0012 => "powerpc64".to_string(),
        18 => "powerpc".to_string(),
        other => format!("cpu_0x{other:x}"),
    }
}

fn upx_marker_present(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(UPX_MARKER_SCAN_BYTES)];
    prefix.windows(4).any(|window| window == b"UPX!")
}

fn section_packed(name: &str, size: u64, entropy: f64) -> bool {
    let lower = name.to_ascii_lowercase();
    let packer_name = ["upx", "aspack", "themida", "vmprotect", "mpress", ".packed"]
        .iter()
        .any(|needle| lower.contains(needle));
    packer_name || (size >= MIN_ENTROPY_SECTION_BYTES && entropy >= HIGH_ENTROPY_THRESHOLD)
}

#[allow(clippy::too_many_arguments)]
fn push_section(
    sections: &mut Vec<SectionInfo>,
    total: &mut usize,
    name: String,
    address: u64,
    offset: u64,
    size: u64,
    data: &[u8],
    executable: bool,
    writable: bool,
) {
    let entropy = entropy(data);
    let packed_suspected = section_packed(&name, size, entropy);
    *total += 1;
    if sections.len() < MAX_SECTIONS {
        sections.push(SectionInfo {
            name,
            address,
            offset,
            size,
            entropy: (entropy * 10_000.0).round() / 10_000.0,
            executable,
            writable,
            packed_suspected,
        });
    }
}

fn push_symbol(target: &mut Vec<SymbolInfo>, total: &mut usize, cap: usize, symbol: SymbolInfo) {
    *total += 1;
    if target.len() < cap {
        target.push(symbol);
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_elf_symbols(
    symbols_raw: &goblin::elf::sym::Symtab<'_>,
    strtab: &Strtab<'_>,
    source: &str,
    collect_imports_exports: bool,
    imports: &mut Vec<SymbolInfo>,
    exports: &mut Vec<SymbolInfo>,
    symbols: &mut Vec<SymbolInfo>,
    totals: &mut (usize, usize, usize),
) {
    for sym in symbols_raw.iter() {
        let Some(name) = strtab.get_at(sym.st_name).filter(|name| !name.is_empty()) else {
            continue;
        };
        if sym.st_type() == STT_FILE || sym.st_type() == STT_SECTION {
            continue;
        }
        let undefined = sym.st_shndx as u32 == SHN_UNDEF;
        let kind = match sym.st_type() {
            STT_FUNC => "function",
            STT_OBJECT => "object",
            STT_NOTYPE => "notype",
            STT_TLS => "tls",
            STT_GNU_IFUNC => "ifunc",
            _ => "other",
        };
        let binding = goblin::elf::sym::bind_to_str(sym.st_bind()).to_ascii_lowercase();
        let address = if sym.st_value == 0 {
            None
        } else {
            Some(sym.st_value)
        };
        let size = if sym.st_size == 0 {
            None
        } else {
            Some(sym.st_size)
        };
        if collect_imports_exports {
            if undefined {
                push_symbol(
                    imports,
                    &mut totals.0,
                    MAX_IMPORTS,
                    SymbolInfo {
                        name: name.to_string(),
                        address: None,
                        size: None,
                        kind: "import".to_string(),
                        binding: binding.clone(),
                        source: source.to_string(),
                        library: None,
                    },
                );
                continue;
            }
            if matches!(binding.as_str(), "global" | "weak") && address.is_some() {
                push_symbol(
                    exports,
                    &mut totals.1,
                    MAX_EXPORTS,
                    SymbolInfo {
                        name: name.to_string(),
                        address,
                        size,
                        kind: kind.to_string(),
                        binding: binding.clone(),
                        source: source.to_string(),
                        library: None,
                    },
                );
            }
        }
        if undefined {
            continue;
        }
        push_symbol(
            symbols,
            &mut totals.2,
            MAX_SYMBOLS,
            SymbolInfo {
                name: name.to_string(),
                address,
                size,
                kind: kind.to_string(),
                binding,
                source: source.to_string(),
                library: None,
            },
        );
    }
}

fn canary_status(names: &[SymbolInfo], unknown_detail: &str) -> Mitigation {
    const MARKERS: &[&str] = &[
        "__stack_chk_fail",
        "__stack_chk_guard",
        "___stack_chk_fail",
        "___stack_chk_guard",
        "__security_cookie",
        "__security_check_cookie",
    ];
    for marker in MARKERS {
        if let Some(found) = names.iter().find(|symbol| symbol.name.contains(marker)) {
            return Mitigation {
                status: MitigationStatus::Enabled,
                detail: format!("symbol marker `{}` found ({})", found.name, found.source),
            };
        }
    }
    Mitigation {
        status: MitigationStatus::Unknown,
        detail: unknown_detail.to_string(),
    }
}

fn analyze_elf(
    bytes: &[u8],
    elf: &goblin::elf::Elf<'_>,
    magic: MagicInfo,
    sha256: String,
) -> BinaryReport {
    let mut sections = Vec::new();
    let mut section_total = 0usize;
    for section in &elf.section_headers {
        if section.sh_size == 0 && section.sh_name == 0 {
            continue;
        }
        let name = elf
            .shdr_strtab
            .get_at(section.sh_name)
            .unwrap_or("")
            .to_string();
        let data = section
            .file_range()
            .and_then(|range| bytes.get(range))
            .unwrap_or(&[]);
        push_section(
            &mut sections,
            &mut section_total,
            name,
            section.sh_addr,
            section.sh_offset,
            section.sh_size,
            data,
            section.sh_flags & u64::from(SHF_EXECINSTR) != 0,
            section.sh_flags & u64::from(SHF_WRITE) != 0,
        );
    }

    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut symbols = Vec::new();
    let mut totals = (0usize, 0usize, 0usize);
    collect_elf_symbols(
        &elf.dynsyms,
        &elf.dynstrtab,
        "dynsym",
        true,
        &mut imports,
        &mut exports,
        &mut symbols,
        &mut totals,
    );
    collect_elf_symbols(
        &elf.syms,
        &elf.strtab,
        "symtab",
        false,
        &mut imports,
        &mut exports,
        &mut symbols,
        &mut totals,
    );

    let nx = match elf
        .program_headers
        .iter()
        .find(|header| header.p_type == PT_GNU_STACK)
    {
        Some(header) if header.p_flags & PF_X == 0 => Mitigation {
            status: MitigationStatus::Enabled,
            detail: "PT_GNU_STACK present without PF_X".to_string(),
        },
        Some(_) => Mitigation {
            status: MitigationStatus::Disabled,
            detail: "PT_GNU_STACK requests an executable stack (PF_X)".to_string(),
        },
        None => Mitigation {
            status: MitigationStatus::Unknown,
            detail: "no PT_GNU_STACK program header".to_string(),
        },
    };

    let pie_aslr = match elf.header.e_type {
        ET_DYN => Mitigation {
            status: MitigationStatus::Enabled,
            detail: "ET_DYN (PIE or position-independent shared object)".to_string(),
        },
        ET_EXEC => Mitigation {
            status: MitigationStatus::Disabled,
            detail: "ET_EXEC uses a fixed load address".to_string(),
        },
        ET_REL => Mitigation {
            status: MitigationStatus::NotApplicable,
            detail: "relocatable object file".to_string(),
        },
        other => Mitigation {
            status: MitigationStatus::Unknown,
            detail: format!("ELF type 0x{other:x}"),
        },
    };

    let has_relro = elf
        .program_headers
        .iter()
        .any(|header| header.p_type == PT_GNU_RELRO);
    let bind_now = elf.dynamic.as_ref().is_some_and(|dynamic| {
        dynamic.info.flags & DF_BIND_NOW != 0
            || dynamic.info.flags_1 & DF_1_NOW != 0
            || dynamic.dyns.iter().any(|entry| entry.d_tag == DT_BIND_NOW)
    });
    let relro = if elf.header.e_type == ET_REL {
        RelroMitigation {
            status: RelroStatus::NotApplicable,
            detail: "relocatable object file".to_string(),
        }
    } else if has_relro && bind_now {
        RelroMitigation {
            status: RelroStatus::Full,
            detail: "PT_GNU_RELRO with immediate binding (BIND_NOW/DF_1_NOW)".to_string(),
        }
    } else if has_relro {
        RelroMitigation {
            status: RelroStatus::Partial,
            detail: "PT_GNU_RELRO without BIND_NOW/DF_1_NOW".to_string(),
        }
    } else {
        RelroMitigation {
            status: RelroStatus::None,
            detail: "no PT_GNU_RELRO program header".to_string(),
        }
    };

    let mut all_names: Vec<SymbolInfo> = Vec::new();
    all_names.extend(imports.iter().cloned());
    all_names.extend(exports.iter().cloned());
    all_names.extend(symbols.iter().cloned());
    let stack_canary = canary_status(
        &all_names,
        "no stack canary symbol found in parsed ELF symbol tables",
    );

    let kind = match elf.header.e_type {
        ET_EXEC => "executable",
        ET_DYN if elf.interpreter.is_some() => "pie",
        ET_DYN => "shared_library",
        ET_REL => "object",
        ET_CORE => "core",
        _ => "unknown",
    };
    let image_base = elf
        .program_headers
        .iter()
        .filter(|header| header.p_type == PT_LOAD && header.p_vaddr != 0)
        .map(|header| header.p_vaddr)
        .min();

    let mut packing_indicators = Vec::new();
    let high_entropy_sections: Vec<String> = sections
        .iter()
        .filter(|section| section.packed_suspected)
        .map(|section| section.name.clone())
        .collect();
    for section in &sections {
        if section.packed_suspected {
            if section.entropy >= HIGH_ENTROPY_THRESHOLD
                && section.size >= MIN_ENTROPY_SECTION_BYTES
            {
                packing_indicators.push(format!(
                    "section `{}` has high entropy {:.2} ({} bytes)",
                    section.name, section.entropy, section.size
                ));
            } else {
                packing_indicators.push(format!(
                    "section `{}` has a packer-style name",
                    section.name
                ));
            }
        }
    }
    if upx_marker_present(bytes) {
        packing_indicators.push("UPX! marker found in the first 4 KiB".to_string());
    }

    let mut warnings = Vec::new();
    if elf.section_headers.is_empty() {
        warnings.push("no ELF section headers present (stripped section table)".to_string());
    }

    let entry_point = (elf.entry != 0).then_some(elf.entry);
    let interpreter = elf.interpreter.map(ToString::to_string);
    let soname = elf.soname.map(ToString::to_string);
    let needed_libraries: Vec<String> =
        elf.libraries.iter().map(|lib| (*lib).to_string()).collect();
    let limits = BinaryLimits {
        truncated_sections: section_total > sections.len(),
        truncated_imports: totals.0 > imports.len(),
        truncated_exports: totals.1 > exports.len(),
        truncated_symbols: totals.2 > symbols.len(),
        ..BinaryLimits::default()
    };
    let provenance = ArtifactProvenance {
        limits: serde_json::to_value(&limits).ok(),
        ..ArtifactProvenance::default()
    };
    BinaryReport {
        schema_version: BINARY_SCHEMA_VERSION,
        target_kind: TargetKind::Native,
        sha256,
        size: bytes.len() as u64,
        magic,
        format: if elf.is_64 { "elf64" } else { "elf32" }.to_string(),
        kind: kind.to_string(),
        arch: elf_arch(elf.header.e_machine),
        endianness: if elf.little_endian { "little" } else { "big" }.to_string(),
        entry_point,
        image_base,
        interpreter: interpreter.clone(),
        soname: soname.clone(),
        needed_libraries: needed_libraries.clone(),
        limits,
        sections,
        imports,
        exports,
        symbols,
        mitigations: Mitigations {
            nx,
            pie_aslr,
            relro,
            stack_canary,
        },
        packed_suspected: !packing_indicators.is_empty() || !high_entropy_sections.is_empty(),
        packing_indicators,
        high_entropy_sections,
        warnings,
        target_metadata: TargetMetadata::Native(NativeMetadata {
            interpreter,
            soname,
            needed_libraries,
            image_base,
            entry_point,
        }),
        provenance,
    }
}

fn analyze_pe(
    bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
    magic: MagicInfo,
    sha256: String,
) -> BinaryReport {
    let mut sections = Vec::new();
    let mut section_total = 0usize;
    for section in &pe.sections {
        let name = section
            .name()
            .unwrap_or("")
            .trim_end_matches('\0')
            .to_string();
        let start = section.pointer_to_raw_data as usize;
        let size = section.size_of_raw_data as usize;
        let data = bytes.get(start..start.saturating_add(size)).unwrap_or(&[]);
        push_section(
            &mut sections,
            &mut section_total,
            name,
            pe.image_base + u64::from(section.virtual_address),
            u64::from(section.pointer_to_raw_data),
            u64::from(section.virtual_size.max(section.size_of_raw_data)),
            data,
            section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
            section.characteristics & IMAGE_SCN_MEM_WRITE != 0,
        );
    }

    let mut imports = Vec::new();
    let mut export_items = Vec::new();
    let mut symbols = Vec::new();
    let mut import_total = 0usize;
    let mut export_total = 0usize;
    let mut symbol_total = 0usize;
    for import in &pe.imports {
        let name = if import.name.is_empty() {
            format!("ordinal_{}", import.ordinal)
        } else {
            import.name.to_string()
        };
        push_symbol(
            &mut imports,
            &mut import_total,
            MAX_IMPORTS,
            SymbolInfo {
                name,
                address: Some(pe.image_base + import.rva as u64),
                size: Some(import.size as u64),
                kind: "import".to_string(),
                binding: "external".to_string(),
                source: "pe_import".to_string(),
                library: Some(import.dll.to_string()),
            },
        );
    }
    for (index, export) in pe.exports.iter().enumerate() {
        let name = export
            .name
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("ordinal_export_{index}"));
        let info = SymbolInfo {
            name,
            address: Some(pe.image_base + export.rva as u64),
            size: Some(export.size as u64),
            kind: "export".to_string(),
            binding: "global".to_string(),
            source: "pe_export".to_string(),
            library: None,
        };
        push_symbol(
            &mut export_items,
            &mut export_total,
            MAX_EXPORTS,
            info.clone(),
        );
        push_symbol(&mut symbols, &mut symbol_total, MAX_SYMBOLS, info);
    }

    let mut warnings = Vec::new();
    let (nx, pie_aslr) = match &pe.header.optional_header {
        Some(optional) => {
            let characteristics = optional.windows_fields.dll_characteristics;
            let nx = if characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0 {
                Mitigation {
                    status: MitigationStatus::Enabled,
                    detail: "IMAGE_DLLCHARACTERISTICS_NX_COMPAT set".to_string(),
                }
            } else {
                Mitigation {
                    status: MitigationStatus::Disabled,
                    detail: "IMAGE_DLLCHARACTERISTICS_NX_COMPAT not set".to_string(),
                }
            };
            let pie_aslr = if characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0 {
                Mitigation {
                    status: MitigationStatus::Enabled,
                    detail: "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE set (ASLR)".to_string(),
                }
            } else {
                Mitigation {
                    status: MitigationStatus::Disabled,
                    detail: "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE not set".to_string(),
                }
            };
            (nx, pie_aslr)
        }
        None => {
            warnings.push("PE optional header missing; mitigation flags unknown".to_string());
            (
                Mitigation {
                    status: MitigationStatus::Unknown,
                    detail: "PE optional header missing".to_string(),
                },
                Mitigation {
                    status: MitigationStatus::Unknown,
                    detail: "PE optional header missing".to_string(),
                },
            )
        }
    };
    let mut all_names: Vec<SymbolInfo> = Vec::new();
    all_names.extend(imports.iter().cloned());
    all_names.extend(export_items.iter().cloned());
    let stack_canary = canary_status(
        &all_names,
        "no __security_cookie/__security_check_cookie symbol imported (not conclusive for static builds)",
    );

    let mut packing_indicators = Vec::new();
    let high_entropy_sections: Vec<String> = sections
        .iter()
        .filter(|section| section.packed_suspected)
        .map(|section| section.name.clone())
        .collect();
    for section in &sections {
        if section.packed_suspected {
            packing_indicators.push(format!(
                "section `{}` flagged by entropy/name heuristic ({:.2})",
                section.name, section.entropy
            ));
        }
    }
    if upx_marker_present(bytes) {
        packing_indicators.push("UPX! marker found in the first 4 KiB".to_string());
    }

    let entry_point = (pe.entry != 0).then_some(pe.image_base + u64::from(pe.entry));
    let image_base = Some(pe.image_base);
    let soname = pe.name.map(ToString::to_string);
    let needed_libraries: Vec<String> = pe.libraries.iter().map(|lib| (*lib).to_string()).collect();
    let limits = BinaryLimits {
        truncated_sections: section_total > sections.len(),
        truncated_imports: import_total > imports.len(),
        truncated_exports: export_total > export_items.len(),
        truncated_symbols: symbol_total > symbols.len(),
        ..BinaryLimits::default()
    };
    let provenance = ArtifactProvenance {
        limits: serde_json::to_value(&limits).ok(),
        ..ArtifactProvenance::default()
    };
    BinaryReport {
        schema_version: BINARY_SCHEMA_VERSION,
        target_kind: TargetKind::Native,
        sha256,
        size: bytes.len() as u64,
        magic,
        format: if pe.is_64 { "pe32+" } else { "pe32" }.to_string(),
        kind: if pe.is_lib { "dll" } else { "executable" }.to_string(),
        arch: pe_arch(pe.header.coff_header.machine),
        endianness: "little".to_string(),
        entry_point,
        image_base,
        interpreter: None,
        soname: soname.clone(),
        needed_libraries: needed_libraries.clone(),
        limits,
        sections,
        imports,
        exports: export_items,
        symbols,
        mitigations: Mitigations {
            nx,
            pie_aslr,
            relro: RelroMitigation {
                status: RelroStatus::NotApplicable,
                detail: "PE has no ELF RELRO concept".to_string(),
            },
            stack_canary,
        },
        packed_suspected: !packing_indicators.is_empty() || !high_entropy_sections.is_empty(),
        packing_indicators,
        high_entropy_sections,
        warnings,
        target_metadata: TargetMetadata::Native(NativeMetadata {
            interpreter: None,
            soname,
            needed_libraries,
            image_base,
            entry_point,
        }),
        provenance,
    }
}

fn mach_kind(filetype: u32) -> &'static str {
    match filetype {
        MH_OBJECT => "object",
        MH_EXECUTE => "executable",
        MH_DYLIB => "shared_library",
        MH_DYLINKER => "dynamic_linker",
        MH_BUNDLE => "bundle",
        MH_DYLIB_STUB => "dylib_stub",
        MH_DSYM => "dsym",
        MH_KEXT_BUNDLE => "kext_bundle",
        MH_PRELOAD => "preload",
        MH_CORE => "core",
        _ => "unknown",
    }
}

fn analyze_mach(
    bytes: &[u8],
    mach: &Mach<'_>,
    magic: MagicInfo,
    sha256: String,
) -> Result<BinaryReport, BinaryError> {
    match mach {
        Mach::Binary(macho) => {
            let format = if macho.is_64 { "macho64" } else { "macho32" };
            Ok(analyze_macho(bytes, macho, magic, sha256, format))
        }
        Mach::Fat(multi) => match multi.get(0) {
            Ok(SingleArch::MachO(macho)) => {
                Ok(analyze_macho(bytes, &macho, magic, sha256, "macho_fat"))
            }
            _ => Err(BinaryError::UnsupportedFormat {
                label: magic.label,
                hex: magic.hex,
                sha256,
            }),
        },
    }
}

fn analyze_macho(
    bytes: &[u8],
    macho: &MachO<'_>,
    magic: MagicInfo,
    sha256: String,
    format: &str,
) -> BinaryReport {
    let mut sections = Vec::new();
    let mut section_total = 0usize;
    for segment in &macho.segments {
        for item in segment {
            let Ok((section, data)) = item else {
                continue;
            };
            let name = section.name().unwrap_or("").to_string();
            let executable = segment.initprot & VM_PROT_EXECUTE != 0
                || section.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0;
            let writable = segment.initprot & VM_PROT_WRITE != 0;
            push_section(
                &mut sections,
                &mut section_total,
                name,
                section.addr,
                u64::from(section.offset),
                section.size,
                data,
                executable,
                writable,
            );
        }
    }

    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut symbols = Vec::new();
    let mut import_total = 0usize;
    let mut export_total = 0usize;
    let mut symbol_total = 0usize;
    let mut warnings = Vec::new();
    match macho.imports() {
        Ok(items) => {
            for item in items {
                push_symbol(
                    &mut imports,
                    &mut import_total,
                    MAX_IMPORTS,
                    SymbolInfo {
                        name: item.name.to_string(),
                        address: (item.address != 0).then_some(item.address),
                        size: (item.size != 0).then_some(item.size as u64),
                        kind: "import".to_string(),
                        binding: "external".to_string(),
                        source: "macho_import".to_string(),
                        library: Some(item.dylib.to_string()),
                    },
                );
            }
        }
        Err(error) => warnings.push(format!("Mach-O import trie parse failed: {error}")),
    }
    match macho.exports() {
        Ok(items) => {
            for item in items {
                let info = SymbolInfo {
                    name: item.name.clone(),
                    address: (item.offset != 0).then_some(item.offset),
                    size: (item.size != 0).then_some(item.size as u64),
                    kind: "export".to_string(),
                    binding: "global".to_string(),
                    source: "macho_export".to_string(),
                    library: None,
                };
                push_symbol(&mut exports, &mut export_total, MAX_EXPORTS, info.clone());
                push_symbol(&mut symbols, &mut symbol_total, MAX_SYMBOLS, info);
            }
        }
        Err(error) => warnings.push(format!("Mach-O export trie parse failed: {error}")),
    }
    for item in macho.symbols() {
        let Ok((name, nlist)) = item else {
            continue;
        };
        if name.is_empty() || nlist.is_stab() {
            continue;
        }
        let undefined = nlist.is_undefined();
        let binding = if nlist.is_weak() {
            "weak"
        } else if nlist.is_global() {
            "global"
        } else {
            "local"
        };
        let info = SymbolInfo {
            name: name.to_string(),
            address: (!undefined && nlist.n_value != 0).then_some(nlist.n_value),
            size: None,
            kind: if undefined {
                "import".to_string()
            } else {
                "symbol".to_string()
            },
            binding: binding.to_string(),
            source: "macho_symbol".to_string(),
            library: None,
        };
        if undefined {
            push_symbol(&mut imports, &mut import_total, MAX_IMPORTS, info);
        } else {
            push_symbol(&mut symbols, &mut symbol_total, MAX_SYMBOLS, info);
        }
    }

    let flags = macho.header.flags;
    let nx = if flags & MH_NO_HEAP_EXECUTION != 0 {
        Mitigation {
            status: MitigationStatus::Enabled,
            detail: "MH_NO_HEAP_EXECUTION set".to_string(),
        }
    } else {
        Mitigation {
            status: MitigationStatus::Unknown,
            detail: "MH_NO_HEAP_EXECUTION not set; NX policy depends on platform defaults and code signing".to_string(),
        }
    };
    let pie_aslr = if flags & MH_PIE != 0 {
        Mitigation {
            status: MitigationStatus::Enabled,
            detail: "MH_PIE set".to_string(),
        }
    } else if macho.header.filetype == MH_OBJECT {
        Mitigation {
            status: MitigationStatus::NotApplicable,
            detail: "relocatable object file".to_string(),
        }
    } else {
        Mitigation {
            status: MitigationStatus::Disabled,
            detail: "MH_PIE flag not set".to_string(),
        }
    };
    let mut all_names: Vec<SymbolInfo> = Vec::new();
    all_names.extend(imports.iter().cloned());
    all_names.extend(exports.iter().cloned());
    all_names.extend(symbols.iter().cloned());
    let stack_canary = canary_status(
        &all_names,
        "no stack canary symbol found in Mach-O symbol/import/export tables",
    );

    let mut packing_indicators = Vec::new();
    let high_entropy_sections: Vec<String> = sections
        .iter()
        .filter(|section| section.packed_suspected)
        .map(|section| section.name.clone())
        .collect();
    for section in &sections {
        if section.packed_suspected {
            packing_indicators.push(format!(
                "section `{}` flagged by entropy/name heuristic ({:.2})",
                section.name, section.entropy
            ));
        }
    }
    if upx_marker_present(bytes) {
        packing_indicators.push("UPX! marker found in the first 4 KiB".to_string());
    }

    let limits = BinaryLimits {
        truncated_sections: section_total > sections.len(),
        truncated_imports: import_total > imports.len(),
        truncated_exports: export_total > exports.len(),
        truncated_symbols: symbol_total > symbols.len(),
        ..BinaryLimits::default()
    };
    let provenance = ArtifactProvenance {
        limits: serde_json::to_value(&limits).ok(),
        ..ArtifactProvenance::default()
    };
    let entry_point = (macho.entry != 0).then_some(macho.entry);
    let soname = macho.name.map(ToString::to_string);
    let needed_libraries: Vec<String> = macho.libs.iter().map(|lib| (*lib).to_string()).collect();
    BinaryReport {
        schema_version: BINARY_SCHEMA_VERSION,
        target_kind: TargetKind::Native,
        sha256,
        size: bytes.len() as u64,
        magic,
        format: format.to_string(),
        kind: mach_kind(macho.header.filetype).to_string(),
        arch: mach_arch(macho.header.cputype, macho.header.cpusubtype),
        endianness: if macho.little_endian { "little" } else { "big" }.to_string(),
        entry_point,
        image_base: None,
        interpreter: None,
        soname: soname.clone(),
        needed_libraries: needed_libraries.clone(),
        sections,
        imports,
        exports,
        symbols,
        mitigations: Mitigations {
            nx,
            pie_aslr,
            relro: RelroMitigation {
                status: RelroStatus::NotApplicable,
                detail: "Mach-O has no ELF RELRO concept".to_string(),
            },
            stack_canary,
        },
        packed_suspected: !packing_indicators.is_empty() || !high_entropy_sections.is_empty(),
        packing_indicators,
        high_entropy_sections,
        limits,
        warnings,
        target_metadata: TargetMetadata::Native(NativeMetadata {
            interpreter: None,
            soname,
            needed_libraries,
            image_base: None,
            entry_point,
        }),
        provenance,
    }
}

/// Section listing view with pagination limits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionsView {
    /// Target SHA-256.
    pub sha256: String,
    /// Format.
    pub format: String,
    /// Architecture.
    pub arch: String,
    /// Total sections available before the view limit.
    pub total: usize,
    /// Returned sections.
    pub returned: usize,
    /// Whether the view limit truncated the list.
    pub truncated: bool,
    /// Number of sections flagged as packed/encrypted.
    pub high_entropy_count: usize,
    /// Section rows.
    pub sections: Vec<SectionInfo>,
}

/// Build a bounded section listing view.
#[must_use]
pub fn sections_view(report: &BinaryReport, limit: usize) -> SectionsView {
    let limit = limit.clamp(1, 2000);
    let total = report.sections.len();
    let sections: Vec<SectionInfo> = report.sections.iter().take(limit).cloned().collect();
    SectionsView {
        sha256: report.sha256.clone(),
        format: report.format.clone(),
        arch: report.arch.clone(),
        total,
        returned: sections.len(),
        truncated: total > sections.len(),
        high_entropy_count: report
            .sections
            .iter()
            .filter(|section| section.packed_suspected)
            .count(),
        sections,
    }
}

/// Totals for an imports/exports/symbols view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolTotals {
    /// Total imports.
    pub imports: usize,
    /// Total exports.
    pub exports: usize,
    /// Total symbols.
    pub symbols: usize,
}

/// Truncation flags for an imports/exports/symbols view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolTruncation {
    /// Imports truncated.
    pub imports: bool,
    /// Exports truncated.
    pub exports: bool,
    /// Symbols truncated.
    pub symbols: bool,
}

/// Bounded imports/exports/symbols listing view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportsExportsView {
    /// Target SHA-256.
    pub sha256: String,
    /// Format.
    pub format: String,
    /// Architecture.
    pub arch: String,
    /// Full counts.
    pub totals: SymbolTotals,
    /// Truncation flags.
    pub truncated: SymbolTruncation,
    /// Returned imports.
    pub imports: Vec<SymbolInfo>,
    /// Returned exports.
    pub exports: Vec<SymbolInfo>,
    /// Returned symbols.
    pub symbols: Vec<SymbolInfo>,
    /// Parsed symbols suitable for the ledger function inventory.
    pub functions: Vec<SymbolInfo>,
}

/// Build a bounded imports/exports/symbols view.
#[must_use]
pub fn imports_exports_view(report: &BinaryReport, limit: usize) -> ImportsExportsView {
    let limit = limit.clamp(1, 2000);
    let imports: Vec<SymbolInfo> = report.imports.iter().take(limit).cloned().collect();
    let exports: Vec<SymbolInfo> = report.exports.iter().take(limit).cloned().collect();
    let symbols: Vec<SymbolInfo> = report.symbols.iter().take(limit).cloned().collect();
    let mut functions: Vec<SymbolInfo> = report
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == "function")
        .take(limit)
        .cloned()
        .collect();
    for export in report
        .exports
        .iter()
        .filter(|symbol| symbol.address.is_some())
        .take(limit)
    {
        if !functions
            .iter()
            .any(|existing| existing.name == export.name && existing.address == export.address)
        {
            functions.push(export.clone());
        }
    }
    ImportsExportsView {
        sha256: report.sha256.clone(),
        format: report.format.clone(),
        arch: report.arch.clone(),
        totals: SymbolTotals {
            imports: report.imports.len(),
            exports: report.exports.len(),
            symbols: report.symbols.len(),
        },
        truncated: SymbolTruncation {
            imports: report.imports.len() > imports.len(),
            exports: report.exports.len() > exports.len(),
            symbols: report.symbols.len() > symbols.len(),
        },
        imports,
        exports,
        symbols,
        functions,
    }
}

#[cfg(test)]
fn minimal_pe_fixture() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x400];
    bytes[0..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    bytes[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    bytes[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    bytes[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());
    let optional = coff + 20;
    bytes[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    bytes[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[optional + 24..optional + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    bytes[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[optional + 68..optional + 70].copy_from_slice(&3u16.to_le_bytes());
    bytes[optional + 70..optional + 72].copy_from_slice(
        &(IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT).to_le_bytes(),
    );
    bytes[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
    let section = optional + 240;
    bytes[section..section + 5].copy_from_slice(b".text");
    bytes[section + 8..section + 12].copy_from_slice(&0x20u32.to_le_bytes());
    bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    bytes[0x200..0x204].copy_from_slice(&[0x90, 0x90, 0xc3, 0x90]);
    bytes
}

#[cfg(test)]
fn minimal_macho_fixture() -> Vec<u8> {
    let mut bytes = Vec::new();
    macro_rules! push {
        ($value:expr) => {
            bytes.extend_from_slice(&($value as u32).to_le_bytes());
        };
    }
    push!(0xfeed_facf);
    push!(0x0100_0007);
    push!(3);
    push!(MH_EXECUTE);
    push!(2);
    let cmdsize_segment: u32 = 72 + 80;
    let cmdsize_main: u32 = 24;
    push!(cmdsize_segment + cmdsize_main);
    push!(MH_PIE | MH_NO_HEAP_EXECUTION);
    push!(0);

    push!(0x19);
    push!(cmdsize_segment);
    let mut segname = [0u8; 16];
    segname[..6].copy_from_slice(b"__TEXT");
    bytes.extend_from_slice(&segname);
    bytes.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
    bytes.extend_from_slice(&0x1000u64.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&0x400u64.to_le_bytes());
    push!(7);
    push!(5);
    push!(1);
    push!(0);
    let mut sectname = [0u8; 16];
    sectname[..6].copy_from_slice(b"__text");
    bytes.extend_from_slice(&sectname);
    bytes.extend_from_slice(&segname);
    bytes.extend_from_slice(&0x1_0000_0400u64.to_le_bytes());
    bytes.extend_from_slice(&0x10u64.to_le_bytes());
    push!(0x400);
    push!(4);
    push!(0);
    push!(0);
    push!(0x8000_0400);
    push!(0);
    push!(0);
    push!(0);

    push!(0x8000_0028);
    push!(cmdsize_main);
    bytes.extend_from_slice(&0x400u64.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.resize(0x410, 0);
    bytes[0x400..0x404].copy_from_slice(&[0x90, 0x90, 0xc3, 0x90]);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_known_distributions() {
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[0u8; 128]), 0.0);
        let binary = [0u8, 1].repeat(64);
        assert!((entropy(&binary) - 1.0).abs() < 1e-9);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn magic_detection_covers_core_containers() {
        assert_eq!(detect_magic(b"\x7fELF\x02\x01\x01\x00").label, "ELF");
        assert_eq!(detect_magic(&minimal_pe_fixture()).label, "PE");
        assert_eq!(
            detect_magic(&minimal_macho_fixture()).label,
            "Mach-O 64-bit little-endian"
        );
        assert_eq!(detect_magic(b"PK\x03\x04rest").label, "ZIP archive");
        assert_eq!(detect_magic(b"hello").label, "unknown");
        assert_eq!(detect_magic(b"").label, "empty");
    }

    #[test]
    fn unsupported_and_too_large_fail_closed() {
        let error = analyze_bytes(b"hello world").expect_err("not a binary");
        assert_eq!(error.code(), "unsupported_format");
        assert!(error.to_string().contains("sha256"));
        let error = analyze_bytes_with_limit(&minimal_pe_fixture(), 16).expect_err("too large");
        assert_eq!(error.code(), "file_too_large");
        let error = analyze_bytes(b"not elf").expect_err("unsupported");
        assert!(error.details()["sha256"].as_str().is_some());
    }

    #[test]
    fn analyzes_minimal_pe_fixture() {
        let report = analyze_bytes(&minimal_pe_fixture()).expect("pe parses");
        assert_eq!(report.format, "pe32+");
        assert_eq!(report.arch, "x86_64");
        assert_eq!(report.endianness, "little");
        assert_eq!(report.kind, "executable");
        assert_eq!(report.mitigations.nx.status, MitigationStatus::Enabled);
        assert_eq!(
            report.mitigations.pie_aslr.status,
            MitigationStatus::Enabled
        );
        assert_eq!(report.mitigations.relro.status, RelroStatus::NotApplicable);
        assert!(!report.sections.is_empty());
        assert!(
            report
                .sections
                .iter()
                .any(|section| section.name == ".text")
        );
        assert!(report.entry_point.is_some());
    }

    #[test]
    fn analyzes_minimal_macho_fixture() {
        let report = analyze_bytes(&minimal_macho_fixture()).expect("macho parses");
        assert_eq!(report.format, "macho64");
        assert_eq!(report.arch, "x86_64");
        assert_eq!(report.endianness, "little");
        assert_eq!(report.kind, "executable");
        assert_eq!(
            report.mitigations.pie_aslr.status,
            MitigationStatus::Enabled
        );
        assert_eq!(report.mitigations.nx.status, MitigationStatus::Enabled);
        assert_eq!(report.mitigations.relro.status, RelroStatus::NotApplicable);
        assert!(
            report
                .sections
                .iter()
                .any(|section| section.name == "__text")
        );
        assert_eq!(report.entry_point, Some(0x1_0000_0400));
    }

    #[test]
    fn analyzes_current_test_binary_in_host_format() {
        // The test program is ELF on Linux, PE on Windows and Mach-O on macOS;
        // each branch asserts what the analyzer must report for that format.
        let path = std::env::current_exe().expect("current exe");
        let report = analyze_file(&path).expect("test binary is a native executable");
        assert!(report.sha256.len() == 64);
        assert!(!report.sections.is_empty());
        if cfg!(windows) {
            assert_eq!(report.format, "pe32+");
            assert_eq!(report.kind, "executable");
            assert_eq!(report.endianness, "little");
            assert!(report.entry_point.is_some());
            assert_eq!(report.mitigations.nx.status, MitigationStatus::Enabled);
            assert_eq!(
                report.mitigations.pie_aslr.status,
                MitigationStatus::Enabled,
                "Rust links PE executables with NX_COMPAT and DYNAMIC_BASE"
            );
            assert_eq!(report.mitigations.relro.status, RelroStatus::NotApplicable);
            assert!(
                !report.imports.is_empty(),
                "PE test binary imports system DLLs"
            );
            assert!(
                report
                    .sections
                    .iter()
                    .any(|section| section.name == ".text" && section.executable)
            );
        } else if cfg!(target_os = "macos") {
            assert_eq!(report.format, "macho64");
            assert_eq!(report.kind, "executable");
            assert_eq!(
                report.mitigations.pie_aslr.status,
                MitigationStatus::Enabled,
                "Rust links Mach-O executables position independent (MH_PIE)"
            );
            assert_eq!(report.mitigations.relro.status, RelroStatus::NotApplicable);
            assert!(
                !report.imports.is_empty(),
                "Mach-O test binary imports system dylibs"
            );
            assert!(
                report
                    .sections
                    .iter()
                    .any(|section| section.name == "__text" && section.executable)
            );
        } else {
            assert!(report.format.starts_with("elf"));
            assert!(report.mitigations.nx.status != MitigationStatus::Unknown);
            assert!(report.mitigations.relro.status != RelroStatus::Unknown);
            assert!(!report.imports.is_empty(), "dynamically linked ELF imports");
            assert!(
                report
                    .sections
                    .iter()
                    .any(|section| section.name == ".text" && section.executable)
            );
        }
        let view = sections_view(&report, 3);
        assert_eq!(view.sections.len().min(3), view.returned);
        assert_eq!(view.total, report.sections.len());
        let imports = imports_exports_view(&report, 4);
        assert!(imports.totals.imports > 0);
        assert!(imports.imports.len() <= 4);
    }

    #[test]
    fn upx_marker_scan_is_bounded_to_the_header_prefix() {
        assert!(upx_marker_present(b"UPX!packed-header"));
        let mut early = vec![0u8; 64];
        early[10..14].copy_from_slice(b"UPX!");
        assert!(upx_marker_present(&early));
        let mut late = vec![0u8; 8192];
        late[UPX_MARKER_SCAN_BYTES..UPX_MARKER_SCAN_BYTES + 4].copy_from_slice(b"UPX!");
        assert!(!upx_marker_present(&late));
    }

    #[test]
    fn packer_heuristics_flag_high_entropy_and_names() {
        assert!(section_packed("UPX1", 10, 0.0));
        let mut data = Vec::new();
        for index in 0..4096u32 {
            data.push((index.wrapping_mul(37).wrapping_add(index >> 3) & 0xff) as u8);
        }
        let high = entropy(&data);
        assert!(high > HIGH_ENTROPY_THRESHOLD);
        assert!(section_packed(".payload", 4096, high));
        assert!(!section_packed(".text", 512, high));
        assert!(!section_packed(".text", 4096, 5.0));
    }

    #[test]
    fn target_kind_serde_roundtrips_all_variants() {
        let kinds = [
            TargetKind::Native,
            TargetKind::WebBundle,
            TargetKind::Wasm,
            TargetKind::Android,
            TargetKind::Ios,
            TargetKind::Unknown,
        ];
        for kind in kinds {
            let encoded = serde_json::to_string(&kind).expect("serialize target kind");
            assert_eq!(encoded, format!("\"{}\"", kind.as_str()));
            let decoded: TargetKind = serde_json::from_str(&encoded).expect("deserialize kind");
            assert_eq!(decoded, kind);
            assert_eq!(TargetKind::parse(kind.as_str()).expect("parse kind"), kind);
        }
        assert_eq!(
            TargetKind::parse("WEB").expect("alias"),
            TargetKind::WebBundle
        );
        assert_eq!(
            TargetKind::parse("apk").expect("alias"),
            TargetKind::Android
        );
        assert_eq!(TargetKind::parse("ipa").expect("alias"), TargetKind::Ios);
        assert!(TargetKind::parse("firmware").is_err());
        assert_eq!(TargetKind::default(), TargetKind::Native);
    }

    #[test]
    fn target_metadata_serde_roundtrips_all_variants() {
        let metadata = [
            TargetMetadata::Native(NativeMetadata {
                interpreter: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
                soname: Some("libfreverse.so".to_string()),
                needed_libraries: vec!["libc.so.6".to_string()],
                image_base: Some(0x400000),
                entry_point: Some(0x401000),
            }),
            TargetMetadata::WebBundle(WebBundleMetadata {
                bundle_kind: Some("spa".to_string()),
                entrypoints: vec!["index.js".to_string()],
                routes: vec!["/".to_string()],
                source_maps: vec!["index.js.map".to_string()],
            }),
            TargetMetadata::Wasm(WasmMetadata {
                imported_modules: vec!["env".to_string()],
                export_names: vec!["main".to_string()],
                features: vec!["bulk-memory".to_string()],
            }),
            TargetMetadata::Android(AndroidMetadata {
                package: Some("dev.freverse.app".to_string()),
                components: vec!["activity:Main".to_string()],
                permissions: vec!["INTERNET".to_string()],
                signing: vec!["v2".to_string()],
            }),
            TargetMetadata::Ios(IosMetadata {
                bundle_id: Some("dev.freverse.ios".to_string()),
                entitlements: vec!["get-task-allow".to_string()],
                url_schemes: vec!["freverse".to_string()],
                signing: vec!["codesign".to_string()],
            }),
            TargetMetadata::Unknown(UnknownMetadata {
                reason: Some("unsupported container".to_string()),
            }),
        ];
        for entry in metadata {
            let value = serde_json::to_value(&entry).expect("serialize metadata");
            assert_eq!(value["target_kind"], entry.kind().as_str());
            let decoded: TargetMetadata = serde_json::from_value(value).expect("deserialize");
            assert_eq!(decoded, entry);
            assert_eq!(decoded.kind(), entry.kind());
        }
    }

    #[test]
    fn normalized_report_fields_default_for_v1_json() {
        let report = analyze_bytes(&minimal_pe_fixture()).expect("pe parses");
        assert_eq!(report.schema_version, BINARY_SCHEMA_VERSION);
        assert_eq!(report.schema_version, 2);
        assert_eq!(report.target_kind, TargetKind::Native);
        assert_eq!(report.target_metadata.kind(), TargetKind::Native);
        assert_eq!(report.provenance.tool, "freverse");
        assert_eq!(report.provenance.adapter, "freverse-core");
        assert!(!report.provenance.version.is_empty());
        assert!(report.provenance.limits.is_some());

        let mut legacy = serde_json::to_value(&report).expect("serialize report");
        let object = legacy.as_object_mut().expect("object");
        object.insert("schema_version".to_string(), serde_json::json!(1));
        object.remove("target_kind");
        object.remove("target_metadata");
        object.remove("provenance");
        let decoded: BinaryReport = serde_json::from_value(legacy).expect("legacy v1 report");
        assert_eq!(decoded.schema_version, 1);
        assert_eq!(decoded.target_kind, TargetKind::Native);
        assert_eq!(decoded.target_metadata, TargetMetadata::default());
        assert_eq!(decoded.provenance, ArtifactProvenance::default());
        assert_eq!(decoded.sha256, report.sha256);
    }
}
