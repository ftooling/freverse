// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Static-first safety boundary for `freverse` M0.
//!
//! M0 never executes, attaches to, debugs or emulates an analyzed artifact.
//! Dynamic analysis is compiled behind an explicit capability that is
//! disabled in this release, so every request fails closed with a stable
//! error code instead of silently falling back to host execution.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Whether dynamic execution is enabled in this build.
pub const DYNAMIC_EXECUTION_ENABLED: bool = false;

/// Static-first policy text surfaced by `reverse_doctor` and reports.
pub const STATIC_ONLY_POLICY: &str = "M0 is static-only: artifacts are parsed as bytes and never executed; debugger attach, emulation and dynamic tracing are disabled and fail closed.";

/// Machine-readable status of the dynamic execution boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicStatus {
    /// Always `false` in M0.
    pub enabled: bool,
    /// `"disabled"` in M0.
    pub status: String,
    /// Human-readable policy.
    pub policy: String,
}

/// Error returned when a caller asks for dynamic analysis in M0.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SafetyError {
    /// Dynamic execution is disabled in this build.
    #[error(
        "dynamic analysis is disabled in M0 (static-only policy): refused operation `{operation}`"
    )]
    DynamicDisabled {
        /// Operation the caller requested.
        operation: String,
    },
}

impl SafetyError {
    /// Stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::DynamicDisabled { .. } => "dynamic_disabled",
        }
    }
}

/// Current dynamic execution boundary status.
#[must_use]
pub fn dynamic_execution_status() -> DynamicStatus {
    DynamicStatus {
        enabled: DYNAMIC_EXECUTION_ENABLED,
        status: "disabled".to_string(),
        policy: STATIC_ONLY_POLICY.to_string(),
    }
}

/// Request dynamic analysis of an artifact.
///
/// # Errors
///
/// Always returns [`SafetyError::DynamicDisabled`] in M0. There is no host
/// execution fallback and no sandbox runner yet; dynamic execution lands in a
/// later milestone behind an operator capability.
pub fn request_dynamic_analysis(operation: &str) -> Result<(), SafetyError> {
    Err(SafetyError::DynamicDisabled {
        operation: operation.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_execution_is_disabled_and_fails_closed() {
        let status = dynamic_execution_status();
        assert!(!status.enabled);
        assert_eq!(status.status, "disabled");
        assert!(status.policy.contains("static-only"));
        let error = request_dynamic_analysis("ptrace-attach").expect_err("must fail closed");
        assert_eq!(error.code(), "dynamic_disabled");
        assert!(error.to_string().contains("ptrace-attach"));
    }
}
