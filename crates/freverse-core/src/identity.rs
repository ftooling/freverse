// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Vertical identity metadata shared by the plugin pack and the MCP server.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Declarative identity of one vertical pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreverseIdentity {
    /// Lowercase slug (`[a-z][a-z0-9-]*`) used for crate, binary and panel ids.
    pub slug: String,
    /// Human readable product name, for example `fsecurity`.
    pub display_name: String,
    /// Playful wordmark, for example `f*cksecurity`.
    pub playful_name: String,
    /// Primary accent colour as `#RRGGBB`.
    pub accent_hex: String,
    /// Accent ink on Obsidian Dark surfaces as `#RRGGBB`.
    pub accent_ink_dark: String,
    /// Accent ink on Bone Light surfaces as `#RRGGBB`.
    pub accent_ink_light: String,
}

/// Validation failures for [`FreverseIdentity`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdentityError {
    /// The slug is empty, too long, or contains unsupported characters.
    #[error("invalid vertical slug `{0}`")]
    InvalidSlug(String),
    /// The playful name does not follow the `f*ck<tail>` contract.
    #[error("invalid playful name `{0}` (expected `f*ck<tail>`)")]
    InvalidPlayfulName(String),
    /// A colour value is not a `#RRGGBB` triplet.
    #[error("invalid colour `{0}` (expected #RRGGBB)")]
    InvalidColour(String),
}

/// Whether `value` is `#` followed by exactly six ASCII hex digits.
#[must_use]
pub fn is_hex_colour(value: &str) -> bool {
    value.len() == 7
        && value.starts_with('#')
        && value[1..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl FreverseIdentity {
    /// Validate slugs, wordmark rules and colour tokens.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError`] for the first invalid field.
    pub fn validate(&self) -> Result<(), IdentityError> {
        let slug_ok = (2..=32).contains(&self.slug.len())
            && self
                .slug
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_lowercase)
            && self
                .slug
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !slug_ok {
            return Err(IdentityError::InvalidSlug(self.slug.clone()));
        }
        let tail = self.playful_name.strip_prefix("f*ck").unwrap_or_default();
        if tail.is_empty()
            || tail.starts_with('c')
            || !tail
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(IdentityError::InvalidPlayfulName(self.playful_name.clone()));
        }
        for colour in [
            &self.accent_hex,
            &self.accent_ink_dark,
            &self.accent_ink_light,
        ] {
            if !is_hex_colour(colour) {
                return Err(IdentityError::InvalidColour(colour.clone()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> FreverseIdentity {
        FreverseIdentity {
            slug: "acme".to_string(),
            display_name: "acme".to_string(),
            playful_name: "f*ckacme".to_string(),
            accent_hex: "#84CC16".to_string(),
            accent_ink_dark: "#A3E635".to_string(),
            accent_ink_light: "#4D7C0F".to_string(),
        }
    }

    #[test]
    fn accepts_a_valid_identity() {
        assert_eq!(valid().validate(), Ok(()));
    }

    #[test]
    fn rejects_bad_slug_playful_and_colour() {
        let mut identity = valid();
        identity.slug = "Acme".to_string();
        assert!(matches!(
            identity.validate(),
            Err(IdentityError::InvalidSlug(_))
        ));

        let mut identity = valid();
        identity.playful_name = "f*ckcacme".to_string();
        assert!(matches!(
            identity.validate(),
            Err(IdentityError::InvalidPlayfulName(_))
        ));

        let mut identity = valid();
        identity.accent_hex = "84CC16".to_string();
        assert!(matches!(
            identity.validate(),
            Err(IdentityError::InvalidColour(_))
        ));
    }
}
