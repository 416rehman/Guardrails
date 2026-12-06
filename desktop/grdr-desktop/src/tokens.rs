// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Spacing, radii, icon sizes and control heights, read once from `contracts/interface/tokens.json`
//! so a designer changes a size in that file and no screen.

use std::sync::LazyLock;

use serde_json::Value;

const TOKENS_JSON: &str = include_str!("../../../contracts/interface/tokens.json");

static DOC: LazyLock<Option<Value>> = LazyLock::new(|| serde_json::from_str(TOKENS_JSON).ok());

fn meta_scale(name: &str, index: usize) -> f32 {
    DOC.as_ref()
        .and_then(|doc| doc.get("meta"))
        .and_then(|meta| meta.get(name))
        .and_then(Value::as_array)
        .and_then(|steps| steps.get(index))
        .and_then(Value::as_f64)
        .map_or(0.0, |px| px as f32)
}

fn radius_px(name: &str) -> f32 {
    DOC.as_ref()
        .and_then(|doc| doc.get("radius"))
        .and_then(|radii| radii.get(name))
        .and_then(Value::as_str)
        .and_then(|raw| raw.trim_end_matches("px").parse::<f32>().ok())
        .unwrap_or_default()
}

/// Spacing steps (`meta.spacingScale`).
pub mod space {
    use super::meta_scale;

    const SCALE: &str = "spacingScale";

    #[must_use]
    pub fn xs() -> f32 {
        meta_scale(SCALE, 0)
    }

    #[must_use]
    pub fn sm() -> f32 {
        meta_scale(SCALE, 1)
    }

    #[must_use]
    pub fn md() -> f32 {
        meta_scale(SCALE, 2)
    }

    #[must_use]
    pub fn lg() -> f32 {
        meta_scale(SCALE, 3)
    }
}

/// Corner radii (`radius`).
pub mod radius {
    use super::radius_px;

    #[must_use]
    pub fn sm() -> f32 {
        radius_px("sm")
    }

    #[must_use]
    pub fn md() -> f32 {
        radius_px("md")
    }

    #[must_use]
    pub fn lg() -> f32 {
        radius_px("lg")
    }

    /// Fully rounded ends; the renderer clamps it to half the shorter side.
    #[must_use]
    pub fn pill() -> f32 {
        radius_px("pill")
    }
}

/// Icon sizes (`meta.iconScale`).
pub mod icon_size {
    use super::meta_scale;

    const SCALE: &str = "iconScale";

    #[must_use]
    pub fn sm() -> f32 {
        meta_scale(SCALE, 0)
    }

    #[must_use]
    pub fn md() -> f32 {
        meta_scale(SCALE, 1)
    }

    #[must_use]
    pub fn lg() -> f32 {
        meta_scale(SCALE, 2)
    }
}

/// Heights of controls and tiles (`meta.controlScale`).
pub mod control {
    use super::meta_scale;

    const SCALE: &str = "controlScale";

    /// A count badge.
    #[must_use]
    pub fn badge() -> f32 {
        meta_scale(SCALE, 0)
    }

    /// A status chip.
    #[must_use]
    pub fn chip() -> f32 {
        meta_scale(SCALE, 1)
    }

    /// A square icon well.
    #[must_use]
    pub fn tile() -> f32 {
        meta_scale(SCALE, 2)
    }

    /// A button.
    #[must_use]
    pub fn button() -> f32 {
        meta_scale(SCALE, 3)
    }

    /// A navigation row.
    #[must_use]
    pub fn nav_row() -> f32 {
        meta_scale(SCALE, 4)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scales_come_from_the_token_file() {
        assert_eq!(space::md(), 16.0);
        assert_eq!(radius::md(), 8.0);
        assert_eq!(radius::lg(), 12.0);
        assert_eq!(icon_size::lg(), 16.0);
        assert_eq!(control::button(), 36.0);
    }

    #[test]
    fn every_step_is_present() {
        for px in [
            space::xs(),
            radius::sm(),
            radius::pill(),
            icon_size::sm(),
            control::badge(),
            control::nav_row(),
        ] {
            assert!(px > 0.0);
        }
    }
}
