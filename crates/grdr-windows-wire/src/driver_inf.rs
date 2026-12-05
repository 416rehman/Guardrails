// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Renders the driver install file from `grdr_driver.inf.in` with brand-manifest values.

use core::fmt;

use crate::driver_wire::{DriverWireError, validate_driver_altitude_str};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfTemplateParams<'a> {
    pub manufacturer_name: &'a str,
    pub service_name: &'a str,
    pub service_description: &'a str,
    pub default_instance: &'a str,
    pub instance_altitude: &'a str,
    pub disk_name: &'a str,
    pub driver_binary: &'a str,
    pub catalog_file: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfRenderError {
    InvalidParam,
    UnresolvedPlaceholder,
}

impl fmt::Display for InfRenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParam => f.write_str("invalid INF template parameter"),
            Self::UnresolvedPlaceholder => f.write_str("unresolved placeholder in rendered INF"),
        }
    }
}

impl std::error::Error for InfRenderError {}

pub fn render_driver_inf(
    template: &str,
    params: &InfTemplateParams<'_>,
) -> Result<String, InfRenderError> {
    validate_driver_altitude_str(params.instance_altitude)
        .map_err(|_: DriverWireError| InfRenderError::InvalidParam)?;
    for field in [
        params.manufacturer_name,
        params.service_name,
        params.service_description,
        params.default_instance,
        params.instance_altitude,
        params.disk_name,
        params.driver_binary,
        params.catalog_file,
    ] {
        if field.trim().is_empty()
            || field
                .chars()
                .any(|c| c.is_control() || c == '"' || c == '@' || c == '%')
        {
            return Err(InfRenderError::InvalidParam);
        }
    }
    let rendered = template
        .replace("@MANUFACTURER_NAME@", params.manufacturer_name)
        .replace("@SERVICE_NAME@", params.service_name)
        .replace("@SERVICE_DESCRIPTION@", params.service_description)
        .replace("@DEFAULT_INSTANCE@", params.default_instance)
        .replace("@INSTANCE_ALTITUDE@", params.instance_altitude)
        .replace("@DISK_NAME@", params.disk_name)
        .replace("@DRIVER_BINARY@", params.driver_binary)
        .replace("@CATALOG_FILE@", params.catalog_file);
    if rendered.contains('@') {
        return Err(InfRenderError::UnresolvedPlaceholder);
    }
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inf_renderer_validates_altitude_and_rejects_unresolved_placeholders() {
        let tmpl = "Manufacturer=@MANUFACTURER_NAME@\nService=@SERVICE_NAME@\nDesc=@SERVICE_DESCRIPTION@\nInst=@DEFAULT_INSTANCE@\nAlt=@INSTANCE_ALTITUDE@\nDisk=@DISK_NAME@\nBin=@DRIVER_BINARY@\nCat=@CATALOG_FILE@\n";
        let ok = render_driver_inf(
            tmpl,
            &InfTemplateParams {
                manufacturer_name: "Loonaro",
                service_name: "grdr-driver",
                service_description: "Guardrails ADR Optional Kernel Filter Driver",
                default_instance: "grdrInstance",
                instance_altitude: "370500",
                disk_name: "Guardrails ADR Driver Disk",
                driver_binary: "grdr_driver.sys",
                catalog_file: "grdr_driver.cat",
            },
        )
        .expect("render inf");
        assert!(ok.contains("Alt=370500"));
        assert!(!ok.contains('@'));

        let bad_alt = render_driver_inf(
            tmpl,
            &InfTemplateParams {
                manufacturer_name: "Loonaro",
                service_name: "grdr-driver",
                service_description: "Desc",
                default_instance: "Inst",
                instance_altitude: "325900",
                disk_name: "Disk",
                driver_binary: "grdr_driver.sys",
                catalog_file: "grdr_driver.cat",
            },
        );
        assert_eq!(bad_alt, Err(InfRenderError::InvalidParam));
    }
}
