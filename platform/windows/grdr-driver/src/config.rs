// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Brand and limit constants generated at build time from `contracts/interface/brand/brand.toml`
//! and `contracts/limits.toml`.

include!(concat!(env!("OUT_DIR"), "/brand_limits.rs"));

#[cfg(test)]
mod tests {
    use grdr_windows_wire::driver_wire::validate_driver_altitude_str;

    use super::*;

    #[test]
    fn generated_port_name_and_inf_carry_the_brand_values() {
        let port: Vec<u16> = PORT_NAME
            .encode_utf16()
            .chain(core::iter::once(0))
            .collect();
        assert_eq!(PORT_NAME_UTF16, port.as_slice());
        assert!(PORT_NAME.ends_with("DriverPort"));
        assert_eq!(
            validate_driver_altitude_str(DRIVER_ALTITUDE_STR),
            Ok(DRIVER_ALTITUDE)
        );
        assert!(!RENDERED_INF.contains('@'));
        assert!(RENDERED_INF.contains(DRIVER_ALTITUDE_STR));
        assert!(RENDERED_INF.contains(SERVICE_NAME));
        assert!(RENDERED_INF.contains("FSFilter Activity Monitor"));
        assert!(FLOOR_SEED_PATTERNS.iter().any(|seed| seed.contains(".ssh")));
    }
}
