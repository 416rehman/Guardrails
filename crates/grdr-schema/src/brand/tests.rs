// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::load::EMBEDDED_RAW;
use super::*;

/// The built-in manifest with every Class B and C name and the domain replaced, the way a
/// partner rebuild replaces them (design/36 rename oracle).
fn rebranded() -> String {
    let brand = embedded().expect("embedded manifest");
    EMBEDDED_RAW
        .replace(&brand.identity.product_name, "Acme Sentinel")
        .replace(&brand.identity.short_name, "Sentinel")
        .replace(&brand.identity.publisher, "Acme")
        .replace(&brand.identity.domain, "sentinel.acme.example")
}

fn with_line(raw: &str, from: &str, to: &str) -> String {
    assert!(
        raw.contains(from),
        "fixture line `{from}` is not in the manifest"
    );
    raw.replacen(from, to, 1)
}

#[test]
fn embedded_manifest_loads_with_every_table() {
    let brand = embedded().expect("embedded manifest");
    assert_eq!(brand.schema, BRAND_SCHEMA);
    assert!(is_valid_brand_namespace(&brand.identity.namespace));
    assert!(is_valid_brand_domain(&brand.identity.domain));
    assert!(brand.hosts.docs.on_domain);
    assert_eq!(
        schema_base_uri(),
        format!("https://{}/schemas/v1", brand.identity.domain)
    );
}

#[test]
fn a_rebranded_manifest_changes_every_name_and_keeps_the_namespace() {
    let brand = embedded().expect("embedded manifest");
    let rebuilt = BrandManifest::parse(&rebranded()).expect("rebranded manifest");
    assert_eq!(rebuilt.identity.product_name, "Acme Sentinel");
    assert_eq!(rebuilt.identity.short_name, "Sentinel");
    assert_eq!(rebuilt.display.vendor, "Acme");
    assert_eq!(rebuilt.hosts.docs.value, "docs.sentinel.acme.example");
    assert_eq!(
        rebuilt.addresses.security.value,
        "security@sentinel.acme.example"
    );
    assert_eq!(rebuilt.identity.namespace, brand.identity.namespace);
    assert_eq!(rebuilt.windows_scm_services(), brand.windows_scm_services());
    assert_eq!(rebuilt.data_dirs().namespace, brand.identity.namespace);
    assert_eq!(
        rebuilt.windows_product_registry_subkey().as_deref(),
        Some("SOFTWARE\\AcmeSentinel")
    );
    assert_eq!(
        rebuilt.windows_policy_registry_subkey().as_deref(),
        Some("SOFTWARE\\Policies\\AcmeSentinel")
    );
    let uninstall_toml = brand
        .render_template(include_str!(
            "../../../../deploy/packaging/uninstall.toml.in"
        ))
        .expect("render uninstall template");
    let subkey = brand
        .windows_product_registry_subkey()
        .expect("embedded windows product registry subkey");
    assert!(
        uninstall_toml.contains(&format!("HKLM\\{subkey}")),
        "uninstall manifest missing HKLM\\{subkey}"
    );
    let rebuilt_uninstall = rebuilt
        .render_template(include_str!(
            "../../../../deploy/packaging/uninstall.toml.in"
        ))
        .expect("render rebranded uninstall template");
    let _: toml::Value = toml::from_str(&rebuilt_uninstall).expect("valid rendered uninstall.toml");
    assert!(rebuilt_uninstall.contains("HKLM\\SOFTWARE\\AcmeSentinel"));
    for line in rebuilt_uninstall.lines() {
        if !line.contains("SPDX-FileCopyrightText:") {
            assert!(!line.contains("Guardrails"), "leaked brand: {line}");
        }
    }
}

#[test]
fn a_rebrand_cannot_change_the_wire_namespace() {
    let brand = embedded().expect("embedded manifest");
    let raw = with_line(
        &rebranded(),
        &format!("namespace = \"{}\"", brand.identity.namespace),
        "namespace = \"acme\"",
    );
    assert_eq!(
        BrandManifest::parse(&raw),
        Err(BrandError::NamespaceChanged {
            found: "acme".to_owned(),
            expected: brand.identity.namespace.clone(),
        })
    );
}

#[test]
fn a_missing_or_unknown_key_is_refused_with_its_name() {
    let missing = with_line(EMBEDDED_RAW, "tagline = ", "removed_tagline = ");
    let err = BrandManifest::parse(&missing).expect_err("unknown and missing keys");
    assert!(
        matches!(&err, BrandError::Malformed { detail } if detail.contains("removed_tagline")),
        "{err}"
    );
    assert!(err.to_string().starts_with("GRDR-BRAND-0001"));
}

#[test]
fn a_wrong_schema_id_is_refused() {
    let raw = with_line(EMBEDDED_RAW, BRAND_SCHEMA, "grdr.brand.v9");
    assert!(matches!(
        BrandManifest::parse(&raw),
        Err(BrandError::Schema { found, .. }) if found == "grdr.brand.v9"
    ));
}

#[test]
fn an_empty_value_is_refused_with_its_key() {
    let brand = embedded().expect("embedded manifest");
    let raw = with_line(
        EMBEDDED_RAW,
        &format!("vendor = \"{}\"", brand.display.vendor),
        "vendor = \" \"",
    );
    assert_eq!(
        BrandManifest::parse(&raw),
        Err(BrandError::Empty {
            key: "display.vendor".to_owned()
        })
    );
}

#[test]
fn an_invalid_namespace_or_domain_is_refused() {
    let brand = embedded().expect("embedded manifest");
    let bad_ns = with_line(
        EMBEDDED_RAW,
        &format!("namespace = \"{}\"", brand.identity.namespace),
        "namespace = \"Bad-NS\"",
    );
    assert!(matches!(
        BrandManifest::parse_source(&bad_ns),
        Err(BrandError::Namespace { .. })
    ));
    let bad_domain = EMBEDDED_RAW.replace(&brand.identity.domain, "Bad_Domain");
    assert!(matches!(
        BrandManifest::parse(&bad_domain),
        Err(BrandError::Domain { .. })
    ));
    let bad_dir = with_line(
        EMBEDDED_RAW,
        &format!(
            "linux_runtime_dir = \"{}\"",
            brand.os_identity.linux_runtime_dir
        ),
        "linux_runtime_dir = \"../etc\"",
    );
    assert!(matches!(
        BrandManifest::parse(&bad_dir),
        Err(BrandError::UnsafePathSegment { .. })
    ));
}

#[test]
fn a_domain_bound_value_off_the_domain_is_refused() {
    let brand = embedded().expect("embedded manifest");
    let raw = with_line(
        EMBEDDED_RAW,
        &format!("\"{}\", on_domain = true", brand.hosts.docs.value),
        "\"docs.elsewhere.example\", on_domain = true",
    );
    assert_eq!(
        BrandManifest::parse(&raw),
        Err(BrandError::OffDomain {
            key: "hosts.docs".to_owned(),
            value: "docs.elsewhere.example".to_owned(),
            domain: brand.identity.domain.clone(),
        })
    );
}

#[test]
fn text_that_is_not_toml_is_refused() {
    assert!(matches!(
        BrandManifest::parse("[identity\nnamespace ="),
        Err(BrandError::Malformed { .. })
    ));
}

/// The services a client trusts as the pipe host are exactly the ones the installer creates.
#[test]
fn trusted_windows_services_are_the_installer_services() {
    let brand = embedded().expect("embedded manifest");
    let wxs = include_str!("../../../../deploy/packaging/wix/Package.wxs");
    let mut installed: Vec<String> = wxs
        .split("<ServiceInstall")
        .skip(1)
        .filter_map(|element| {
            let end = element.find("</ServiceInstall>")?;
            let name = element
                .get(..end)?
                .split_whitespace()
                .find_map(|attr| attr.strip_prefix("Name=\"")?.split('"').next())?;
            Some(match name {
                "$(var.DaemonServiceName)" => brand.os_identity.windows_daemon_service.clone(),
                other => other.to_owned(),
            })
        })
        .collect();
    installed.sort();
    let mut trusted = brand.windows_scm_services();
    trusted.sort();
    assert_eq!(trusted, installed);
    assert_eq!(
        windows_service_names().as_ref(),
        Ok(&brand.windows_scm_services())
    );
}

#[test]
fn literals_hold_names_and_the_domain_but_not_wire_or_machine_values() {
    let brand = BrandManifest::parse(&rebranded()).expect("rebranded manifest");
    let literals = brand.literals().expect("literals");
    let has = |value: &str| literals.iter().any(|lit| lit.value == value);
    assert!(has("Acme Sentinel"));
    assert!(has("Sentinel"));
    assert!(has("sentinel.acme.example"));
    assert!(has("example.acme.sentinel"));
    assert!(has("docs.sentinel.acme.example"));
    let built_in = embedded().expect("embedded manifest");
    let label = &built_in.os_identity.macos_daemon_label;
    assert!(
        built_in
            .literals()
            .expect("literals")
            .iter()
            .any(|lit| &lit.value == label)
    );
    assert!(!has(&brand.identity.namespace));
    assert!(!has(&brand.os_identity.windows_daemon_service));
    assert!(!has(&brand.os_identity.windows_driver_altitude));
    assert!(!has(&brand.legal.licence));
    assert!(!has(&brand.assets.logo_light));
    assert!(!has(&brand.tokens.accent));
    let keys: Vec<&str> = literals.iter().map(|lit| lit.key.as_str()).collect();
    assert!(keys.contains(&"hosts.docs"), "{keys:?}");
    assert!(
        literals
            .windows(2)
            .all(|pair| pair[0].value.len() >= pair[1].value.len())
    );
}

#[test]
fn validate_rejects_unsafe_os_identity_contact_url_and_control_chars() {
    let brand = embedded().expect("embedded manifest");
    for bad_dir in [
        "../etc",
        ".hidden",
        "-dash",
        "trail.",
        "CON",
        "nul.txt",
        "COM1",
        "lpt9.dat",
        &"a".repeat(65),
    ] {
        let raw = with_line(
            EMBEDDED_RAW,
            &format!(
                "linux_runtime_dir = \"{}\"",
                brand.os_identity.linux_runtime_dir
            ),
            &format!("linux_runtime_dir = \"{bad_dir}\""),
        );
        assert!(
            matches!(
                BrandManifest::parse(&raw),
                Err(BrandError::UnsafePathSegment { .. })
            ),
            "linux_runtime_dir={bad_dir}"
        );
    }
    let bad_win_dir = with_line(
        EMBEDDED_RAW,
        &format!(
            "windows_data_dir = \"{}\"",
            brand.os_identity.windows_data_dir
        ),
        "windows_data_dir = \"AUX\"",
    );
    assert!(matches!(
        BrandManifest::parse(&bad_win_dir),
        Err(BrandError::UnsafePathSegment { .. })
    ));
    let bad_prog_dir = with_line(
        EMBEDDED_RAW,
        &format!(
            "windows_program_dir = \"{}\"",
            brand.os_identity.windows_program_dir
        ),
        "windows_program_dir = \"Acme/Evil\"",
    );
    assert!(matches!(
        BrandManifest::parse(&bad_prog_dir),
        Err(BrandError::UnsafePathSegment { .. })
    ));
    let bad_bundle = with_line(
        EMBEDDED_RAW,
        &format!(
            "app_bundle_name = \"{}\"",
            brand.os_identity.app_bundle_name
        ),
        "app_bundle_name = \"Acme..app\"",
    );
    assert!(matches!(
        BrandManifest::parse(&bad_bundle),
        Err(BrandError::UnsafePathSegment { .. })
    ));
    for bad_rdns in [
        "single",
        "com..acme",
        "com.acme.",
        "-com.acme",
        "com.acme/x",
    ] {
        let raw = with_line(
            EMBEDDED_RAW,
            &format!(
                "macos_daemon_label = \"{}\"",
                brand.os_identity.macos_daemon_label
            ),
            &format!("macos_daemon_label = \"{bad_rdns}\""),
        );
        assert!(
            matches!(
                BrandManifest::parse(&raw),
                Err(BrandError::InvalidField { .. })
            ),
            "macos_daemon_label={bad_rdns}"
        );
    }
    for bad_addr in [
        "bad email@guardrailshq.com",
        "a\"b@guardrailshq.com",
        "a@b@guardrailshq.com",
        "a}b@guardrailshq.com",
    ] {
        let bad_email = with_line(
            EMBEDDED_RAW,
            &format!(
                "security = {{ value = \"{}\"",
                brand.addresses.security.value
            ),
            &format!("security = {{ value = {}", toml_quoted(bad_addr)),
        );
        assert!(
            matches!(
                BrandManifest::parse(&bad_email),
                Err(BrandError::InvalidField { .. })
            ),
            "security={bad_addr}"
        );
    }
    let bad_email_no_at = with_line(
        EMBEDDED_RAW,
        &format!(
            "security = {{ value = \"{}\", on_domain = true }}",
            brand.addresses.security.value
        ),
        "security = { value = \"not-an-email\", on_domain = false }",
    );
    assert!(matches!(
        BrandManifest::parse(&bad_email_no_at),
        Err(BrandError::InvalidField { .. })
    ));
    for bad_homepage in ["http://insecure.example", "https://acme.example/a}b"] {
        let bad_url = with_line(
            EMBEDDED_RAW,
            &format!("homepage = \"{}\"", brand.links.homepage),
            &format!("homepage = \"{bad_homepage}\""),
        );
        assert!(
            matches!(
                BrandManifest::parse(&bad_url),
                Err(BrandError::InvalidField { .. })
            ),
            "homepage={bad_homepage}"
        );
    }
    let bad_ctrl = with_line(
        EMBEDDED_RAW,
        &format!("product_name = \"{}\"", brand.identity.product_name),
        "product_name = \"Acme\\nEvil\"",
    );
    assert!(matches!(
        BrandManifest::parse(&bad_ctrl),
        Err(BrandError::InvalidField { .. })
    ));
    assert!(is_valid_semver("1.2.3"));
    assert!(is_valid_semver("1.2.3-rc.1+build.4"));
    for bad_ver in ["", "1.2", "01.2.3", "1.2.3;rm", "v1.2.3", "1.2.3-"] {
        assert!(!is_valid_semver(bad_ver), "semver={bad_ver}");
    }
}

fn toml_quoted(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}
