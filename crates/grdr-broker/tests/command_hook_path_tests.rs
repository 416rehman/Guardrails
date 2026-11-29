// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `command-hook` manifest commands that traverse a symlinked or reparse-point ancestor are
//! rejected when the provider index is rendered (`docs/design/07` E4.3).

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use grdr_broker::{ProviderManifest, render_provider_index_tsv};

    fn scratch_dir(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("grdr-brk-{tag}-{}", std::process::id()));
        if base.exists() {
            fs::remove_dir_all(&base).unwrap();
        }
        fs::create_dir_all(&base).unwrap();
        #[cfg(unix)]
        let base = fs::canonicalize(&base).unwrap();
        base
    }

    fn link_dir(link: &Path, target: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J failed");
        }
    }

    fn manifest_for(command: &Path) -> ProviderManifest {
        let yaml = format!(
            "schema: grdr.hook-broker.provider/v1alpha1\nid: com.vendor.linked\nkind: command-hook\ncommand: '{}'\ncapabilities:\n  action_classes: [exec]\n  on_failure: fail_closed\n  timeout_ms: 100\n",
            command.display()
        );
        ProviderManifest::from_yaml_str(&yaml).unwrap()
    }

    #[test]
    fn provider_index_render_rejects_symlinked_command_ancestor_and_accepts_resolved_path() {
        let base = scratch_dir("ancestry");
        let real_bin = base.join("real").join("bin");
        fs::create_dir_all(&real_bin).unwrap();
        fs::write(real_bin.join("tool"), b"x").unwrap();
        let link = base.join("link");
        link_dir(&link, &base.join("real"));

        let linked = manifest_for(&link.join("bin").join("tool"));
        let err = render_provider_index_tsv(std::slice::from_ref(&linked)).unwrap_err();
        assert_eq!(err.code, "GRDR-BRK-0005");

        let resolved = manifest_for(&real_bin.join("tool"));
        let tsv = render_provider_index_tsv(std::slice::from_ref(&resolved)).unwrap();
        assert!(tsv.contains("com.vendor.linked\t"));

        let missing = manifest_for(&base.join("not-installed").join("tool"));
        render_provider_index_tsv(std::slice::from_ref(&missing)).unwrap();

        #[cfg(windows)]
        fs::remove_dir(&link).unwrap();
        fs::remove_dir_all(&base).unwrap();
    }
}
