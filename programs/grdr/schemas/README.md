# grdr CLI JSON Schemas

Versioned JSON schemas for machine-readable `grdr` command output.

- `doctor.v1.schema.json`: contract for the `data` payload emitted by `grdr doctor --json` (`schema_version = "grdr.doctor.v1"`). The `install` section's details (`install_method`, `package_full_name` when packaged, `update_authority`, `slot_state`) are constrained by `$defs/install_details`.
