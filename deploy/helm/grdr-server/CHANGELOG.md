# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/chart-grdr-server-v0.1.0...chart-grdr-server-v0.1.1) (2026-12-10)


### Features

* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **deploy:** add packaging, Helm, Terraform, and config registries ([#93](https://github.com/416rehman/Guardrails/issues/93)) ([cbe387b](https://github.com/416rehman/Guardrails/commit/cbe387b049dae07e8882ec5ec99dad91458503a8))
* **deploy:** harden systemd, helm, docker, and airgap qa smoke ([#177](https://github.com/416rehman/Guardrails/issues/177)) ([497a9b6](https://github.com/416rehman/Guardrails/commit/497a9b6b97564174e675cabb094d077bfef31d9e))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))


### Bug Fixes

* **deploy:** drop dangling hardware-key refs and check deploy paths ([#831](https://github.com/416rehman/Guardrails/issues/831)) ([ceea1fa](https://github.com/416rehman/Guardrails/commit/ceea1fa9fc093fcc48239d1c5ea6b3ccbf983d99))
* **federation:** token issuer and trusted issuers from server settings ([#723](https://github.com/416rehman/Guardrails/issues/723)) ([0d865b1](https://github.com/416rehman/Guardrails/commit/0d865b16e3e46f15a2111934847c77c71ea67ea3))
* **server:** create private outbox test directories on Unix ([#726](https://github.com/416rehman/Guardrails/issues/726)) ([c08b850](https://github.com/416rehman/Guardrails/commit/c08b850fd14f73b94c1f6ae42de492eb89266fe6))
* **server:** fence-safe migrate, lease renewal and graceful stop ([#865](https://github.com/416rehman/Guardrails/issues/865)) ([7d136b7](https://github.com/416rehman/Guardrails/commit/7d136b7b311a86da99fc9e9b491dd422e3b4b65d))
* **storage:** create and upgrade relational DB safely on start ([#746](https://github.com/416rehman/Guardrails/issues/746)) ([18c2bea](https://github.com/416rehman/Guardrails/commit/18c2beac01eebad6ecc27c4bc47557b99e7cf95c))
