# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-crypto-v0.1.0...grdr-crypto-v0.1.1) (2026-12-10)


### Features

* **api:** migrate grdr-server to Protobuf Connect API ([#71](https://github.com/416rehman/Guardrails/issues/71)) ([1839bff](https://github.com/416rehman/Guardrails/commit/1839bfffbe805f0daf5f006c70a12e462d6ae86a))
* **crypto:** add Ed25519 signing, fastpath floor tables, and verification ([#9](https://github.com/416rehman/Guardrails/issues/9)) ([2075375](https://github.com/416rehman/Guardrails/commit/2075375bab40abe64abc3bf8ff75674c1370d5f9))
* **daemon:** seal daemon state snapshot with rollback HWM ([#757](https://github.com/416rehman/Guardrails/issues/757)) ([42a33a4](https://github.com/416rehman/Guardrails/commit/42a33a4df3ed191241d92222f08faedfebc251a6))
* **daemon:** verify approver step-up proofs and enrolled approver keys ([#727](https://github.com/416rehman/Guardrails/issues/727)) ([d3fc393](https://github.com/416rehman/Guardrails/commit/d3fc3931a0a395abc9e1c5a6f93c5dcb67994486))
* **desktop:** connect grdr-desktop, grdr-tray, and grdr-approve to live daemon IPC with OS biometrics and CLI polish ([#186](https://github.com/416rehman/Guardrails/issues/186)) ([cffc228](https://github.com/416rehman/Guardrails/commit/cffc22856c44d70bec2233c0206437548c8eb087))
* **keys:** add Keys port, local and OpenBao roots, and KEK cache ([#824](https://github.com/416rehman/Guardrails/issues/824)) ([6da2388](https://github.com/416rehman/Guardrails/commit/6da2388db09be853e361c5051a2897d8724afdb4))
* **policy:** migrate grdr-core evaluator to Cedar 4.x ([#59](https://github.com/416rehman/Guardrails/issues/59)) ([9b50033](https://github.com/416rehman/Guardrails/commit/9b5003348d69680da0ad7c7c58a604ed697692df))
* **proxy:** harden proxy, MCP broker, ACP IPC, streaming, and A2A JWS ([#128](https://github.com/416rehman/Guardrails/issues/128)) ([c768f98](https://github.com/416rehman/Guardrails/commit/c768f98274fc758abee81a70f1f0a0e0985c8cfc))
* **release-sec:** wire multi-os dist, sbom/vex/csaf, dast/fuzz, and fips ([#168](https://github.com/416rehman/Guardrails/issues/168)) ([7abe982](https://github.com/416rehman/Guardrails/commit/7abe982f4bade10683e88c1a69783ecd0c267548))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))
* **server-auth:** add BFF sessions, OIDC/SAML, passkeys, and Operator UI ([#733](https://github.com/416rehman/Guardrails/issues/733)) ([319c57f](https://github.com/416rehman/Guardrails/commit/319c57f85ff01e2960d2b13a922504a64e2806e0))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))
* **storage:** implement PostgreSQL TLS/SCRAM, S3 blob, Parquet lake, and NATS TLS/NKey ([#164](https://github.com/416rehman/Guardrails/issues/164)) ([53ee4c4](https://github.com/416rehman/Guardrails/commit/53ee4c41e377a27bcd0986d2a7447c1a370cc768)), closes [#137](https://github.com/416rehman/Guardrails/issues/137)


### Bug Fixes

* **contracts:** align compat, dialer, TCB, model, and audit verifier ([#169](https://github.com/416rehman/Guardrails/issues/169)) ([9d63e88](https://github.com/416rehman/Guardrails/commit/9d63e882a5ff35fb378cffcfcf070222da4e893f))
* **crypto:** enforce key DACLs and hardware custody ([#745](https://github.com/416rehman/Guardrails/issues/745)) ([2bb959b](https://github.com/416rehman/Guardrails/commit/2bb959ba76c3d9c7d2e4a2f5a60cd5558b6df754))
* **crypto:** upgrade chacha20poly1305 0.11 and prost 0.14 ([#101](https://github.com/416rehman/Guardrails/issues/101)) ([3999879](https://github.com/416rehman/Guardrails/commit/3999879b3e7f4b617dd588b0db2f3efe79ef55fd))
* **deps:** bump windows-sys to 0.101 via workspace dependency ([#762](https://github.com/416rehman/Guardrails/issues/762)) ([b48a946](https://github.com/416rehman/Guardrails/commit/b48a9465ade71267458be7c729cbd7b9ddc48a21))
* **federation:** token issuer and trusted issuers from server settings ([#723](https://github.com/416rehman/Guardrails/issues/723)) ([0d865b1](https://github.com/416rehman/Guardrails/commit/0d865b16e3e46f15a2111934847c77c71ea67ea3))
* **server:** authenticate device check-ins with enrolled device keys ([#728](https://github.com/416rehman/Guardrails/issues/728)) ([ba95219](https://github.com/416rehman/Guardrails/commit/ba95219ef5a3cd7117921e5f41e6cd41319339dc))
* **server:** sign packs at publish and receipts at decision ([#699](https://github.com/416rehman/Guardrails/issues/699)) ([69d5f1a](https://github.com/416rehman/Guardrails/commit/69d5f1a5452140460a12bd8e15d47a4d85424f90))
* **uplink:** verify transport cert signatures, IP rules, TLS 1.3 and proxy ([#744](https://github.com/416rehman/Guardrails/issues/744)) ([55ffc1e](https://github.com/416rehman/Guardrails/commit/55ffc1ef3771f4679fbf278a8788dad9bd6f1539))
