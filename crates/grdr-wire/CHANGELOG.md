# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-wire-v0.1.0...grdr-wire-v0.1.1) (2026-12-10)


### Features

* **approvals:** wire daemon-owned local approval queue ([#743](https://github.com/416rehman/Guardrails/issues/743)) ([bda289d](https://github.com/416rehman/Guardrails/commit/bda289d480a64c9421eb4235afb3b9b166e71c9f))
* **core:** implement grdr-ports, testkit, grdr-schema, and grdr-wire ([#17](https://github.com/416rehman/Guardrails/issues/17)) ([0a30770](https://github.com/416rehman/Guardrails/commit/0a30770b503cf3513c99b9238ef7bba0d52ee783))
* **daemon:** verify approver step-up proofs and enrolled approver keys ([#727](https://github.com/416rehman/Guardrails/issues/727)) ([d3fc393](https://github.com/416rehman/Guardrails/commit/d3fc3931a0a395abc9e1c5a6f93c5dcb67994486))
* **desktop:** connect grdr-desktop, grdr-tray, and grdr-approve to live daemon IPC with OS biometrics and CLI polish ([#186](https://github.com/416rehman/Guardrails/issues/186)) ([cffc228](https://github.com/416rehman/Guardrails/commit/cffc22856c44d70bec2233c0206437548c8eb087))
* **hook:** move the watchdog margin into contracts/limits.toml ([#625](https://github.com/416rehman/Guardrails/issues/625)) ([cd04cce](https://github.com/416rehman/Guardrails/commit/cd04ccee3bc4e70b2bdd048e0f5313ea107708e3))
* **ipc:** harden endpoint IPC, daemon supervisor, hook, and spool ([#115](https://github.com/416rehman/Guardrails/issues/115)) ([9c3b2a3](https://github.com/416rehman/Guardrails/commit/9c3b2a3128fad9ec89947bfe688c2a40719a3cc5))
* **keys:** trust each signing key only for its stated purposes ([#626](https://github.com/416rehman/Guardrails/issues/626)) ([0a8857c](https://github.com/416rehman/Guardrails/commit/0a8857c7dab23ee8eb75f4e44e8060164d732a79))
* **packaging:** add signed Linux user install script and systemd unit ([#1078](https://github.com/416rehman/Guardrails/issues/1078)) ([644cdc4](https://github.com/416rehman/Guardrails/commit/644cdc4ab65b144e4882f954847111f5ad016eb9))
* **sandbox:** ship linux ebpf sensor, sandbox engine, and grdr-run ([#124](https://github.com/416rehman/Guardrails/issues/124)) ([dc5abba](https://github.com/416rehman/Guardrails/commit/dc5abbaa5470c4889bbdf5fce1ba2ee91ab04647))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))


### Bug Fixes

* **contracts:** align compat, dialer, TCB, model, and audit verifier ([#169](https://github.com/416rehman/Guardrails/issues/169)) ([9d63e88](https://github.com/416rehman/Guardrails/commit/9d63e882a5ff35fb378cffcfcf070222da4e893f))
* **daemon:** preserve sensor routing across main merge ([#705](https://github.com/416rehman/Guardrails/issues/705)) ([4355523](https://github.com/416rehman/Guardrails/commit/43555237c2fdfe1fe415d999f473525ab568545b))
* **daemon:** prioritise heartbeats and keep engine bundles ordered ([#778](https://github.com/416rehman/Guardrails/issues/778)) ([6ae3aeb](https://github.com/416rehman/Guardrails/commit/6ae3aeb6614f903a2a9f6132321b42c22b7618be))
* **daemon:** set tls_pins in the Linux node sensor test reply ([#855](https://github.com/416rehman/Guardrails/issues/855)) ([d6c1f04](https://github.com/416rehman/Guardrails/commit/d6c1f040ecc576a933816ac6702a3c299abe7b08))
* **daemon:** start the packaged uplink from the enrolment record ([#501](https://github.com/416rehman/Guardrails/issues/501)) ([168d362](https://github.com/416rehman/Guardrails/commit/168d362d39bc50ab0c305ec9406b0cd101449a19))
* **desktop:** true kill-switch state, scroll, copy, stable confirm ([#765](https://github.com/416rehman/Guardrails/issues/765)) ([07ade87](https://github.com/416rehman/Guardrails/commit/07ade8765b7e8de11f8616c699b8869f3d20cf67))
* **engine:** answer a stale-epoch decision instead of exiting ([#908](https://github.com/416rehman/Guardrails/issues/908)) ([b4679ad](https://github.com/416rehman/Guardrails/commit/b4679ad1092c8cea452210d1d2d542c64f23dde9))
* **fleet:** sign device check-in replies so endpoints accept them ([#504](https://github.com/416rehman/Guardrails/issues/504)) ([0277b4c](https://github.com/416rehman/Guardrails/commit/0277b4ca35b8578eef8bcd804b85af13989e71da))
* **hook:** align Protected-profile offline spool writes with daemon ingestion ([#1066](https://github.com/416rehman/Guardrails/issues/1066)) ([9f80a62](https://github.com/416rehman/Guardrails/commit/9f80a62e7e4a71b5a3fe8b9989f8db423b5d454c))
* **hook:** exactly-once spool ingest, data-driven fields, upgrades ([#892](https://github.com/416rehman/Guardrails/issues/892)) ([0499c6c](https://github.com/416rehman/Guardrails/commit/0499c6c3861834c17a0637a82734d1ecab5429e0))
* **ipc:** scope grants to caller accounts and harden local trust ([#853](https://github.com/416rehman/Guardrails/issues/853)) ([f46fab1](https://github.com/416rehman/Guardrails/commit/f46fab143b1c97c0b42f5270c393da431f93eee5))
* **model:** cap repeated list lengths from limits.toml ([#741](https://github.com/416rehman/Guardrails/issues/741)) ([1962f09](https://github.com/416rehman/Guardrails/commit/1962f09d71d228166023ad2d2999346b295c443e))
* **packaging:** keep the generated plist header valid XML ([#842](https://github.com/416rehman/Guardrails/issues/842)) ([979935f](https://github.com/416rehman/Guardrails/commit/979935f9005b532ea1da7314cc002f0a05f5d82b))
* **packaging:** libexec discovery, Linux service, WiX, entitlements ([#1048](https://github.com/416rehman/Guardrails/issues/1048)) ([935eacf](https://github.com/416rehman/Guardrails/commit/935eacfa1101c97f8738675567e54fd6ba310ed8))
* **proxy:** decode Bedrock, Responses, WS, webhook, and SaaS checks ([#1055](https://github.com/416rehman/Guardrails/issues/1055)) ([f274e61](https://github.com/416rehman/Guardrails/commit/f274e6164f16d1d4204c57344925a71ef3ecad07))
* **server:** authenticate device check-ins with enrolled device keys ([#728](https://github.com/416rehman/Guardrails/issues/728)) ([ba95219](https://github.com/416rehman/Guardrails/commit/ba95219ef5a3cd7117921e5f41e6cd41319339dc))
* **store-local:** refuse every unsealed daemon state snapshot ([#867](https://github.com/416rehman/Guardrails/issues/867)) ([955972c](https://github.com/416rehman/Guardrails/commit/955972caddb80b35bcc1b03b5958fbf2ca6afdef))
