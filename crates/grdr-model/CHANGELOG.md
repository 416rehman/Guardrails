# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-model-v0.1.0...grdr-model-v0.1.1) (2026-12-10)


### Features

* **agents:** dynamic P14 catalogue, discovery, and hook broker ([#131](https://github.com/416rehman/Guardrails/issues/131)) ([b977a7f](https://github.com/416rehman/Guardrails/commit/b977a7f5eddcde3433819e7ae91f435f7a676f8b))
* **airgap:** add bundles, mirrors, TUF cohorts, and verify CLI ([#175](https://github.com/416rehman/Guardrails/issues/175)) ([8e4cde7](https://github.com/416rehman/Guardrails/commit/8e4cde764f21c36334ab1b2e0d5dff693cebe30e))
* **api:** migrate grdr-server to Protobuf Connect API ([#71](https://github.com/416rehman/Guardrails/issues/71)) ([1839bff](https://github.com/416rehman/Guardrails/commit/1839bfffbe805f0daf5f006c70a12e462d6ae86a))
* **approvals:** wire daemon-owned local approval queue ([#743](https://github.com/416rehman/Guardrails/issues/743)) ([bda289d](https://github.com/416rehman/Guardrails/commit/bda289d480a64c9421eb4235afb3b9b166e71c9f))
* **audit:** record who changed a policy and what changed ([#1030](https://github.com/416rehman/Guardrails/issues/1030)) ([80b5ce8](https://github.com/416rehman/Guardrails/commit/80b5ce82f094d949916d873e1f1417eb64314f7e))
* **browser:** add browser AI DLP policy controls and evaluator ([#45](https://github.com/416rehman/Guardrails/issues/45)) ([e75d2ef](https://github.com/416rehman/Guardrails/commit/e75d2ef231cac9b20f8b72535087a01903e9c39a))
* **connect:** add deployment keys, MDM renderer, OTLP, and IdP sync ([#40](https://github.com/416rehman/Guardrails/issues/40)) ([b41aa7c](https://github.com/416rehman/Guardrails/commit/b41aa7c67bc0e2e3db315ce37bbeef26e1d0bd8a))
* **console:** add named users, trace waterfall, and skills inventory ([#37](https://github.com/416rehman/Guardrails/issues/37)) ([306bd36](https://github.com/416rehman/Guardrails/commit/306bd36c4ffc58e98889a5e93e3c8729a2ec79cd))
* **core:** add session rules, normalizers, and incident correlation ([#7](https://github.com/416rehman/Guardrails/issues/7)) ([ec134e1](https://github.com/416rehman/Guardrails/commit/ec134e142048658d76d633142851708244a26ced))
* **crypto:** add Ed25519 signing, fastpath floor tables, and verification ([#9](https://github.com/416rehman/Guardrails/issues/9)) ([2075375](https://github.com/416rehman/Guardrails/commit/2075375bab40abe64abc3bf8ff75674c1370d5f9))
* **daemon:** verify approver step-up proofs and enrolled approver keys ([#727](https://github.com/416rehman/Guardrails/issues/727)) ([d3fc393](https://github.com/416rehman/Guardrails/commit/d3fc3931a0a395abc9e1c5a6f93c5dcb67994486))
* implement API server, endpoint agent, and Web Console ([963dba1](https://github.com/416rehman/Guardrails/commit/963dba1a8dfe1742e6ae97dfee333ff716b0771d))
* **keys:** trust each signing key only for its stated purposes ([#626](https://github.com/416rehman/Guardrails/issues/626)) ([0a8857c](https://github.com/416rehman/Guardrails/commit/0a8857c7dab23ee8eb75f4e44e8060164d732a79))
* **platform:** add server auth, OCSF/JSONL exports, and console depth ([#15](https://github.com/416rehman/Guardrails/issues/15)) ([2dac3dd](https://github.com/416rehman/Guardrails/commit/2dac3dd019f76e0d26e770e253be12e3a07f8ac1))
* **policy:** implement sans-IO engine, packs, layers, and fastpath ([#114](https://github.com/416rehman/Guardrails/issues/114)) ([842511b](https://github.com/416rehman/Guardrails/commit/842511b339e192ae72f3c0090e51b67db11a5712))
* **policy:** migrate grdr-core evaluator to Cedar 4.x ([#59](https://github.com/416rehman/Guardrails/issues/59)) ([9b50033](https://github.com/416rehman/Guardrails/commit/9b5003348d69680da0ad7c7c58a604ed697692df))
* **query:** add schema-hidden Query IR and progressive MCP tools ([#41](https://github.com/416rehman/Guardrails/issues/41)) ([13ca8f0](https://github.com/416rehman/Guardrails/commit/13ca8f0432049a481b15dc2733043c5243a7c811))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))
* **server:** wire live events to configured integrations ([#500](https://github.com/416rehman/Guardrails/issues/500)) ([3b4a030](https://github.com/416rehman/Guardrails/commit/3b4a0300ef0a4154493651ff563f2ab21d26bc84))


### Bug Fixes

* **contracts:** align compat, dialer, TCB, model, and audit verifier ([#169](https://github.com/416rehman/Guardrails/issues/169)) ([9d63e88](https://github.com/416rehman/Guardrails/commit/9d63e882a5ff35fb378cffcfcf070222da4e893f))
* **daemon:** set tls_pins in the Linux node sensor test reply ([#855](https://github.com/416rehman/Guardrails/issues/855)) ([d6c1f04](https://github.com/416rehman/Guardrails/commit/d6c1f040ecc576a933816ac6702a3c299abe7b08))
* **daemon:** start the packaged uplink from the enrolment record ([#501](https://github.com/416rehman/Guardrails/issues/501)) ([168d362](https://github.com/416rehman/Guardrails/commit/168d362d39bc50ab0c305ec9406b0cd101449a19))
* **fleet:** sign device check-in replies so endpoints accept them ([#504](https://github.com/416rehman/Guardrails/issues/504)) ([0277b4c](https://github.com/416rehman/Guardrails/commit/0277b4ca35b8578eef8bcd804b85af13989e71da))
* **model:** cap repeated list lengths from limits.toml ([#741](https://github.com/416rehman/Guardrails/issues/741)) ([1962f09](https://github.com/416rehman/Guardrails/commit/1962f09d71d228166023ad2d2999346b295c443e))
* **policy:** enforce grant consumption, device scope, and approval expiry ([#6](https://github.com/416rehman/Guardrails/issues/6)) ([320d07a](https://github.com/416rehman/Guardrails/commit/320d07a85d75844b168d696a241fdb66bca3b31c))
* **proxy:** decode Bedrock, Responses, WS, webhook, and SaaS checks ([#1055](https://github.com/416rehman/Guardrails/issues/1055)) ([f274e61](https://github.com/416rehman/Guardrails/commit/f274e6164f16d1d4204c57344925a71ef3ecad07))
* **server:** sign packs at publish and receipts at decision ([#699](https://github.com/416rehman/Guardrails/issues/699)) ([69d5f1a](https://github.com/416rehman/Guardrails/commit/69d5f1a5452140460a12bd8e15d47a4d85424f90))
* **storage:** create and upgrade relational DB safely on start ([#746](https://github.com/416rehman/Guardrails/issues/746)) ([18c2bea](https://github.com/416rehman/Guardrails/commit/18c2beac01eebad6ecc27c4bc47557b99e7cf95c))
* **trace:** show steps with unknown origin as unverified ([#713](https://github.com/416rehman/Guardrails/issues/713)) ([db545dd](https://github.com/416rehman/Guardrails/commit/db545dd57fa6ad69012f4d4f937c2c52822f3e08))
* **update:** enforce TUF 1.0 key uniqueness and verification ([#751](https://github.com/416rehman/Guardrails/issues/751)) ([0a03025](https://github.com/416rehman/Guardrails/commit/0a03025fa2302aa2f2ad0bda4107034518edca53))
* **updater:** keep journal key owner-only, refuse unverified state ([#823](https://github.com/416rehman/Guardrails/issues/823)) ([031141f](https://github.com/416rehman/Guardrails/commit/031141fe94dc5ae0c4f5bb228501d754be6da591))


### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * grdr-schema bumped from 0.1.0 to 0.1.1
