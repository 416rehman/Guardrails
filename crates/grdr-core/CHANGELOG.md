# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-core-v0.1.0...grdr-core-v0.1.1) (2026-12-10)


### Features

* **agents:** complete P14 discovery, hop attribution, and hook broker ([#179](https://github.com/416rehman/Guardrails/issues/179)) ([ac2f3b7](https://github.com/416rehman/Guardrails/commit/ac2f3b7a2cb2b0be176030598e0b449a0d29e030))
* **agents:** dynamic P14 catalogue, discovery, and hook broker ([#131](https://github.com/416rehman/Guardrails/issues/131)) ([b977a7f](https://github.com/416rehman/Guardrails/commit/b977a7f5eddcde3433819e7ae91f435f7a676f8b))
* **airgap:** add bundles, mirrors, TUF cohorts, and verify CLI ([#175](https://github.com/416rehman/Guardrails/issues/175)) ([8e4cde7](https://github.com/416rehman/Guardrails/commit/8e4cde764f21c36334ab1b2e0d5dff693cebe30e))
* **approvals:** wire daemon-owned local approval queue ([#743](https://github.com/416rehman/Guardrails/issues/743)) ([bda289d](https://github.com/416rehman/Guardrails/commit/bda289d480a64c9421eb4235afb3b9b166e71c9f))
* **console:** add named users, trace waterfall, and skills inventory ([#37](https://github.com/416rehman/Guardrails/issues/37)) ([306bd36](https://github.com/416rehman/Guardrails/commit/306bd36c4ffc58e98889a5e93e3c8729a2ec79cd))
* **core:** add session rules, normalizers, and incident correlation ([#7](https://github.com/416rehman/Guardrails/issues/7)) ([ec134e1](https://github.com/416rehman/Guardrails/commit/ec134e142048658d76d633142851708244a26ced))
* **crypto:** add Ed25519 signing, fastpath floor tables, and verification ([#9](https://github.com/416rehman/Guardrails/issues/9)) ([2075375](https://github.com/416rehman/Guardrails/commit/2075375bab40abe64abc3bf8ff75674c1370d5f9))
* **daemon:** verify approver step-up proofs and enrolled approver keys ([#727](https://github.com/416rehman/Guardrails/issues/727)) ([d3fc393](https://github.com/416rehman/Guardrails/commit/d3fc3931a0a395abc9e1c5a6f93c5dcb67994486))
* **desktop:** connect grdr-desktop, grdr-tray, and grdr-approve to live daemon IPC with OS biometrics and CLI polish ([#186](https://github.com/416rehman/Guardrails/issues/186)) ([cffc228](https://github.com/416rehman/Guardrails/commit/cffc22856c44d70bec2233c0206437548c8eb087))
* **detect:** ship Sigma engine, grdr-intel, DLP, and review pipeline ([#113](https://github.com/416rehman/Guardrails/issues/113)) ([379f8a8](https://github.com/416rehman/Guardrails/commit/379f8a8e2b3ebc9fc238864acfe4507bb49013e5))
* **detect:** typed Off, Watch, Ask, Block for detection packs ([#1040](https://github.com/416rehman/Guardrails/issues/1040)) ([0d00a77](https://github.com/416rehman/Guardrails/commit/0d00a77ce6612611139a1d8377a251f83222f961))
* implement API server, endpoint agent, and Web Console ([963dba1](https://github.com/416rehman/Guardrails/commit/963dba1a8dfe1742e6ae97dfee333ff716b0771d))
* **keys:** trust each signing key only for its stated purposes ([#626](https://github.com/416rehman/Guardrails/issues/626)) ([0a8857c](https://github.com/416rehman/Guardrails/commit/0a8857c7dab23ee8eb75f4e44e8060164d732a79))
* **policy:** implement sans-IO engine, packs, layers, and fastpath ([#114](https://github.com/416rehman/Guardrails/issues/114)) ([842511b](https://github.com/416rehman/Guardrails/commit/842511b339e192ae72f3c0090e51b67db11a5712))
* **policy:** migrate grdr-core evaluator to Cedar 4.x ([#59](https://github.com/416rehman/Guardrails/issues/59)) ([9b50033](https://github.com/416rehman/Guardrails/commit/9b5003348d69680da0ad7c7c58a604ed697692df))
* **respond:** harden kill switch, verifier, infer, and soar ([#173](https://github.com/416rehman/Guardrails/issues/173)) ([007703c](https://github.com/416rehman/Guardrails/commit/007703c81d04ac00ecdff5da2425ab3835e2cade))
* **schema:** complete canonical v1alpha1 schemas and audit chain ([#112](https://github.com/416rehman/Guardrails/issues/112)) ([0dbf7b4](https://github.com/416rehman/Guardrails/commit/0dbf7b454f2a5fa394690dc1bb544e72dbfae7fc))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))


### Bug Fixes

* **airgap:** bundle only packs whose own signatures verify ([#714](https://github.com/416rehman/Guardrails/issues/714)) ([529ea8c](https://github.com/416rehman/Guardrails/commit/529ea8cadd6546eaf048fd643ab0edbc2490612c))
* **cli:** add hook status, audit verify, state backup, and Connect QA ([#72](https://github.com/416rehman/Guardrails/issues/72)) ([1bfa085](https://github.com/416rehman/Guardrails/commit/1bfa085d452883026fb33ac32e0d2daa723f8fba))
* **core:** derive policy caps strictly from embedded limits ([#738](https://github.com/416rehman/Guardrails/issues/738)) ([9db7ede](https://github.com/416rehman/Guardrails/commit/9db7ede73ba6088ae8422bac3be51b933014394b))
* **detect:** enforce mode scope, step-up weakening, and locked floors ([#1072](https://github.com/416rehman/Guardrails/issues/1072)) ([be80889](https://github.com/416rehman/Guardrails/commit/be808896b9029974b69236d83b8583cb74818631))
* **policy:** enforce grant consumption, device scope, and approval expiry ([#6](https://github.com/416rehman/Guardrails/issues/6)) ([320d07a](https://github.com/416rehman/Guardrails/commit/320d07a85d75844b168d696a241fdb66bca3b31c))
* **policy:** preserve session verdicts, Cedar labels, and file taint ([#1052](https://github.com/416rehman/Guardrails/issues/1052)) ([8f7d320](https://github.com/416rehman/Guardrails/commit/8f7d320632a182fa9f3ca855ab31c7f115761331))
* **policy:** unify Essentials, YAML lists, pack signing, and Sigma ([#174](https://github.com/416rehman/Guardrails/issues/174)) ([0bca122](https://github.com/416rehman/Guardrails/commit/0bca122c556ae4ce42bc080f95acc74537792574)), closes [#134](https://github.com/416rehman/Guardrails/issues/134)
* **proxy:** decode Bedrock, Responses, WS, webhook, and SaaS checks ([#1055](https://github.com/416rehman/Guardrails/issues/1055)) ([f274e61](https://github.com/416rehman/Guardrails/commit/f274e6164f16d1d4204c57344925a71ef3ecad07))
* **trace:** show steps with unknown origin as unverified ([#713](https://github.com/416rehman/Guardrails/issues/713)) ([db545dd](https://github.com/416rehman/Guardrails/commit/db545dd57fa6ad69012f4d4f937c2c52822f3e08))
