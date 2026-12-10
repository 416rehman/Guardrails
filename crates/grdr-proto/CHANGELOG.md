# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-proto-v0.1.0...grdr-proto-v0.1.1) (2026-12-10)


### Features

* **api:** harden descriptor quotas, etags, access audit and LRO ([#894](https://github.com/416rehman/Guardrails/issues/894)) ([77ce961](https://github.com/416rehman/Guardrails/commit/77ce961583ffe7055d040f6bc54b8647ae53c872))
* **api:** migrate grdr-server to Protobuf Connect API ([#71](https://github.com/416rehman/Guardrails/issues/71)) ([1839bff](https://github.com/416rehman/Guardrails/commit/1839bfffbe805f0daf5f006c70a12e462d6ae86a))
* **audit:** record who changed a policy and what changed ([#1030](https://github.com/416rehman/Guardrails/issues/1030)) ([80b5ce8](https://github.com/416rehman/Guardrails/commit/80b5ce82f094d949916d873e1f1417eb64314f7e))
* **keys:** trust each signing key only for its stated purposes ([#626](https://github.com/416rehman/Guardrails/issues/626)) ([0a8857c](https://github.com/416rehman/Guardrails/commit/0a8857c7dab23ee8eb75f4e44e8060164d732a79))
* **runtime:** implement grdr-proto, grdr-sensor-linux, and grdr-engine ([#19](https://github.com/416rehman/Guardrails/issues/19)) ([b1243cd](https://github.com/416rehman/Guardrails/commit/b1243cd08167488ea996a37093b6f1cf567d5a0c))
* **schema:** complete canonical v1alpha1 schemas and audit chain ([#112](https://github.com/416rehman/Guardrails/issues/112)) ([0dbf7b4](https://github.com/416rehman/Guardrails/commit/0dbf7b454f2a5fa394690dc1bb544e72dbfae7fc))
* **server-auth:** add BFF sessions, OIDC/SAML, passkeys, and Operator UI ([#733](https://github.com/416rehman/Guardrails/issues/733)) ([319c57f](https://github.com/416rehman/Guardrails/commit/319c57f85ff01e2960d2b13a922504a64e2806e0))
* **ui:** ship console surfaces, operator plane, and desktop why card ([#96](https://github.com/416rehman/Guardrails/issues/96)) ([ef1e578](https://github.com/416rehman/Guardrails/commit/ef1e578df781eb741e79305344e3ca3dd2421356))


### Bug Fixes

* **api:** list filters accept values exactly as lists return them ([#1083](https://github.com/416rehman/Guardrails/issues/1083)) ([64af612](https://github.com/416rehman/Guardrails/commit/64af6121b85ad6466c3e26a90c7bd850102b8ef5))
* **daemon:** set tls_pins in the Linux node sensor test reply ([#855](https://github.com/416rehman/Guardrails/issues/855)) ([d6c1f04](https://github.com/416rehman/Guardrails/commit/d6c1f040ecc576a933816ac6702a3c299abe7b08))
* **fleet:** sign device check-in replies so endpoints accept them ([#504](https://github.com/416rehman/Guardrails/issues/504)) ([0277b4c](https://github.com/416rehman/Guardrails/commit/0277b4ca35b8578eef8bcd804b85af13989e71da))
* **operator:** harden support access storage, policy and break-glass ([#860](https://github.com/416rehman/Guardrails/issues/860)) ([fc236f0](https://github.com/416rehman/Guardrails/commit/fc236f0497ed2392ac6d27e564aa718679fcac3e))
* **operator:** seal operator realm, audit and ceiling from tenants ([#822](https://github.com/416rehman/Guardrails/issues/822)) ([979f7e0](https://github.com/416rehman/Guardrails/commit/979f7e0929b55d4b0bff442a3d16cc6641bd2e5f))
* **server:** authenticate device check-ins with enrolled device keys ([#728](https://github.com/416rehman/Guardrails/issues/728)) ([ba95219](https://github.com/416rehman/Guardrails/commit/ba95219ef5a3cd7117921e5f41e6cd41319339dc))
* **storage:** create and upgrade relational DB safely on start ([#746](https://github.com/416rehman/Guardrails/issues/746)) ([18c2bea](https://github.com/416rehman/Guardrails/commit/18c2beac01eebad6ecc27c4bc47557b99e7cf95c))
* **trace:** show steps with unknown origin as unverified ([#713](https://github.com/416rehman/Guardrails/issues/713)) ([db545dd](https://github.com/416rehman/Guardrails/commit/db545dd57fa6ad69012f4d4f937c2c52822f3e08))
