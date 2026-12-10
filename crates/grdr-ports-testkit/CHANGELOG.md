# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-ports-testkit-v0.1.0...grdr-ports-testkit-v0.1.1) (2026-12-10)


### Features

* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **api:** harden descriptor quotas, etags, access audit and LRO ([#894](https://github.com/416rehman/Guardrails/issues/894)) ([77ce961](https://github.com/416rehman/Guardrails/commit/77ce961583ffe7055d040f6bc54b8647ae53c872))
* **console:** add named users, trace waterfall, and skills inventory ([#37](https://github.com/416rehman/Guardrails/issues/37)) ([306bd36](https://github.com/416rehman/Guardrails/commit/306bd36c4ffc58e98889a5e93e3c8729a2ec79cd))
* **core:** implement grdr-ports, testkit, grdr-schema, and grdr-wire ([#17](https://github.com/416rehman/Guardrails/issues/17)) ([0a30770](https://github.com/416rehman/Guardrails/commit/0a30770b503cf3513c99b9238ef7bba0d52ee783))
* **keys:** add Keys port, local and OpenBao roots, and KEK cache ([#824](https://github.com/416rehman/Guardrails/issues/824)) ([6da2388](https://github.com/416rehman/Guardrails/commit/6da2388db09be853e361c5051a2897d8724afdb4))
* **policy:** migrate grdr-core evaluator to Cedar 4.x ([#59](https://github.com/416rehman/Guardrails/issues/59)) ([9b50033](https://github.com/416rehman/Guardrails/commit/9b5003348d69680da0ad7c7c58a604ed697692df))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))
* **storage:** add embedded SQLite, log bus, blob, and jobs adapters ([#57](https://github.com/416rehman/Guardrails/issues/57)) ([d17e0f7](https://github.com/416rehman/Guardrails/commit/d17e0f715ce1ecf3790b3c4fd99e1517284eb61b))
* **storage:** implement lake, postgres, nats, and profile wiring ([#82](https://github.com/416rehman/Guardrails/issues/82)) ([85e2fce](https://github.com/416rehman/Guardrails/commit/85e2fce5e4345e0af36c793539d5117034773066))


### Bug Fixes

* **federation:** share one-time token use across replicas ([#899](https://github.com/416rehman/Guardrails/issues/899)) ([389fe89](https://github.com/416rehman/Guardrails/commit/389fe89e8be50da10fcccc6e0677e3ca83c49772))
* **fleet:** sign device check-in replies so endpoints accept them ([#504](https://github.com/416rehman/Guardrails/issues/504)) ([0277b4c](https://github.com/416rehman/Guardrails/commit/0277b4ca35b8578eef8bcd804b85af13989e71da))
* **keys:** harden cloud KMS rotation, classification and binding ([#891](https://github.com/416rehman/Guardrails/issues/891)) ([5276dea](https://github.com/416rehman/Guardrails/commit/5276dea2df92de3ef8c1e1e7a9aa5c33eec2fbfc))
* **operator:** harden support access storage, policy and break-glass ([#860](https://github.com/416rehman/Guardrails/issues/860)) ([fc236f0](https://github.com/416rehman/Guardrails/commit/fc236f0497ed2392ac6d27e564aa718679fcac3e))
* **operator:** seal operator realm, audit and ceiling from tenants ([#822](https://github.com/416rehman/Guardrails/issues/822)) ([979f7e0](https://github.com/416rehman/Guardrails/commit/979f7e0929b55d4b0bff442a3d16cc6641bd2e5f))
* **server:** authenticate device check-ins with enrolled device keys ([#728](https://github.com/416rehman/Guardrails/issues/728)) ([ba95219](https://github.com/416rehman/Guardrails/commit/ba95219ef5a3cd7117921e5f41e6cd41319339dc))
* **server:** create private outbox test directories on Unix ([#726](https://github.com/416rehman/Guardrails/issues/726)) ([c08b850](https://github.com/416rehman/Guardrails/commit/c08b850fd14f73b94c1f6ae42de492eb89266fe6))
* **server:** fence-safe migrate, lease renewal and graceful stop ([#865](https://github.com/416rehman/Guardrails/issues/865)) ([7d136b7](https://github.com/416rehman/Guardrails/commit/7d136b7b311a86da99fc9e9b491dd422e3b4b65d))
* **server:** require verified TLS to back ends in production profiles ([#827](https://github.com/416rehman/Guardrails/issues/827)) ([146f11b](https://github.com/416rehman/Guardrails/commit/146f11b248f7e4df0f3b0bd0ebe6cf0d49167dce))
* **server:** sign packs at publish and receipts at decision ([#699](https://github.com/416rehman/Guardrails/issues/699)) ([69d5f1a](https://github.com/416rehman/Guardrails/commit/69d5f1a5452140460a12bd8e15d47a4d85424f90))
* **storage:** create and upgrade relational DB safely on start ([#746](https://github.com/416rehman/Guardrails/issues/746)) ([18c2bea](https://github.com/416rehman/Guardrails/commit/18c2beac01eebad6ecc27c4bc47557b99e7cf95c))
