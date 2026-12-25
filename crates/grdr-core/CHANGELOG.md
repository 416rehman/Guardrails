# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-core-v0.1.0...grdr-core-v0.1.1) (2026-12-25)


### Features

* **airgap:** export and import signed organisation policy bundles ([#1318](https://github.com/416rehman/Guardrails/issues/1318)) ([a6ec6b2](https://github.com/416rehman/Guardrails/commit/a6ec6b29c5580815e031d84d559c39b867e78d45))
* **auth:** permission catalogue with built-in and custom roles ([#868](https://github.com/416rehman/Guardrails/issues/868)) ([f0568b1](https://github.com/416rehman/Guardrails/commit/f0568b138efae9cca112e0389525ffac697e664d))
* **detect:** label sessions by content source and MCP responses ([#1339](https://github.com/416rehman/Guardrails/issues/1339)) ([0e1de0e](https://github.com/416rehman/Guardrails/commit/0e1de0e479021a6cf47c58c985763b8fd2037754))
* **detect:** run the signed detection pack on the server ([#1234](https://github.com/416rehman/Guardrails/issues/1234)) ([375cb3d](https://github.com/416rehman/Guardrails/commit/375cb3d14e4557a2e771932bfae9fb8fa8c85ab5))
* **detect:** scoped, expiring suppressions and typed rule tunables ([#1362](https://github.com/416rehman/Guardrails/issues/1362)) ([d1336df](https://github.com/416rehman/Guardrails/commit/d1336dfd501b7c7a4b6893b48b2face17bbf6e10))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **policy:** add Cedar v1alpha2 ScheduleContext from schedule windows ([#1253](https://github.com/416rehman/Guardrails/issues/1253)) ([93a3359](https://github.com/416rehman/Guardrails/commit/93a33591720429d733d58b03ba393c3517c51c04))
* **policy:** give policy MCP identity and approval, ship allow-list ([#1344](https://github.com/416rehman/Guardrails/issues/1344)) ([74e9083](https://github.com/416rehman/Guardrails/commit/74e908317bf28374369d3c79b345f0d66d9c6ea4))
* **policy:** judge shell and tool-server actions by their effects ([#1258](https://github.com/416rehman/Guardrails/issues/1258)) ([eb05d72](https://github.com/416rehman/Guardrails/commit/eb05d727292e2c90f3ff69ebc4dcfe6f6bd572e4))


### Bug Fixes

* **analyze:** connect host, content, and decode facts to signals ([#1337](https://github.com/416rehman/Guardrails/issues/1337)) ([25f0458](https://github.com/416rehman/Guardrails/commit/25f04588556184b9566929c74254ead605facf02))
* **core:** compare the latency test's median with the hook budget ([#1500](https://github.com/416rehman/Guardrails/issues/1500)) ([c802dc8](https://github.com/416rehman/Guardrails/commit/c802dc8628a4294d15fe469ee59108c29f292cbf))
* **daemon:** preserve intermediate ancestors in multi-hop trees ([#1159](https://github.com/416rehman/Guardrails/issues/1159)) ([f6b3afa](https://github.com/416rehman/Guardrails/commit/f6b3afa4f06705561bf1a77b47a0d8761208030f))
* **discovery:** inventory plugin, managed and workspace skills ([#1345](https://github.com/416rehman/Guardrails/issues/1345)) ([f022dc2](https://github.com/416rehman/Guardrails/commit/f022dc2e718bf2396f48b35aeda906999ce1c451))
* **policy:** canonicalize floor matching and lower Cedar list terms ([#1277](https://github.com/416rehman/Guardrails/issues/1277)) ([83aacd2](https://github.com/416rehman/Guardrails/commit/83aacd26a3b66052fec38a4e1d359317e4177f22))
* **policy:** enforce protected-path policy on search and shell reads ([#1340](https://github.com/416rehman/Guardrails/issues/1340)) ([df063d5](https://github.com/416rehman/Guardrails/commit/df063d5249220663406342a01aec7efa14b29944))
* **server:** validate MCP declared_reads and fail closed on new GitOps packs ([#1389](https://github.com/416rehman/Guardrails/issues/1389)) ([449d408](https://github.com/416rehman/Guardrails/commit/449d4087ec6ad30e3b8d1e2b4d3864eaab56c079))
* **session:** bind session state and peer checks to process tree ([#1062](https://github.com/416rehman/Guardrails/issues/1062)) ([b4d8cc6](https://github.com/416rehman/Guardrails/commit/b4d8cc6851196b493a6af80990af2444ae56b56e))
* **session:** spill cold lineage and sessions to local store ([#1281](https://github.com/416rehman/Guardrails/issues/1281)) ([db5d7d5](https://github.com/416rehman/Guardrails/commit/db5d7d5beb15b74dad8a8ce41c8780f3569bfb77))
