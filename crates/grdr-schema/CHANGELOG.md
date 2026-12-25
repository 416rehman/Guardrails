# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-schema-v0.1.0...grdr-schema-v0.1.1) (2026-12-25)


### Features

* **ai:** org judge port, adapters, settings, and verdict cache ([#1334](https://github.com/416rehman/Guardrails/issues/1334)) ([0e06a92](https://github.com/416rehman/Guardrails/commit/0e06a927d59041d0b8a689b0ea924e8b8e9951ab))
* **attribution:** add shared-host harness and catalogue scopes ([#1383](https://github.com/416rehman/Guardrails/issues/1383)) ([1c80a6c](https://github.com/416rehman/Guardrails/commit/1c80a6cbc0904fcc79fe1a6de6b347d7e34f5a83))
* **auth:** permission catalogue with built-in and custom roles ([#868](https://github.com/416rehman/Guardrails/issues/868)) ([f0568b1](https://github.com/416rehman/Guardrails/commit/f0568b138efae9cca112e0389525ffac697e664d))
* **browser:** native messaging host with event outbox and reconnect ([#1250](https://github.com/416rehman/Guardrails/issues/1250)) ([3ade7ee](https://github.com/416rehman/Guardrails/commit/3ade7ee8bfa57d6935a1903a7b19b0ee0bfb1e9b))
* **daemon:** scan agents and send the real inventory to the server ([#1214](https://github.com/416rehman/Guardrails/issues/1214)) ([5a14c00](https://github.com/416rehman/Guardrails/commit/5a14c00627a305763441a56191b7b0f165c2198a))
* **deploy:** silent installs read one install settings file and enrol ([#1229](https://github.com/416rehman/Guardrails/issues/1229)) ([3beda78](https://github.com/416rehman/Guardrails/commit/3beda780d55e3f72c26bfcbe03321e9d66e1305e))
* **detect:** run the signed detection pack on the server ([#1234](https://github.com/416rehman/Guardrails/issues/1234)) ([375cb3d](https://github.com/416rehman/Guardrails/commit/375cb3d14e4557a2e771932bfae9fb8fa8c85ab5))
* **detect:** scoped, expiring suppressions and typed rule tunables ([#1362](https://github.com/416rehman/Guardrails/issues/1362)) ([d1336df](https://github.com/416rehman/Guardrails/commit/d1336dfd501b7c7a4b6893b48b2face17bbf6e10))
* **enrol:** let workloads and attested machines join by rule ([#1204](https://github.com/416rehman/Guardrails/issues/1204)) ([b5a8de4](https://github.com/416rehman/Guardrails/commit/b5a8de49e1b75111456d5767f4f33e873c334474))
* **enrol:** make grdr join enrol the machine end to end ([#866](https://github.com/416rehman/Guardrails/issues/866)) ([a4cf73e](https://github.com/416rehman/Guardrails/commit/a4cf73e642a884ab90a5ab174ac4d45a6d8f3ad3))
* **fleet:** rotate check-in keys with a fleet-signed statement ([#1264](https://github.com/416rehman/Guardrails/issues/1264)) ([228ec97](https://github.com/416rehman/Guardrails/commit/228ec973ae72b7fe3b84efe83fdc7b154edae5cd))
* **health:** register sensor coverage health codes and tokens ([#1301](https://github.com/416rehman/Guardrails/issues/1301)) ([d690ef0](https://github.com/416rehman/Guardrails/commit/d690ef00d2e39679dd6752ed6fc8e158553d95cc))
* **integrations:** per-organisation credentials and bounce lists ([#1233](https://github.com/416rehman/Guardrails/issues/1233)) ([76e2c54](https://github.com/416rehman/Guardrails/commit/76e2c545fc471b9000ba84704b4c937db7e60bc3))
* **intel:** signed organisation intel packs ([#1093](https://github.com/416rehman/Guardrails/issues/1093)) ([686165a](https://github.com/416rehman/Guardrails/commit/686165ad54ff05330d1a115a06782f58fbeab699))
* **kit:** add grdr-kit core runtime and closure checks ([#1162](https://github.com/416rehman/Guardrails/issues/1162)) ([ae3ec9b](https://github.com/416rehman/Guardrails/commit/ae3ec9b967ae20c7cfa5d19455b2fd15056fa485))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **lake:** compressed, indexed Parquet on DataFusion for traces ([#1322](https://github.com/416rehman/Guardrails/issues/1322)) ([e3fe4fb](https://github.com/416rehman/Guardrails/commit/e3fe4fb92e5274c45e8565cedadc921f6a71ad2d))
* **operator:** health-gated apply, settings snapshot, no-content lint ([#1273](https://github.com/416rehman/Guardrails/issues/1273)) ([88643a2](https://github.com/416rehman/Guardrails/commit/88643a22106af5053e9d8e3a79e8645ef10bb42f))
* **packaging:** per-user MSIX bundle for the Windows User profile ([#1193](https://github.com/416rehman/Guardrails/issues/1193)) ([86ce9d0](https://github.com/416rehman/Guardrails/commit/86ce9d04432b25f4d9e84e9c1c67f8f2776c949a))
* **policy:** add Cedar v1alpha2 ScheduleContext from schedule windows ([#1253](https://github.com/416rehman/Guardrails/issues/1253)) ([93a3359](https://github.com/416rehman/Guardrails/commit/93a33591720429d733d58b03ba393c3517c51c04))
* **policy:** give policy MCP identity and approval, ship allow-list ([#1344](https://github.com/416rehman/Guardrails/issues/1344)) ([74e9083](https://github.com/416rehman/Guardrails/commit/74e908317bf28374369d3c79b345f0d66d9c6ea4))
* **release:** publish TUF binaries targets for self-updating installs ([#1177](https://github.com/416rehman/Guardrails/issues/1177)) ([e931d7e](https://github.com/416rehman/Guardrails/commit/e931d7efd8d83ed4bb840e4a54752b48b345e158))
* **scim:** filter, PATCH and discovery for Okta and Entra ([#1235](https://github.com/416rehman/Guardrails/issues/1235)) ([17f98b0](https://github.com/416rehman/Guardrails/commit/17f98b0fe0383c45a674ea0dbd4bd3438c0e51b0))
* **sensor-windows:** stream WSL guest telemetry after enrolment ([#1351](https://github.com/416rehman/Guardrails/issues/1351)) ([89e4230](https://github.com/416rehman/Guardrails/commit/89e4230616484de84a87f098da16d9e0a4e7a280))
* **server:** --target split, tier runtimes, cell router, benchmarks ([#1255](https://github.com/416rehman/Guardrails/issues/1255)) ([256d038](https://github.com/416rehman/Guardrails/commit/256d0383d968fdb7d085aa6131d4815c532ceb44))
* **server:** configured allowed origins for browser API clients ([#1223](https://github.com/416rehman/Guardrails/issues/1223)) ([ed29f93](https://github.com/416rehman/Guardrails/commit/ed29f93ad00acd845019303f68393703eca81890))
* **store-local:** workspace snapshot retention and session-start copy ([#1346](https://github.com/416rehman/Guardrails/issues/1346)) ([fd6e03f](https://github.com/416rehman/Guardrails/commit/fd6e03fd79ee95a7683aa4cffead39545fdb20d8))
* **tenancy:** service accounts with runtime roles and tokens ([#1201](https://github.com/416rehman/Guardrails/issues/1201)) ([85d01af](https://github.com/416rehman/Guardrails/commit/85d01afcf039fff7e98e8afbc8f1ed1acf6121e7))
* **windows:** isolate daemon child tokens, mitigations, and WFP ([#1341](https://github.com/416rehman/Guardrails/issues/1341)) ([d00f17e](https://github.com/416rehman/Guardrails/commit/d00f17e25ec6c8550f8e72d7b8c2718a99e84c73))
* **workspace:** add CoW snapshot store with freeze and restore ([#1342](https://github.com/416rehman/Guardrails/issues/1342)) ([e11394c](https://github.com/416rehman/Guardrails/commit/e11394cf25d2c7f9aaa9ae29145fcbadd03d2a08))


### Bug Fixes

* **agents:** give each skill a stable id and count it once ([#1300](https://github.com/416rehman/Guardrails/issues/1300)) ([55922ba](https://github.com/416rehman/Guardrails/commit/55922bac090ee8ce76745147c9d761eeb4893010))
* **conformance:** load essentials pack.toml declared_reads ([#1366](https://github.com/416rehman/Guardrails/issues/1366)) ([2e419ea](https://github.com/416rehman/Guardrails/commit/2e419ea27fcb3416851b78ef30be18938b64e778))
* **connect:** unique deployment keys with one install profile type ([#1236](https://github.com/416rehman/Guardrails/issues/1236)) ([f9e0a79](https://github.com/416rehman/Guardrails/commit/f9e0a793dc16ba04c293505f8c6bdc8ab79134ed))
* **console:** add dry-run policy tester that records nothing ([#1371](https://github.com/416rehman/Guardrails/issues/1371)) ([cb89c9b](https://github.com/416rehman/Guardrails/commit/cb89c9b8b50db1f994abcf1e2ec04c8d8e6736b1))
* **console:** live updates that reconnect, resume and catch up ([#1323](https://github.com/416rehman/Guardrails/issues/1323)) ([4bf182f](https://github.com/416rehman/Guardrails/commit/4bf182f45d688b250891b830abab984abbd88196))
* **console:** one setup checklist that shows real progress ([#1194](https://github.com/416rehman/Guardrails/issues/1194)) ([7af60f9](https://github.com/416rehman/Guardrails/commit/7af60f96215adc192f9658e04209557332254d4d))
* **console:** server-side inventory totals and protection counts ([#1310](https://github.com/416rehman/Guardrails/issues/1310)) ([45667bf](https://github.com/416rehman/Guardrails/commit/45667bf7745ebe37e66723c1192979b776bb308a))
* **discovery:** inventory plugin, managed and workspace skills ([#1345](https://github.com/416rehman/Guardrails/issues/1345)) ([f022dc2](https://github.com/416rehman/Guardrails/commit/f022dc2e718bf2396f48b35aeda906999ce1c451))
* **operator:** real upgrade preflight, health and backup state ([#1224](https://github.com/416rehman/Guardrails/issues/1224)) ([ce461e3](https://github.com/416rehman/Guardrails/commit/ce461e3baeb0cac42fc66fe420e6fda5fd90f14b))
* **server:** server-checked confirmations for preview, typed and quorum ([#1084](https://github.com/416rehman/Guardrails/issues/1084)) ([60d69f0](https://github.com/416rehman/Guardrails/commit/60d69f0a15eef399698660dc1e142db3d06a1170))
* **session:** bind session state and peer checks to process tree ([#1062](https://github.com/416rehman/Guardrails/issues/1062)) ([b4d8cc6](https://github.com/416rehman/Guardrails/commit/b4d8cc6851196b493a6af80990af2444ae56b56e))
* **session:** spill cold lineage and sessions to local store ([#1281](https://github.com/416rehman/Guardrails/issues/1281)) ([db5d7d5](https://github.com/416rehman/Guardrails/commit/db5d7d5beb15b74dad8a8ce41c8780f3569bfb77))
* **web:** rename retire handler in the device retire dialog ([#1211](https://github.com/416rehman/Guardrails/issues/1211)) ([fa5b067](https://github.com/416rehman/Guardrails/commit/fa5b0670c5f73cd4463eff189c25edde69eae2b4))
