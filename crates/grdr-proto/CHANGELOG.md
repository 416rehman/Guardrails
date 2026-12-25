# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-proto-v0.1.0...grdr-proto-v0.1.1) (2026-12-25)


### Features

* **auth:** permission catalogue with built-in and custom roles ([#868](https://github.com/416rehman/Guardrails/issues/868)) ([f0568b1](https://github.com/416rehman/Guardrails/commit/f0568b138efae9cca112e0389525ffac697e664d))
* **daemon:** scan agents and send the real inventory to the server ([#1214](https://github.com/416rehman/Guardrails/issues/1214)) ([5a14c00](https://github.com/416rehman/Guardrails/commit/5a14c00627a305763441a56191b7b0f165c2198a))
* **detect:** scoped, expiring suppressions and typed rule tunables ([#1362](https://github.com/416rehman/Guardrails/issues/1362)) ([d1336df](https://github.com/416rehman/Guardrails/commit/d1336dfd501b7c7a4b6893b48b2face17bbf6e10))
* **enrol:** make grdr join enrol the machine end to end ([#866](https://github.com/416rehman/Guardrails/issues/866)) ([a4cf73e](https://github.com/416rehman/Guardrails/commit/a4cf73e642a884ab90a5ab174ac4d45a6d8f3ad3))
* **fleet:** rotate check-in keys with a fleet-signed statement ([#1264](https://github.com/416rehman/Guardrails/issues/1264)) ([228ec97](https://github.com/416rehman/Guardrails/commit/228ec973ae72b7fe3b84efe83fdc7b154edae5cd))
* **integrations:** per-organisation credentials and bounce lists ([#1233](https://github.com/416rehman/Guardrails/issues/1233)) ([76e2c54](https://github.com/416rehman/Guardrails/commit/76e2c545fc471b9000ba84704b4c937db7e60bc3))
* **intel:** signed organisation intel packs ([#1093](https://github.com/416rehman/Guardrails/issues/1093)) ([686165a](https://github.com/416rehman/Guardrails/commit/686165ad54ff05330d1a115a06782f58fbeab699))
* **kit:** add grdr-kit core runtime and closure checks ([#1162](https://github.com/416rehman/Guardrails/issues/1162)) ([ae3ec9b](https://github.com/416rehman/Guardrails/commit/ae3ec9b967ae20c7cfa5d19455b2fd15056fa485))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **policy:** give policy MCP identity and approval, ship allow-list ([#1344](https://github.com/416rehman/Guardrails/issues/1344)) ([74e9083](https://github.com/416rehman/Guardrails/commit/74e908317bf28374369d3c79b345f0d66d9c6ea4))
* **server:** --target split, tier runtimes, cell router, benchmarks ([#1255](https://github.com/416rehman/Guardrails/issues/1255)) ([256d038](https://github.com/416rehman/Guardrails/commit/256d0383d968fdb7d085aa6131d4815c532ceb44))
* **tenancy:** service accounts with runtime roles and tokens ([#1201](https://github.com/416rehman/Guardrails/issues/1201)) ([85d01af](https://github.com/416rehman/Guardrails/commit/85d01afcf039fff7e98e8afbc8f1ed1acf6121e7))


### Bug Fixes

* **agents:** give each skill a stable id and count it once ([#1300](https://github.com/416rehman/Guardrails/issues/1300)) ([55922ba](https://github.com/416rehman/Guardrails/commit/55922bac090ee8ce76745147c9d761eeb4893010))
* **connect:** unique deployment keys with one install profile type ([#1236](https://github.com/416rehman/Guardrails/issues/1236)) ([f9e0a79](https://github.com/416rehman/Guardrails/commit/f9e0a793dc16ba04c293505f8c6bdc8ab79134ed))
* **console:** add dry-run policy tester that records nothing ([#1371](https://github.com/416rehman/Guardrails/issues/1371)) ([cb89c9b](https://github.com/416rehman/Guardrails/commit/cb89c9b8b50db1f994abcf1e2ec04c8d8e6736b1))
* **console:** live updates that reconnect, resume and catch up ([#1323](https://github.com/416rehman/Guardrails/issues/1323)) ([4bf182f](https://github.com/416rehman/Guardrails/commit/4bf182f45d688b250891b830abab984abbd88196))
* **console:** one setup checklist that shows real progress ([#1194](https://github.com/416rehman/Guardrails/issues/1194)) ([7af60f9](https://github.com/416rehman/Guardrails/commit/7af60f96215adc192f9658e04209557332254d4d))
* **console:** server-side inventory totals and protection counts ([#1310](https://github.com/416rehman/Guardrails/issues/1310)) ([45667bf](https://github.com/416rehman/Guardrails/commit/45667bf7745ebe37e66723c1192979b776bb308a))
* **discovery:** inventory plugin, managed and workspace skills ([#1345](https://github.com/416rehman/Guardrails/issues/1345)) ([f022dc2](https://github.com/416rehman/Guardrails/commit/f022dc2e718bf2396f48b35aeda906999ce1c451))
* **session:** bind session state and peer checks to process tree ([#1062](https://github.com/416rehman/Guardrails/issues/1062)) ([b4d8cc6](https://github.com/416rehman/Guardrails/commit/b4d8cc6851196b493a6af80990af2444ae56b56e))
* **web:** rename retire handler in the device retire dialog ([#1211](https://github.com/416rehman/Guardrails/issues/1211)) ([fa5b067](https://github.com/416rehman/Guardrails/commit/fa5b0670c5f73cd4463eff189c25edde69eae2b4))
