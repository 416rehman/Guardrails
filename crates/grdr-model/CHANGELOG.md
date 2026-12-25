# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-model-v0.1.0...grdr-model-v0.1.1) (2026-12-25)


### Features

* **daemon:** scan agents and send the real inventory to the server ([#1214](https://github.com/416rehman/Guardrails/issues/1214)) ([5a14c00](https://github.com/416rehman/Guardrails/commit/5a14c00627a305763441a56191b7b0f165c2198a))
* **daemon:** verify fleet key against pinned deployment root ([#1353](https://github.com/416rehman/Guardrails/issues/1353)) ([9c26c87](https://github.com/416rehman/Guardrails/commit/9c26c87ed426637fd3a2914a066006a25026d124))
* **deploy:** silent installs read one install settings file and enrol ([#1229](https://github.com/416rehman/Guardrails/issues/1229)) ([3beda78](https://github.com/416rehman/Guardrails/commit/3beda780d55e3f72c26bfcbe03321e9d66e1305e))
* **detect:** run the signed detection pack on the server ([#1234](https://github.com/416rehman/Guardrails/issues/1234)) ([375cb3d](https://github.com/416rehman/Guardrails/commit/375cb3d14e4557a2e771932bfae9fb8fa8c85ab5))
* **detect:** scoped, expiring suppressions and typed rule tunables ([#1362](https://github.com/416rehman/Guardrails/issues/1362)) ([d1336df](https://github.com/416rehman/Guardrails/commit/d1336dfd501b7c7a4b6893b48b2face17bbf6e10))
* **enrol:** make grdr join enrol the machine end to end ([#866](https://github.com/416rehman/Guardrails/issues/866)) ([a4cf73e](https://github.com/416rehman/Guardrails/commit/a4cf73e642a884ab90a5ab174ac4d45a6d8f3ad3))
* **enrol:** place online keys at server init and drop fleet fallback ([#1359](https://github.com/416rehman/Guardrails/issues/1359)) ([2090554](https://github.com/416rehman/Guardrails/commit/20905545f5cc0c1aa62a64f81adc400f53913753))
* **fleet:** rotate check-in keys with a fleet-signed statement ([#1264](https://github.com/416rehman/Guardrails/issues/1264)) ([228ec97](https://github.com/416rehman/Guardrails/commit/228ec973ae72b7fe3b84efe83fdc7b154edae5cd))
* **intel:** signed organisation intel packs ([#1093](https://github.com/416rehman/Guardrails/issues/1093)) ([686165a](https://github.com/416rehman/Guardrails/commit/686165ad54ff05330d1a115a06782f58fbeab699))
* **kit:** add grdr-kit core runtime and closure checks ([#1162](https://github.com/416rehman/Guardrails/issues/1162)) ([ae3ec9b](https://github.com/416rehman/Guardrails/commit/ae3ec9b967ae20c7cfa5d19455b2fd15056fa485))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **policy:** give policy MCP identity and approval, ship allow-list ([#1344](https://github.com/416rehman/Guardrails/issues/1344)) ([74e9083](https://github.com/416rehman/Guardrails/commit/74e908317bf28374369d3c79b345f0d66d9c6ea4))
* **ui-model:** shared Lens model and filter parser for web and desktop ([#1325](https://github.com/416rehman/Guardrails/issues/1325)) ([6fb6635](https://github.com/416rehman/Guardrails/commit/6fb6635794a7c7bc97805bbfcdac238a2bae2595))


### Bug Fixes

* **agents:** give each skill a stable id and count it once ([#1300](https://github.com/416rehman/Guardrails/issues/1300)) ([55922ba](https://github.com/416rehman/Guardrails/commit/55922bac090ee8ce76745147c9d761eeb4893010))
* **agents:** start the opencode hook without a shell ([#1243](https://github.com/416rehman/Guardrails/issues/1243)) ([f9673ff](https://github.com/416rehman/Guardrails/commit/f9673ff322a5510ed0a01dabaf66ba6ff08b8e0a))
* **analyze:** connect host, content, and decode facts to signals ([#1337](https://github.com/416rehman/Guardrails/issues/1337)) ([25f0458](https://github.com/416rehman/Guardrails/commit/25f04588556184b9566929c74254ead605facf02))
* **approvals:** show when a local approval request comes from a sandboxed process ([#1388](https://github.com/416rehman/Guardrails/issues/1388)) ([565c213](https://github.com/416rehman/Guardrails/commit/565c21302e3ead416c2b297c500c7989bc8f7b13))
* **connect:** unique deployment keys with one install profile type ([#1236](https://github.com/416rehman/Guardrails/issues/1236)) ([f9e0a79](https://github.com/416rehman/Guardrails/commit/f9e0a793dc16ba04c293505f8c6bdc8ab79134ed))
* **console:** add dry-run policy tester that records nothing ([#1371](https://github.com/416rehman/Guardrails/issues/1371)) ([cb89c9b](https://github.com/416rehman/Guardrails/commit/cb89c9b8b50db1f994abcf1e2ec04c8d8e6736b1))
* **console:** live updates that reconnect, resume and catch up ([#1323](https://github.com/416rehman/Guardrails/issues/1323)) ([4bf182f](https://github.com/416rehman/Guardrails/commit/4bf182f45d688b250891b830abab984abbd88196))
* **console:** one setup checklist that shows real progress ([#1194](https://github.com/416rehman/Guardrails/issues/1194)) ([7af60f9](https://github.com/416rehman/Guardrails/commit/7af60f96215adc192f9658e04209557332254d4d))
* **console:** server-side inventory totals and protection counts ([#1310](https://github.com/416rehman/Guardrails/issues/1310)) ([45667bf](https://github.com/416rehman/Guardrails/commit/45667bf7745ebe37e66723c1192979b776bb308a))
* **discovery:** inventory plugin, managed and workspace skills ([#1345](https://github.com/416rehman/Guardrails/issues/1345)) ([f022dc2](https://github.com/416rehman/Guardrails/commit/f022dc2e718bf2396f48b35aeda906999ce1c451))
* **policy:** canonicalize floor matching and lower Cedar list terms ([#1277](https://github.com/416rehman/Guardrails/issues/1277)) ([83aacd2](https://github.com/416rehman/Guardrails/commit/83aacd26a3b66052fec38a4e1d359317e4177f22))
* **session:** bind session state and peer checks to process tree ([#1062](https://github.com/416rehman/Guardrails/issues/1062)) ([b4d8cc6](https://github.com/416rehman/Guardrails/commit/b4d8cc6851196b493a6af80990af2444ae56b56e))
* **web:** rename retire handler in the device retire dialog ([#1211](https://github.com/416rehman/Guardrails/issues/1211)) ([fa5b067](https://github.com/416rehman/Guardrails/commit/fa5b0670c5f73cd4463eff189c25edde69eae2b4))


### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * grdr-schema bumped from 0.1.0 to 0.1.1
