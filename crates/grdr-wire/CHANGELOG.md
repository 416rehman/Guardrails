# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-wire-v0.1.0...grdr-wire-v0.1.1) (2026-12-25)


### Features

* **auth:** permission catalogue with built-in and custom roles ([#868](https://github.com/416rehman/Guardrails/issues/868)) ([f0568b1](https://github.com/416rehman/Guardrails/commit/f0568b138efae9cca112e0389525ffac697e664d))
* **browser:** native messaging host with event outbox and reconnect ([#1250](https://github.com/416rehman/Guardrails/issues/1250)) ([3ade7ee](https://github.com/416rehman/Guardrails/commit/3ade7ee8bfa57d6935a1903a7b19b0ee0bfb1e9b))
* **daemon:** scan agents and send the real inventory to the server ([#1214](https://github.com/416rehman/Guardrails/issues/1214)) ([5a14c00](https://github.com/416rehman/Guardrails/commit/5a14c00627a305763441a56191b7b0f165c2198a))
* **daemon:** verify fleet key against pinned deployment root ([#1353](https://github.com/416rehman/Guardrails/issues/1353)) ([9c26c87](https://github.com/416rehman/Guardrails/commit/9c26c87ed426637fd3a2914a066006a25026d124))
* **deploy:** silent installs read one install settings file and enrol ([#1229](https://github.com/416rehman/Guardrails/issues/1229)) ([3beda78](https://github.com/416rehman/Guardrails/commit/3beda780d55e3f72c26bfcbe03321e9d66e1305e))
* **detect:** label sessions by content source and MCP responses ([#1339](https://github.com/416rehman/Guardrails/issues/1339)) ([0e1de0e](https://github.com/416rehman/Guardrails/commit/0e1de0e479021a6cf47c58c985763b8fd2037754))
* **enrol:** make grdr join enrol the machine end to end ([#866](https://github.com/416rehman/Guardrails/issues/866)) ([a4cf73e](https://github.com/416rehman/Guardrails/commit/a4cf73e642a884ab90a5ab174ac4d45a6d8f3ad3))
* **fleet:** rotate check-in keys with a fleet-signed statement ([#1264](https://github.com/416rehman/Guardrails/issues/1264)) ([228ec97](https://github.com/416rehman/Guardrails/commit/228ec973ae72b7fe3b84efe83fdc7b154edae5cd))
* **intel:** signed organisation intel packs ([#1093](https://github.com/416rehman/Guardrails/issues/1093)) ([686165a](https://github.com/416rehman/Guardrails/commit/686165ad54ff05330d1a115a06782f58fbeab699))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **packaging:** per-user MSIX bundle for the Windows User profile ([#1193](https://github.com/416rehman/Guardrails/issues/1193)) ([86ce9d0](https://github.com/416rehman/Guardrails/commit/86ce9d04432b25f4d9e84e9c1c67f8f2776c949a))
* **policy:** give policy MCP identity and approval, ship allow-list ([#1344](https://github.com/416rehman/Guardrails/issues/1344)) ([74e9083](https://github.com/416rehman/Guardrails/commit/74e908317bf28374369d3c79b345f0d66d9c6ea4))
* **sensor-windows:** stream WSL guest telemetry after enrolment ([#1351](https://github.com/416rehman/Guardrails/issues/1351)) ([89e4230](https://github.com/416rehman/Guardrails/commit/89e4230616484de84a87f098da16d9e0a4e7a280))
* **updater:** hold the journal key in the TPM or Secure Enclave ([#900](https://github.com/416rehman/Guardrails/issues/900)) ([b1b9a18](https://github.com/416rehman/Guardrails/commit/b1b9a18d7c811032db507a62fb67edbd0c365d17))
* **windows:** isolate daemon child tokens, mitigations, and WFP ([#1341](https://github.com/416rehman/Guardrails/issues/1341)) ([d00f17e](https://github.com/416rehman/Guardrails/commit/d00f17e25ec6c8550f8e72d7b8c2718a99e84c73))
* **wire:** report version, stale bundle, packs and Mode in status ([#1307](https://github.com/416rehman/Guardrails/issues/1307)) ([dd9177c](https://github.com/416rehman/Guardrails/commit/dd9177c913eff5839a950046d03f5959b3253650))


### Bug Fixes

* **daemon:** preserve intermediate ancestors in multi-hop trees ([#1159](https://github.com/416rehman/Guardrails/issues/1159)) ([f6b3afa](https://github.com/416rehman/Guardrails/commit/f6b3afa4f06705561bf1a77b47a0d8761208030f))
* **discovery:** inventory plugin, managed and workspace skills ([#1345](https://github.com/416rehman/Guardrails/issues/1345)) ([f022dc2](https://github.com/416rehman/Guardrails/commit/f022dc2e718bf2396f48b35aeda906999ce1c451))
* **policy:** canonicalize floor matching and lower Cedar list terms ([#1277](https://github.com/416rehman/Guardrails/issues/1277)) ([83aacd2](https://github.com/416rehman/Guardrails/commit/83aacd26a3b66052fec38a4e1d359317e4177f22))
* **policy:** enforce protected-path policy on search and shell reads ([#1340](https://github.com/416rehman/Guardrails/issues/1340)) ([df063d5](https://github.com/416rehman/Guardrails/commit/df063d5249220663406342a01aec7efa14b29944))
* **session:** bind session state and peer checks to process tree ([#1062](https://github.com/416rehman/Guardrails/issues/1062)) ([b4d8cc6](https://github.com/416rehman/Guardrails/commit/b4d8cc6851196b493a6af80990af2444ae56b56e))
* **update:** enforce persisted TUF watermarks and staging ([#1139](https://github.com/416rehman/Guardrails/issues/1139)) ([02ffd29](https://github.com/416rehman/Guardrails/commit/02ffd29ccb1155a1518e29921af367a629ee105f))
* **web:** rename retire handler in the device retire dialog ([#1211](https://github.com/416rehman/Guardrails/issues/1211)) ([fa5b067](https://github.com/416rehman/Guardrails/commit/fa5b0670c5f73cd4463eff189c25edde69eae2b4))
