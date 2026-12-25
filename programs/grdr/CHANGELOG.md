# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-cli-v0.1.0...grdr-cli-v0.1.1) (2026-12-25)


### Features

* **ai:** org judge port, adapters, settings, and verdict cache ([#1334](https://github.com/416rehman/Guardrails/issues/1334)) ([0e06a92](https://github.com/416rehman/Guardrails/commit/0e06a927d59041d0b8a689b0ea924e8b8e9951ab))
* **airgap:** export and import signed organisation policy bundles ([#1318](https://github.com/416rehman/Guardrails/issues/1318)) ([a6ec6b2](https://github.com/416rehman/Guardrails/commit/a6ec6b29c5580815e031d84d559c39b867e78d45))
* **airgap:** hold root threshold keys through the Keys port ([#1252](https://github.com/416rehman/Guardrails/issues/1252)) ([98c54aa](https://github.com/416rehman/Guardrails/commit/98c54aa7e1485102c94b1f91dc857716601488de))
* **cli:** add grdr server lake rebuild --org &lt;id&gt; ([#1192](https://github.com/416rehman/Guardrails/issues/1192)) ([4c34104](https://github.com/416rehman/Guardrails/commit/4c34104dcac1681babb46570574a941fd1ac114f))
* **cli:** grdr init sets up every found agent in one confirmed step ([#1465](https://github.com/416rehman/Guardrails/issues/1465)) ([340f673](https://github.com/416rehman/Guardrails/commit/340f6736254098d999553095a40de97c804c1697))
* **cli:** grdr restore command for workspace snapshots ([#1348](https://github.com/416rehman/Guardrails/issues/1348)) ([612257b](https://github.com/416rehman/Guardrails/commit/612257b91c3fc5fe08a3d6bf7356744e8acc8388))
* **daemon:** scan agents and send the real inventory to the server ([#1214](https://github.com/416rehman/Guardrails/issues/1214)) ([5a14c00](https://github.com/416rehman/Guardrails/commit/5a14c00627a305763441a56191b7b0f165c2198a))
* **deploy:** silent installs read one install settings file and enrol ([#1229](https://github.com/416rehman/Guardrails/issues/1229)) ([3beda78](https://github.com/416rehman/Guardrails/commit/3beda780d55e3f72c26bfcbe03321e9d66e1305e))
* **enrol:** make grdr join enrol the machine end to end ([#866](https://github.com/416rehman/Guardrails/issues/866)) ([a4cf73e](https://github.com/416rehman/Guardrails/commit/a4cf73e642a884ab90a5ab174ac4d45a6d8f3ad3))
* **enrol:** place online keys at server init and drop fleet fallback ([#1359](https://github.com/416rehman/Guardrails/issues/1359)) ([2090554](https://github.com/416rehman/Guardrails/commit/20905545f5cc0c1aa62a64f81adc400f53913753))
* **health:** register sensor coverage health codes and tokens ([#1301](https://github.com/416rehman/Guardrails/issues/1301)) ([d690ef0](https://github.com/416rehman/Guardrails/commit/d690ef00d2e39679dd6752ed6fc8e158553d95cc))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **lake:** compressed, indexed Parquet on DataFusion for traces ([#1322](https://github.com/416rehman/Guardrails/issues/1322)) ([e3fe4fb](https://github.com/416rehman/Guardrails/commit/e3fe4fb92e5274c45e8565cedadc921f6a71ad2d))
* **packaging:** per-user MSIX bundle for the Windows User profile ([#1193](https://github.com/416rehman/Guardrails/issues/1193)) ([86ce9d0](https://github.com/416rehman/Guardrails/commit/86ce9d04432b25f4d9e84e9c1c67f8f2776c949a))
* **policy:** give policy MCP identity and approval, ship allow-list ([#1344](https://github.com/416rehman/Guardrails/issues/1344)) ([74e9083](https://github.com/416rehman/Guardrails/commit/74e908317bf28374369d3c79b345f0d66d9c6ea4))
* **release:** publish TUF binaries targets for self-updating installs ([#1177](https://github.com/416rehman/Guardrails/issues/1177)) ([e931d7e](https://github.com/416rehman/Guardrails/commit/e931d7efd8d83ed4bb840e4a54752b48b345e158))
* **server:** keep the cluster lake in S3 and migrate lakes into it ([#1276](https://github.com/416rehman/Guardrails/issues/1276)) ([952418a](https://github.com/416rehman/Guardrails/commit/952418a0e07c507d5d8738bbd9df04b34d3cd0c9))
* **store-local:** workspace snapshot retention and session-start copy ([#1346](https://github.com/416rehman/Guardrails/issues/1346)) ([fd6e03f](https://github.com/416rehman/Guardrails/commit/fd6e03fd79ee95a7683aa4cffead39545fdb20d8))
* **updater:** hold the journal key in the TPM or Secure Enclave ([#900](https://github.com/416rehman/Guardrails/issues/900)) ([b1b9a18](https://github.com/416rehman/Guardrails/commit/b1b9a18d7c811032db507a62fb67edbd0c365d17))
* **wire:** report version, stale bundle, packs and Mode in status ([#1307](https://github.com/416rehman/Guardrails/issues/1307)) ([dd9177c](https://github.com/416rehman/Guardrails/commit/dd9177c913eff5839a950046d03f5959b3253650))


### Bug Fixes

* **agents:** start the opencode hook without a shell ([#1243](https://github.com/416rehman/Guardrails/issues/1243)) ([f9673ff](https://github.com/416rehman/Guardrails/commit/f9673ff322a5510ed0a01dabaf66ba6ff08b8e0a))
* **approvals:** show when a local approval request comes from a sandboxed process ([#1388](https://github.com/416rehman/Guardrails/issues/1388)) ([565c213](https://github.com/416rehman/Guardrails/commit/565c21302e3ead416c2b297c500c7989bc8f7b13))
* **cli:** scope hook install dry-run preview to hook changes ([#1375](https://github.com/416rehman/Guardrails/issues/1375)) ([2a10ba0](https://github.com/416rehman/Guardrails/commit/2a10ba0690aaee7bd4626bb53d684e00f365d1c7))
* **intel:** add ecosystem comparators, resilient STIX, and CLI ([#1384](https://github.com/416rehman/Guardrails/issues/1384)) ([833a8ed](https://github.com/416rehman/Guardrails/commit/833a8ed58564709147ec690c20951d5a8f6ee9a7))
* **operator:** own database role and an external audit anchor ([#1270](https://github.com/416rehman/Guardrails/issues/1270)) ([873cfd9](https://github.com/416rehman/Guardrails/commit/873cfd957329e70c897d763ff6cdb423ec58e593))
* **policy:** enforce protected-path policy on search and shell reads ([#1340](https://github.com/416rehman/Guardrails/issues/1340)) ([df063d5](https://github.com/416rehman/Guardrails/commit/df063d5249220663406342a01aec7efa14b29944))
* **server:** give operator_kv its own Postgres role and grants ([#1256](https://github.com/416rehman/Guardrails/issues/1256)) ([b3ae17a](https://github.com/416rehman/Guardrails/commit/b3ae17a9bfbca5685ebbb6c8d48c716e1f20f020))
* **server:** hold signing key and lake KEK in the Keys back end ([#1254](https://github.com/416rehman/Guardrails/issues/1254)) ([576aebe](https://github.com/416rehman/Guardrails/commit/576aebeba1b0b23110aacc20f2059dafad1767b7))
* **session:** bind session state and peer checks to process tree ([#1062](https://github.com/416rehman/Guardrails/issues/1062)) ([b4d8cc6](https://github.com/416rehman/Guardrails/commit/b4d8cc6851196b493a6af80990af2444ae56b56e))
* **update:** enforce persisted TUF watermarks and staging ([#1139](https://github.com/416rehman/Guardrails/issues/1139)) ([02ffd29](https://github.com/416rehman/Guardrails/commit/02ffd29ccb1155a1518e29921af367a629ee105f))
* **web:** rename retire handler in the device retire dialog ([#1211](https://github.com/416rehman/Guardrails/issues/1211)) ([fa5b067](https://github.com/416rehman/Guardrails/commit/fa5b0670c5f73cd4463eff189c25edde69eae2b4))
