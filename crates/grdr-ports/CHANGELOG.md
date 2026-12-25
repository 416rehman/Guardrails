# Changelog

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-ports-v0.1.0...grdr-ports-v0.1.1) (2026-12-25)


### Features

* **ai:** org judge port, adapters, settings, and verdict cache ([#1334](https://github.com/416rehman/Guardrails/issues/1334)) ([0e06a92](https://github.com/416rehman/Guardrails/commit/0e06a927d59041d0b8a689b0ea924e8b8e9951ab))
* **daemon:** scan agents and send the real inventory to the server ([#1214](https://github.com/416rehman/Guardrails/issues/1214)) ([5a14c00](https://github.com/416rehman/Guardrails/commit/5a14c00627a305763441a56191b7b0f165c2198a))
* **kit:** add grdr-kit core runtime and closure checks ([#1162](https://github.com/416rehman/Guardrails/issues/1162)) ([ae3ec9b](https://github.com/416rehman/Guardrails/commit/ae3ec9b967ae20c7cfa5d19455b2fd15056fa485))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **lake:** compressed, indexed Parquet on DataFusion for traces ([#1322](https://github.com/416rehman/Guardrails/issues/1322)) ([e3fe4fb](https://github.com/416rehman/Guardrails/commit/e3fe4fb92e5274c45e8565cedadc921f6a71ad2d))
* **release:** publish TUF binaries targets for self-updating installs ([#1177](https://github.com/416rehman/Guardrails/issues/1177)) ([e931d7e](https://github.com/416rehman/Guardrails/commit/e931d7efd8d83ed4bb840e4a54752b48b345e158))
* **workspace:** add CoW snapshot store with freeze and restore ([#1342](https://github.com/416rehman/Guardrails/issues/1342)) ([e11394c](https://github.com/416rehman/Guardrails/commit/e11394cf25d2c7f9aaa9ae29145fcbadd03d2a08))


### Bug Fixes

* **agents:** start the opencode hook without a shell ([#1243](https://github.com/416rehman/Guardrails/issues/1243)) ([f9673ff](https://github.com/416rehman/Guardrails/commit/f9673ff322a5510ed0a01dabaf66ba6ff08b8e0a))
* **comply:** pin overdue holds and enforce works-council quorum ([#1390](https://github.com/416rehman/Guardrails/issues/1390)) ([80f4d4a](https://github.com/416rehman/Guardrails/commit/80f4d4aa353da85319eb1e3b86c0c4759cf0b47f))
* **discovery:** inventory plugin, managed and workspace skills ([#1345](https://github.com/416rehman/Guardrails/issues/1345)) ([f022dc2](https://github.com/416rehman/Guardrails/commit/f022dc2e718bf2396f48b35aeda906999ce1c451))
* **operator:** own database role and an external audit anchor ([#1270](https://github.com/416rehman/Guardrails/issues/1270)) ([873cfd9](https://github.com/416rehman/Guardrails/commit/873cfd957329e70c897d763ff6cdb423ec58e593))
* **server:** give operator_kv its own Postgres role and grants ([#1256](https://github.com/416rehman/Guardrails/issues/1256)) ([b3ae17a](https://github.com/416rehman/Guardrails/commit/b3ae17a9bfbca5685ebbb6c8d48c716e1f20f020))
