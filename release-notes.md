Release pull request from release-please. It is squash-merged like any other pull request; release-please then creates the tags and GitHub releases, and the release workflow signs and attests the artefacts.
---


<details><summary>grdr: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-v0.1.0...grdr-v0.1.1) (2026-12-25)


### Features

* **ai:** org judge port, adapters, settings, and verdict cache ([#1334](https://github.com/416rehman/Guardrails/issues/1334)) ([0e06a92](https://github.com/416rehman/Guardrails/commit/0e06a927d59041d0b8a689b0ea924e8b8e9951ab))
* **airgap:** export and import signed organisation policy bundles ([#1318](https://github.com/416rehman/Guardrails/issues/1318)) ([a6ec6b2](https://github.com/416rehman/Guardrails/commit/a6ec6b29c5580815e031d84d559c39b867e78d45))
* **airgap:** hold root threshold keys through the Keys port ([#1252](https://github.com/416rehman/Guardrails/issues/1252)) ([98c54aa](https://github.com/416rehman/Guardrails/commit/98c54aa7e1485102c94b1f91dc857716601488de))
* **attribution:** add shared-host harness and catalogue scopes ([#1383](https://github.com/416rehman/Guardrails/issues/1383)) ([1c80a6c](https://github.com/416rehman/Guardrails/commit/1c80a6cbc0904fcc79fe1a6de6b347d7e34f5a83))
* **auth:** permission catalogue with built-in and custom roles ([#868](https://github.com/416rehman/Guardrails/issues/868)) ([f0568b1](https://github.com/416rehman/Guardrails/commit/f0568b138efae9cca112e0389525ffac697e664d))
* **browser:** native messaging host with event outbox and reconnect ([#1250](https://github.com/416rehman/Guardrails/issues/1250)) ([3ade7ee](https://github.com/416rehman/Guardrails/commit/3ade7ee8bfa57d6935a1903a7b19b0ee0bfb1e9b))
* **cli:** add grdr server lake rebuild --org &lt;id&gt; ([#1192](https://github.com/416rehman/Guardrails/issues/1192)) ([4c34104](https://github.com/416rehman/Guardrails/commit/4c34104dcac1681babb46570574a941fd1ac114f))
* **cli:** grdr init sets up every found agent in one confirmed step ([#1465](https://github.com/416rehman/Guardrails/issues/1465)) ([340f673](https://github.com/416rehman/Guardrails/commit/340f6736254098d999553095a40de97c804c1697))
* **cli:** grdr restore command for workspace snapshots ([#1348](https://github.com/416rehman/Guardrails/issues/1348)) ([612257b](https://github.com/416rehman/Guardrails/commit/612257b91c3fc5fe08a3d6bf7356744e8acc8388))
* **daemon:** scan agents and send the real inventory to the server ([#1214](https://github.com/416rehman/Guardrails/issues/1214)) ([5a14c00](https://github.com/416rehman/Guardrails/commit/5a14c00627a305763441a56191b7b0f165c2198a))
* **daemon:** verify fleet key against pinned deployment root ([#1353](https://github.com/416rehman/Guardrails/issues/1353)) ([9c26c87](https://github.com/416rehman/Guardrails/commit/9c26c87ed426637fd3a2914a066006a25026d124))
* **deploy:** package WSL plug-in, AMSI provider and guest helper in MSI ([#1282](https://github.com/416rehman/Guardrails/issues/1282)) ([182ef0b](https://github.com/416rehman/Guardrails/commit/182ef0b9369a91ce45333666e72c08b66e437a3c))
* **deploy:** silent installs read one install settings file and enrol ([#1229](https://github.com/416rehman/Guardrails/issues/1229)) ([3beda78](https://github.com/416rehman/Guardrails/commit/3beda780d55e3f72c26bfcbe03321e9d66e1305e))
* **detect:** label sessions by content source and MCP responses ([#1339](https://github.com/416rehman/Guardrails/issues/1339)) ([0e1de0e](https://github.com/416rehman/Guardrails/commit/0e1de0e479021a6cf47c58c985763b8fd2037754))
* **detect:** run the signed detection pack on the server ([#1234](https://github.com/416rehman/Guardrails/issues/1234)) ([375cb3d](https://github.com/416rehman/Guardrails/commit/375cb3d14e4557a2e771932bfae9fb8fa8c85ab5))
* **detect:** scoped, expiring suppressions and typed rule tunables ([#1362](https://github.com/416rehman/Guardrails/issues/1362)) ([d1336df](https://github.com/416rehman/Guardrails/commit/d1336dfd501b7c7a4b6893b48b2face17bbf6e10))
* **dev:** let merge trains rebuild conflicting generated files ([986ae5a](https://github.com/416rehman/Guardrails/commit/986ae5a94691baf327f3dcaf7ff3e63516ffed99))
* **dev:** merge train that tests ready PRs together in one CI run ([2370ec4](https://github.com/416rehman/Guardrails/commit/2370ec4b054b40e8682c50936574ec74efd36937))
* **dev:** rebuild generated files to clear PR conflicts ([8eb013f](https://github.com/416rehman/Guardrails/commit/8eb013fd5da745e62e777819a6014b3957bfa648))
* **enrol:** let workloads and attested machines join by rule ([#1204](https://github.com/416rehman/Guardrails/issues/1204)) ([b5a8de4](https://github.com/416rehman/Guardrails/commit/b5a8de49e1b75111456d5767f4f33e873c334474))
* **enrol:** make grdr join enrol the machine end to end ([#866](https://github.com/416rehman/Guardrails/issues/866)) ([a4cf73e](https://github.com/416rehman/Guardrails/commit/a4cf73e642a884ab90a5ab174ac4d45a6d8f3ad3))
* **enrol:** place online keys at server init and drop fleet fallback ([#1359](https://github.com/416rehman/Guardrails/issues/1359)) ([2090554](https://github.com/416rehman/Guardrails/commit/20905545f5cc0c1aa62a64f81adc400f53913753))
* **fleet:** rotate check-in keys with a fleet-signed statement ([#1264](https://github.com/416rehman/Guardrails/issues/1264)) ([228ec97](https://github.com/416rehman/Guardrails/commit/228ec973ae72b7fe3b84efe83fdc7b154edae5cd))
* **health:** register sensor coverage health codes and tokens ([#1301](https://github.com/416rehman/Guardrails/issues/1301)) ([d690ef0](https://github.com/416rehman/Guardrails/commit/d690ef00d2e39679dd6752ed6fc8e158553d95cc))
* **integrations:** per-organisation credentials and bounce lists ([#1233](https://github.com/416rehman/Guardrails/issues/1233)) ([76e2c54](https://github.com/416rehman/Guardrails/commit/76e2c545fc471b9000ba84704b4c937db7e60bc3))
* **intel:** signed organisation intel packs ([#1093](https://github.com/416rehman/Guardrails/issues/1093)) ([686165a](https://github.com/416rehman/Guardrails/commit/686165ad54ff05330d1a115a06782f58fbeab699))
* **interface:** entity, action and shortcut registries ([#1473](https://github.com/416rehman/Guardrails/issues/1473)) ([6c40492](https://github.com/416rehman/Guardrails/commit/6c40492e49e55a986a82d13c1360424b59b2290d))
* **kit:** add grdr-kit core runtime and closure checks ([#1162](https://github.com/416rehman/Guardrails/issues/1162)) ([ae3ec9b](https://github.com/416rehman/Guardrails/commit/ae3ec9b967ae20c7cfa5d19455b2fd15056fa485))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **lake:** compressed, indexed Parquet on DataFusion for traces ([#1322](https://github.com/416rehman/Guardrails/issues/1322)) ([e3fe4fb](https://github.com/416rehman/Guardrails/commit/e3fe4fb92e5274c45e8565cedadc921f6a71ad2d))
* **operator:** health-gated apply, settings snapshot, no-content lint ([#1273](https://github.com/416rehman/Guardrails/issues/1273)) ([88643a2](https://github.com/416rehman/Guardrails/commit/88643a22106af5053e9d8e3a79e8645ef10bb42f))
* **packaging:** per-user MSIX bundle for the Windows User profile ([#1193](https://github.com/416rehman/Guardrails/issues/1193)) ([86ce9d0](https://github.com/416rehman/Guardrails/commit/86ce9d04432b25f4d9e84e9c1c67f8f2776c949a))
* **policy:** add Cedar v1alpha2 ScheduleContext from schedule windows ([#1253](https://github.com/416rehman/Guardrails/issues/1253)) ([93a3359](https://github.com/416rehman/Guardrails/commit/93a33591720429d733d58b03ba393c3517c51c04))
* **policy:** give policy MCP identity and approval, ship allow-list ([#1344](https://github.com/416rehman/Guardrails/issues/1344)) ([74e9083](https://github.com/416rehman/Guardrails/commit/74e908317bf28374369d3c79b345f0d66d9c6ea4))
* **policy:** judge shell and tool-server actions by their effects ([#1258](https://github.com/416rehman/Guardrails/issues/1258)) ([eb05d72](https://github.com/416rehman/Guardrails/commit/eb05d727292e2c90f3ff69ebc4dcfe6f6bd572e4))
* **release:** publish TUF binaries targets for self-updating installs ([#1177](https://github.com/416rehman/Guardrails/issues/1177)) ([e931d7e](https://github.com/416rehman/Guardrails/commit/e931d7efd8d83ed4bb840e4a54752b48b345e158))
* **run:** hand the proxy trust bundle to sessions and report steering ([#1284](https://github.com/416rehman/Guardrails/issues/1284)) ([ef4ca6c](https://github.com/416rehman/Guardrails/commit/ef4ca6cff2710ed5a7f7bacede9c8ec4bd350c06))
* **scim:** filter, PATCH and discovery for Okta and Entra ([#1235](https://github.com/416rehman/Guardrails/issues/1235)) ([17f98b0](https://github.com/416rehman/Guardrails/commit/17f98b0fe0383c45a674ea0dbd4bd3438c0e51b0))
* **sensor-windows:** stream WSL guest telemetry after enrolment ([#1351](https://github.com/416rehman/Guardrails/issues/1351)) ([89e4230](https://github.com/416rehman/Guardrails/commit/89e4230616484de84a87f098da16d9e0a4e7a280))
* **server:** --target split, tier runtimes, cell router, benchmarks ([#1255](https://github.com/416rehman/Guardrails/issues/1255)) ([256d038](https://github.com/416rehman/Guardrails/commit/256d0383d968fdb7d085aa6131d4815c532ceb44))
* **server:** configured allowed origins for browser API clients ([#1223](https://github.com/416rehman/Guardrails/issues/1223)) ([ed29f93](https://github.com/416rehman/Guardrails/commit/ed29f93ad00acd845019303f68393703eca81890))
* **server:** enforce device PoP and TPM/Apple residency on enrolment ([#1378](https://github.com/416rehman/Guardrails/issues/1378)) ([1cf5b13](https://github.com/416rehman/Guardrails/commit/1cf5b135670820545def28575c42c2664d82ddfa))
* **server:** keep the cluster lake in S3 and migrate lakes into it ([#1276](https://github.com/416rehman/Guardrails/issues/1276)) ([952418a](https://github.com/416rehman/Guardrails/commit/952418a0e07c507d5d8738bbd9df04b34d3cd0c9))
* **server:** one documented table of standards-fixed HTTP routes ([#1142](https://github.com/416rehman/Guardrails/issues/1142)) ([0571333](https://github.com/416rehman/Guardrails/commit/0571333947ebb8097c5869b558edb9b17623fdf0))
* **server:** sign check-in replies with the certified fleet key ([#1305](https://github.com/416rehman/Guardrails/issues/1305)) ([97b239e](https://github.com/416rehman/Guardrails/commit/97b239ecdce8a987cfa809e6b46be30567e14af4))
* **store-local:** workspace snapshot retention and session-start copy ([#1346](https://github.com/416rehman/Guardrails/issues/1346)) ([fd6e03f](https://github.com/416rehman/Guardrails/commit/fd6e03fd79ee95a7683aa4cffead39545fdb20d8))
* **tenancy:** service accounts with runtime roles and tokens ([#1201](https://github.com/416rehman/Guardrails/issues/1201)) ([85d01af](https://github.com/416rehman/Guardrails/commit/85d01afcf039fff7e98e8afbc8f1ed1acf6121e7))
* **ui-model:** shared Lens model and filter parser for web and desktop ([#1325](https://github.com/416rehman/Guardrails/issues/1325)) ([6fb6635](https://github.com/416rehman/Guardrails/commit/6fb6635794a7c7bc97805bbfcdac238a2bae2595))
* **updater:** hold the journal key in the TPM or Secure Enclave ([#900](https://github.com/416rehman/Guardrails/issues/900)) ([b1b9a18](https://github.com/416rehman/Guardrails/commit/b1b9a18d7c811032db507a62fb67edbd0c365d17))
* **web:** register approval passkeys in the console ([#1182](https://github.com/416rehman/Guardrails/issues/1182)) ([0678b55](https://github.com/416rehman/Guardrails/commit/0678b55c52f584ff493823d9b7f2f2a3ebd51c8f))
* **windows:** isolate daemon child tokens, mitigations, and WFP ([#1341](https://github.com/416rehman/Guardrails/issues/1341)) ([d00f17e](https://github.com/416rehman/Guardrails/commit/d00f17e25ec6c8550f8e72d7b8c2718a99e84c73))
* **wire:** report version, stale bundle, packs and Mode in status ([#1307](https://github.com/416rehman/Guardrails/issues/1307)) ([dd9177c](https://github.com/416rehman/Guardrails/commit/dd9177c913eff5839a950046d03f5959b3253650))
* **workspace:** add CoW snapshot store with freeze and restore ([#1342](https://github.com/416rehman/Guardrails/issues/1342)) ([e11394c](https://github.com/416rehman/Guardrails/commit/e11394cf25d2c7f9aaa9ae29145fcbadd03d2a08))


### Bug Fixes

* **agents:** give each skill a stable id and count it once ([#1300](https://github.com/416rehman/Guardrails/issues/1300)) ([55922ba](https://github.com/416rehman/Guardrails/commit/55922bac090ee8ce76745147c9d761eeb4893010))
* **agents:** start the opencode hook without a shell ([#1243](https://github.com/416rehman/Guardrails/issues/1243)) ([f9673ff](https://github.com/416rehman/Guardrails/commit/f9673ff322a5510ed0a01dabaf66ba6ff08b8e0a))
* **analyze:** connect host, content, and decode facts to signals ([#1337](https://github.com/416rehman/Guardrails/issues/1337)) ([25f0458](https://github.com/416rehman/Guardrails/commit/25f04588556184b9566929c74254ead605facf02))
* **approvals:** enforce step-up grade, quorum and signing ([#1391](https://github.com/416rehman/Guardrails/issues/1391)) ([9d319d5](https://github.com/416rehman/Guardrails/commit/9d319d526b0ca7464562c0b0386bd777df95a5bd))
* **approvals:** show when a local approval request comes from a sandboxed process ([#1388](https://github.com/416rehman/Guardrails/issues/1388)) ([565c213](https://github.com/416rehman/Guardrails/commit/565c21302e3ead416c2b297c500c7989bc8f7b13))
* **broker:** verify providers, fail closed, and wire reconcile ([#1387](https://github.com/416rehman/Guardrails/issues/1387)) ([5c4f9b4](https://github.com/416rehman/Guardrails/commit/5c4f9b4dfc229fd6c2a2b9911beb0865f1655d77))
* **ci:** bump saml-rs and wasmtime, fix deploy-pages pin and gitleaks ([#1168](https://github.com/416rehman/Guardrails/issues/1168)) ([6300b67](https://github.com/416rehman/Guardrails/commit/6300b6758608e94f70f1165e533e3045e538a22b))
* **ci:** classify gh release view failures in install_tool ([#1369](https://github.com/416rehman/Guardrails/issues/1369)) ([a125c32](https://github.com/416rehman/Guardrails/commit/a125c327cd917910d5ab9a305a76f01a718ed602))
* **ci:** drop unused edited trigger from docs.yml ([#1372](https://github.com/416rehman/Guardrails/issues/1372)) ([e628e2f](https://github.com/416rehman/Guardrails/commit/e628e2f9a29babf0f491c9678fbd957b1c15e044))
* **ci:** give cargo-deny its toolchain through rust-version ([#1482](https://github.com/416rehman/Guardrails/issues/1482)) ([b85c49a](https://github.com/416rehman/Guardrails/commit/b85c49ad82937fd4fcfd192dbd630ec9a8e61a61))
* **ci:** give the DAST server build time to finish ([#1411](https://github.com/416rehman/Guardrails/issues/1411)) ([#1413](https://github.com/416rehman/Guardrails/issues/1413)) ([2f689d7](https://github.com/416rehman/Guardrails/commit/2f689d7473647d07a291ce7f38af2db35cc706fd))
* **ci:** split fips tests, drop debuginfo, unserialize branch checks ([#1406](https://github.com/416rehman/Guardrails/issues/1406)) ([4dae79d](https://github.com/416rehman/Guardrails/commit/4dae79def5d0fb353566696eb88152edf88a1c87))
* **cli:** scope hook install dry-run preview to hook changes ([#1375](https://github.com/416rehman/Guardrails/issues/1375)) ([2a10ba0](https://github.com/416rehman/Guardrails/commit/2a10ba0690aaee7bd4626bb53d684e00f365d1c7))
* **comply:** pin overdue holds and enforce works-council quorum ([#1390](https://github.com/416rehman/Guardrails/issues/1390)) ([80f4d4a](https://github.com/416rehman/Guardrails/commit/80f4d4aa353da85319eb1e3b86c0c4759cf0b47f))
* **conformance:** load essentials pack.toml declared_reads ([#1366](https://github.com/416rehman/Guardrails/issues/1366)) ([2e419ea](https://github.com/416rehman/Guardrails/commit/2e419ea27fcb3416851b78ef30be18938b64e778))
* **connect:** unique deployment keys with one install profile type ([#1236](https://github.com/416rehman/Guardrails/issues/1236)) ([f9e0a79](https://github.com/416rehman/Guardrails/commit/f9e0a793dc16ba04c293505f8c6bdc8ab79134ed))
* **console:** add dry-run policy tester that records nothing ([#1371](https://github.com/416rehman/Guardrails/issues/1371)) ([cb89c9b](https://github.com/416rehman/Guardrails/commit/cb89c9b8b50db1f994abcf1e2ec04c8d8e6736b1))
* **console:** align passkey quorum dialogs and error isolation ([#1158](https://github.com/416rehman/Guardrails/issues/1158)) ([cced635](https://github.com/416rehman/Guardrails/commit/cced63539c0188a98dc098667a745728841ef5a8))
* **console:** live updates that reconnect, resume and catch up ([#1323](https://github.com/416rehman/Guardrails/issues/1323)) ([4bf182f](https://github.com/416rehman/Guardrails/commit/4bf182f45d688b250891b830abab984abbd88196))
* **console:** one setup checklist that shows real progress ([#1194](https://github.com/416rehman/Guardrails/issues/1194)) ([7af60f9](https://github.com/416rehman/Guardrails/commit/7af60f96215adc192f9658e04209557332254d4d))
* **console:** server-side inventory totals and protection counts ([#1310](https://github.com/416rehman/Guardrails/issues/1310)) ([45667bf](https://github.com/416rehman/Guardrails/commit/45667bf7745ebe37e66723c1192979b776bb308a))
* **core:** compare the latency test's median with the hook budget ([#1500](https://github.com/416rehman/Guardrails/issues/1500)) ([c802dc8](https://github.com/416rehman/Guardrails/commit/c802dc8628a4294d15fe469ee59108c29f292cbf))
* **daemon:** attribute offline hook records and report the gap ([#1280](https://github.com/416rehman/Guardrails/issues/1280)) ([6901c16](https://github.com/416rehman/Guardrails/commit/6901c1678ef899dabf94a94c7fc53b066ee27d14))
* **daemon:** preserve intermediate ancestors in multi-hop trees ([#1159](https://github.com/416rehman/Guardrails/issues/1159)) ([f6b3afa](https://github.com/416rehman/Guardrails/commit/f6b3afa4f06705561bf1a77b47a0d8761208030f))
* **daemon:** stage protected-engine test daemons by hard link ([#1174](https://github.com/416rehman/Guardrails/issues/1174)) ([05683e4](https://github.com/416rehman/Guardrails/commit/05683e4340b6fe37ef915fddd74305b73c0e27d8))
* **deploy:** align install-smoke choose with hook contract ([#1357](https://github.com/416rehman/Guardrails/issues/1357)) ([643f1c7](https://github.com/416rehman/Guardrails/commit/643f1c7c00bba1561fad9a9957ec4f269e39f685))
* **deploy:** align QA scripts with Claude reply denials ([#1360](https://github.com/416rehman/Guardrails/issues/1360)) ([0057c6e](https://github.com/416rehman/Guardrails/commit/0057c6ed9b3c60e4094ef5374d64eb096905bc04))
* **deps:** bump @ui-sdk/core from 0.1.0-beta.24 to 0.1.0-beta.25 in /web ([#1156](https://github.com/416rehman/Guardrails/issues/1156)) ([2b5574b](https://github.com/416rehman/Guardrails/commit/2b5574babcd8786381716fe4d616e33be8521ba9))
* **deps:** bump @ui-sdk/core from 0.1.0-beta.25 to 0.1.0-beta.26 in /web ([#1401](https://github.com/416rehman/Guardrails/issues/1401)) ([92746f2](https://github.com/416rehman/Guardrails/commit/92746f20adaf018f4a44148311f8e96a63514764))
* **deps:** bump @ui-sdk/react in /web ([#1402](https://github.com/416rehman/Guardrails/issues/1402)) ([9221b54](https://github.com/416rehman/Guardrails/commit/9221b54963fb33b57011b21e0ffc211bb464529c))
* **deps:** bump the npm group across 1 directory with 2 updates ([#1410](https://github.com/416rehman/Guardrails/issues/1410)) ([ba8fe8a](https://github.com/416rehman/Guardrails/commit/ba8fe8aec230c7ac4d1f7f38f072c7d532651b6b))
* **deps:** bump the npm group across 1 directory with 6 updates ([#1165](https://github.com/416rehman/Guardrails/issues/1165)) ([e47da84](https://github.com/416rehman/Guardrails/commit/e47da8453dbde775fadef54fef94b2f61b04bada))
* **deps:** bump the npm group in /web with 5 updates ([#1400](https://github.com/416rehman/Guardrails/issues/1400)) ([aa494be](https://github.com/416rehman/Guardrails/commit/aa494be84603becafd19767ac8a917db3b206524))
* **deps:** override parse5 to &gt;=8.1.1 ([#1404](https://github.com/416rehman/Guardrails/issues/1404)) ([12ecddd](https://github.com/416rehman/Guardrails/commit/12ecddd2af032ec07c21fba14b332e71d938767d))
* **deps:** time-box the domutils scan exception to dev tooling ([#1464](https://github.com/416rehman/Guardrails/issues/1464)) ([2b087d0](https://github.com/416rehman/Guardrails/commit/2b087d098da6128d3d6e2e2f75949760d879139f))
* **dev:** add licence headers to the generated-file resolver ([cbad5ac](https://github.com/416rehman/Guardrails/commit/cbad5ac0873fb374a39dbcf23510a974114e4988))
* **dev:** clean a slot's path crates when it switches worktree ([0f75a43](https://github.com/416rehman/Guardrails/commit/0f75a43ea183427217b758e81f6c04669fa8a245))
* **dev:** ignore cancelled jobs of a run a newer run replaced ([5b3369e](https://github.com/416rehman/Guardrails/commit/5b3369eb415b1c65f720139e67430085cb1679e2))
* **dev:** keep draft pull requests out of merge trains ([feaea86](https://github.com/416rehman/Guardrails/commit/feaea86498db7ea567fe33d1561ca6683850a885))
* **dev:** prefer newer origin/main over stale origin/latest-main ([1ba4950](https://github.com/416rehman/Guardrails/commit/1ba4950eb9a0b2e22be23b440e7cfcdee970eff9))
* **dev:** skip release-please and dependabot PRs in merge-queue ([6af684b](https://github.com/416rehman/Guardrails/commit/6af684b3c361c5c08f868ad5364fd7de5defc2e1))
* **discovery:** inventory plugin, managed and workspace skills ([#1345](https://github.com/416rehman/Guardrails/issues/1345)) ([f022dc2](https://github.com/416rehman/Guardrails/commit/f022dc2e718bf2396f48b35aeda906999ce1c451))
* **egress:** retry 425 and parse Retry-After HTTP dates ([#1349](https://github.com/416rehman/Guardrails/issues/1349)) ([186619a](https://github.com/416rehman/Guardrails/commit/186619afa393df062d9c1d36a7b95f278c3dde1e))
* **helm:** unify server secret, stamp digests, and add chart checks ([#1352](https://github.com/416rehman/Guardrails/issues/1352)) ([e685c13](https://github.com/416rehman/Guardrails/commit/e685c139eb573cd0527aa62f99fc6e0c16430000))
* **hooks:** exempt release-please notes branch ([3a2baa2](https://github.com/416rehman/Guardrails/commit/3a2baa2df50bae572b407bec0ff813f4d71d8e24))
* **intel:** add ecosystem comparators, resilient STIX, and CLI ([#1384](https://github.com/416rehman/Guardrails/issues/1384)) ([833a8ed](https://github.com/416rehman/Guardrails/commit/833a8ed58564709147ec690c20951d5a8f6ee9a7))
* **keys:** retry lookup after concurrent local root reload ([#1333](https://github.com/416rehman/Guardrails/issues/1333)) ([b8f1e87](https://github.com/416rehman/Guardrails/commit/b8f1e877261bfba0c55a93f0e7f026199ac5b8b1))
* **lake:** rebuild a segment with a lost blob from the archive ([#1183](https://github.com/416rehman/Guardrails/issues/1183)) ([7118cbd](https://github.com/416rehman/Guardrails/commit/7118cbd25d0f4516bc0894334c6baef150136a6a))
* **mcp:** mediate server requests across stdio batches and HTTP JSON ([#1155](https://github.com/416rehman/Guardrails/issues/1155)) ([bf699de](https://github.com/416rehman/Guardrails/commit/bf699de901ad8ef34f8d0e5c7305a2ab324f3065))
* **messages:** use plain offline reasons across brokers ([#1382](https://github.com/416rehman/Guardrails/issues/1382)) ([43df8ae](https://github.com/416rehman/Guardrails/commit/43df8aeec4c15f2d0b20f4a2f13e85747f8c2cb3))
* **operator:** own database role and an external audit anchor ([#1270](https://github.com/416rehman/Guardrails/issues/1270)) ([873cfd9](https://github.com/416rehman/Guardrails/commit/873cfd957329e70c897d763ff6cdb423ec58e593))
* **operator:** real upgrade preflight, health and backup state ([#1224](https://github.com/416rehman/Guardrails/issues/1224)) ([ce461e3](https://github.com/416rehman/Guardrails/commit/ce461e3baeb0cac42fc66fe420e6fda5fd90f14b))
* **policy:** canonicalize floor matching and lower Cedar list terms ([#1277](https://github.com/416rehman/Guardrails/issues/1277)) ([83aacd2](https://github.com/416rehman/Guardrails/commit/83aacd26a3b66052fec38a4e1d359317e4177f22))
* **policy:** enforce protected-path policy on search and shell reads ([#1340](https://github.com/416rehman/Guardrails/issues/1340)) ([df063d5](https://github.com/416rehman/Guardrails/commit/df063d5249220663406342a01aec7efa14b29944))
* **release:** break grdr-keys self-cycle and bound release-please scan ([#1141](https://github.com/416rehman/Guardrails/issues/1141)) ([a1fe092](https://github.com/416rehman/Guardrails/commit/a1fe09291bc4751fd84a03bca1c2d462560e3fe3))
* **release:** give the Node signature check time on busy runners ([#1512](https://github.com/416rehman/Guardrails/issues/1512)) ([56869b4](https://github.com/416rehman/Guardrails/commit/56869b40b73b9c076abe5b0ddb2d6f21cf34b8bb))
* **release:** split component_tools.py under 500 code lines ([#1397](https://github.com/416rehman/Guardrails/issues/1397)) ([d6f7a0f](https://github.com/416rehman/Guardrails/commit/d6f7a0f4fa26870cea3067dbebc005ad8e0616e6))
* **sensor-macos:** add per-user homes, tier1 children and xpc seam ([#1385](https://github.com/416rehman/Guardrails/issues/1385)) ([d9a1ae9](https://github.com/416rehman/Guardrails/commit/d9a1ae96f4635e3f63aa038d1d162cc6c5a25f01))
* **server:** give operator_kv its own Postgres role and grants ([#1256](https://github.com/416rehman/Guardrails/issues/1256)) ([b3ae17a](https://github.com/416rehman/Guardrails/commit/b3ae17a9bfbca5685ebbb6c8d48c716e1f20f020))
* **server:** hold signing key and lake KEK in the Keys back end ([#1254](https://github.com/416rehman/Guardrails/issues/1254)) ([576aebe](https://github.com/416rehman/Guardrails/commit/576aebeba1b0b23110aacc20f2059dafad1767b7))
* **server:** list real installers and join the configured origin ([#1178](https://github.com/416rehman/Guardrails/issues/1178)) ([3f1dca4](https://github.com/416rehman/Guardrails/commit/3f1dca453075a7dfa0527c8d5010def101dabd82))
* **server:** server-checked confirmations for preview, typed and quorum ([#1084](https://github.com/416rehman/Guardrails/issues/1084)) ([60d69f0](https://github.com/416rehman/Guardrails/commit/60d69f0a15eef399698660dc1e142db3d06a1170))
* **server:** validate MCP declared_reads and fail closed on new GitOps packs ([#1389](https://github.com/416rehman/Guardrails/issues/1389)) ([449d408](https://github.com/416rehman/Guardrails/commit/449d4087ec6ad30e3b8d1e2b4d3864eaab56c079))
* **session:** bind session state and peer checks to process tree ([#1062](https://github.com/416rehman/Guardrails/issues/1062)) ([b4d8cc6](https://github.com/416rehman/Guardrails/commit/b4d8cc6851196b493a6af80990af2444ae56b56e))
* **session:** spill cold lineage and sessions to local store ([#1281](https://github.com/416rehman/Guardrails/issues/1281)) ([db5d7d5](https://github.com/416rehman/Guardrails/commit/db5d7d5beb15b74dad8a8ce41c8780f3569bfb77))
* **terraform:** wire server secrets, OCI chart and cloud fixes ([#1373](https://github.com/416rehman/Guardrails/issues/1373)) ([4a5c4cd](https://github.com/416rehman/Guardrails/commit/4a5c4cdacd092b86fc481ae7d4ef6f41b8ab8a90))
* **update:** enforce persisted TUF watermarks and staging ([#1139](https://github.com/416rehman/Guardrails/issues/1139)) ([02ffd29](https://github.com/416rehman/Guardrails/commit/02ffd29ccb1155a1518e29921af367a629ee105f))
* **web:** localize Support Access UI and add loading, retry, labels ([#1191](https://github.com/416rehman/Guardrails/issues/1191)) ([c544493](https://github.com/416rehman/Guardrails/commit/c544493378a3f035fdbf6d7910efcb2dd886b2c0))
* **web:** rename retire handler in the device retire dialog ([#1211](https://github.com/416rehman/Guardrails/issues/1211)) ([fa5b067](https://github.com/416rehman/Guardrails/commit/fa5b0670c5f73cd4463eff189c25edde69eae2b4))


### Performance Improvements

* **dev:** reuse pooled cargo targets across worktrees ([c60719b](https://github.com/416rehman/Guardrails/commit/c60719bdb6e602e4ce4d1380f045db6927867ad8))
* **dev:** slot affinity, batched merge-queue, dedup web verify ([43a102b](https://github.com/416rehman/Guardrails/commit/43a102bb71f50b9adbde56446136b1fb3fb3c75a))
</details>

<details><summary>chart-grdr-server: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/chart-grdr-server-v0.1.0...chart-grdr-server-v0.1.1) (2026-12-25)


### Features

* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **server:** keep the cluster lake in S3 and migrate lakes into it ([#1276](https://github.com/416rehman/Guardrails/issues/1276)) ([952418a](https://github.com/416rehman/Guardrails/commit/952418a0e07c507d5d8738bbd9df04b34d3cd0c9))


### Bug Fixes

* **helm:** unify server secret, stamp digests, and add chart checks ([#1352](https://github.com/416rehman/Guardrails/issues/1352)) ([e685c13](https://github.com/416rehman/Guardrails/commit/e685c139eb573cd0527aa62f99fc6e0c16430000))
* **operator:** own database role and an external audit anchor ([#1270](https://github.com/416rehman/Guardrails/issues/1270)) ([873cfd9](https://github.com/416rehman/Guardrails/commit/873cfd957329e70c897d763ff6cdb423ec58e593))
* **server:** give operator_kv its own Postgres role and grants ([#1256](https://github.com/416rehman/Guardrails/issues/1256)) ([b3ae17a](https://github.com/416rehman/Guardrails/commit/b3ae17a9bfbca5685ebbb6c8d48c716e1f20f020))
</details>

<details><summary>chart-grdr-node-sensor: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/chart-grdr-node-sensor-v0.1.0...chart-grdr-node-sensor-v0.1.1) (2026-12-25)


### Features

* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))


### Bug Fixes

* **helm:** unify server secret, stamp digests, and add chart checks ([#1352](https://github.com/416rehman/Guardrails/issues/1352)) ([e685c13](https://github.com/416rehman/Guardrails/commit/e685c139eb573cd0527aa62f99fc6e0c16430000))
</details>

<details><summary>tf-aws: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/tf-aws-v0.1.0...tf-aws-v0.1.1) (2026-12-25)


### Features

* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))


### Bug Fixes

* **helm:** unify server secret, stamp digests, and add chart checks ([#1352](https://github.com/416rehman/Guardrails/issues/1352)) ([e685c13](https://github.com/416rehman/Guardrails/commit/e685c139eb573cd0527aa62f99fc6e0c16430000))
* **terraform:** wire server secrets, OCI chart and cloud fixes ([#1373](https://github.com/416rehman/Guardrails/issues/1373)) ([4a5c4cd](https://github.com/416rehman/Guardrails/commit/4a5c4cdacd092b86fc481ae7d4ef6f41b8ab8a90))
</details>

<details><summary>tf-gcp: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/tf-gcp-v0.1.0...tf-gcp-v0.1.1) (2026-12-25)


### Features

* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))


### Bug Fixes

* **helm:** unify server secret, stamp digests, and add chart checks ([#1352](https://github.com/416rehman/Guardrails/issues/1352)) ([e685c13](https://github.com/416rehman/Guardrails/commit/e685c139eb573cd0527aa62f99fc6e0c16430000))
* **terraform:** wire server secrets, OCI chart and cloud fixes ([#1373](https://github.com/416rehman/Guardrails/issues/1373)) ([4a5c4cd](https://github.com/416rehman/Guardrails/commit/4a5c4cdacd092b86fc481ae7d4ef6f41b8ab8a90))
</details>

<details><summary>tf-azure: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/tf-azure-v0.1.0...tf-azure-v0.1.1) (2026-12-25)


### Features

* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))


### Bug Fixes

* **helm:** unify server secret, stamp digests, and add chart checks ([#1352](https://github.com/416rehman/Guardrails/issues/1352)) ([e685c13](https://github.com/416rehman/Guardrails/commit/e685c139eb573cd0527aa62f99fc6e0c16430000))
* **terraform:** wire server secrets, OCI chart and cloud fixes ([#1373](https://github.com/416rehman/Guardrails/issues/1373)) ([4a5c4cd](https://github.com/416rehman/Guardrails/commit/4a5c4cdacd092b86fc481ae7d4ef6f41b8ab8a90))
</details>

<details><summary>grdr-cli: 0.1.1</summary>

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
</details>

<details><summary>grdr-acp: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-agents: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-amsi: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-approve: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-bench: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-blob: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-broker: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-bus-log: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-bus-nats: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-cabi-testkit: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-compat: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-compat-v0.1.0...grdr-compat-v0.1.1) (2026-12-25)


### Features

* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **sensor-windows:** stream WSL guest telemetry after enrolment ([#1351](https://github.com/416rehman/Guardrails/issues/1351)) ([89e4230](https://github.com/416rehman/Guardrails/commit/89e4230616484de84a87f098da16d9e0a4e7a280))


### Bug Fixes

* **operator:** real upgrade preflight, health and backup state ([#1224](https://github.com/416rehman/Guardrails/issues/1224)) ([ce461e3](https://github.com/416rehman/Guardrails/commit/ce461e3baeb0cac42fc66fe420e6fda5fd90f14b))
</details>

<details><summary>grdr-comply: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-conformance: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-core: 0.1.1</summary>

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
</details>

<details><summary>grdr-crypto: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-crypto-v0.1.0...grdr-crypto-v0.1.1) (2026-12-25)


### Features

* **enrol:** make grdr join enrol the machine end to end ([#866](https://github.com/416rehman/Guardrails/issues/866)) ([a4cf73e](https://github.com/416rehman/Guardrails/commit/a4cf73e642a884ab90a5ab174ac4d45a6d8f3ad3))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **updater:** hold the journal key in the TPM or Secure Enclave ([#900](https://github.com/416rehman/Guardrails/issues/900)) ([b1b9a18](https://github.com/416rehman/Guardrails/commit/b1b9a18d7c811032db507a62fb67edbd0c365d17))


### Bug Fixes

* **operator:** own database role and an external audit anchor ([#1270](https://github.com/416rehman/Guardrails/issues/1270)) ([873cfd9](https://github.com/416rehman/Guardrails/commit/873cfd957329e70c897d763ff6cdb423ec58e593))
</details>

<details><summary>grdr-daemon: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-discover: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-egress: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-engine: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-export: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-fastpath: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-fastpath-v0.1.0...grdr-fastpath-v0.1.1) (2026-12-25)


### Features

* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))


### Bug Fixes

* **agents:** start the opencode hook without a shell ([#1243](https://github.com/416rehman/Guardrails/issues/1243)) ([f9673ff](https://github.com/416rehman/Guardrails/commit/f9673ff322a5510ed0a01dabaf66ba6ff08b8e0a))
</details>

<details><summary>grdr-hook: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-hook-capture: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-identity: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-infer: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-integrations: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-intel: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-intel-v0.1.0...grdr-intel-v0.1.1) (2026-12-25)


### Features

* **intel:** signed organisation intel packs ([#1093](https://github.com/416rehman/Guardrails/issues/1093)) ([686165a](https://github.com/416rehman/Guardrails/commit/686165ad54ff05330d1a115a06782f58fbeab699))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))


### Bug Fixes

* **intel:** add ecosystem comparators, resilient STIX, and CLI ([#1384](https://github.com/416rehman/Guardrails/issues/1384)) ([833a8ed](https://github.com/416rehman/Guardrails/commit/833a8ed58564709147ec690c20951d5a8f6ee9a7))
</details>

<details><summary>grdr-interface-gen: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-ipc-os: 0.1.1</summary>

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * grdr-wire bumped from 0.1.0 to 0.1.1
</details>

<details><summary>grdr-jobs: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-keys: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-keys-pkcs11: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-kit: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-lake: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-llm-proto: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-llm-proto-v0.1.0...grdr-llm-proto-v0.1.1) (2026-12-25)


### Features

* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **workspace:** add CoW snapshot store with freeze and restore ([#1342](https://github.com/416rehman/Guardrails/issues/1342)) ([e11394c](https://github.com/416rehman/Guardrails/commit/e11394cf25d2c7f9aaa9ae29145fcbadd03d2a08))


### Bug Fixes

* **session:** bind session state and peer checks to process tree ([#1062](https://github.com/416rehman/Guardrails/issues/1062)) ([b4d8cc6](https://github.com/416rehman/Guardrails/commit/b4d8cc6851196b493a6af80990af2444ae56b56e))
</details>

<details><summary>grdr-mcp: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-mcp-proto: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-mcp-proto-v0.1.0...grdr-mcp-proto-v0.1.1) (2026-12-25)


### Features

* **detect:** label sessions by content source and MCP responses ([#1339](https://github.com/416rehman/Guardrails/issues/1339)) ([0e1de0e](https://github.com/416rehman/Guardrails/commit/0e1de0e479021a6cf47c58c985763b8fd2037754))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))


### Bug Fixes

* **mcp:** mediate server requests across stdio batches and HTTP JSON ([#1155](https://github.com/416rehman/Guardrails/issues/1155)) ([bf699de](https://github.com/416rehman/Guardrails/commit/bf699de901ad8ef34f8d0e5c7305a2ab324f3065))
</details>

<details><summary>grdr-mcp-relay: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-messages: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-model: 0.1.1</summary>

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
</details>

<details><summary>grdr-os-clock: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-os-keystore: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-os-service: 0.1.1</summary>

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * grdr-wire bumped from 0.1.0 to 0.1.1
</details>

<details><summary>grdr-peer-os: 0.1.1</summary>

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * grdr-wire bumped from 0.1.0 to 0.1.1
</details>

<details><summary>grdr-policy-ref: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-ports: 0.1.1</summary>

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
</details>

<details><summary>grdr-ports-testkit: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-ports-testkit-v0.1.0...grdr-ports-testkit-v0.1.1) (2026-12-25)


### Features

* **ai:** org judge port, adapters, settings, and verdict cache ([#1334](https://github.com/416rehman/Guardrails/issues/1334)) ([0e06a92](https://github.com/416rehman/Guardrails/commit/0e06a927d59041d0b8a689b0ea924e8b8e9951ab))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **lake:** compressed, indexed Parquet on DataFusion for traces ([#1322](https://github.com/416rehman/Guardrails/issues/1322)) ([e3fe4fb](https://github.com/416rehman/Guardrails/commit/e3fe4fb92e5274c45e8565cedadc921f6a71ad2d))
* **policy:** give policy MCP identity and approval, ship allow-list ([#1344](https://github.com/416rehman/Guardrails/issues/1344)) ([74e9083](https://github.com/416rehman/Guardrails/commit/74e908317bf28374369d3c79b345f0d66d9c6ea4))


### Bug Fixes

* **console:** live updates that reconnect, resume and catch up ([#1323](https://github.com/416rehman/Guardrails/issues/1323)) ([4bf182f](https://github.com/416rehman/Guardrails/commit/4bf182f45d688b250891b830abab984abbd88196))
* **server:** give operator_kv its own Postgres role and grants ([#1256](https://github.com/416rehman/Guardrails/issues/1256)) ([b3ae17a](https://github.com/416rehman/Guardrails/commit/b3ae17a9bfbca5685ebbb6c8d48c716e1f20f020))
* **session:** bind session state and peer checks to process tree ([#1062](https://github.com/416rehman/Guardrails/issues/1062)) ([b4d8cc6](https://github.com/416rehman/Guardrails/commit/b4d8cc6851196b493a6af80990af2444ae56b56e))
</details>

<details><summary>grdr-proto: 0.1.1</summary>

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
</details>

<details><summary>grdr-proxy: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-rel-postgres: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-rel-sqlite: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-review: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-review-v0.1.0...grdr-review-v0.1.1) (2026-12-25)


### Features

* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **policy:** add Cedar v1alpha2 ScheduleContext from schedule windows ([#1253](https://github.com/416rehman/Guardrails/issues/1253)) ([93a3359](https://github.com/416rehman/Guardrails/commit/93a33591720429d733d58b03ba393c3517c51c04))
</details>

<details><summary>grdr-run: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-saas: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-sandbox-engine: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-schema: 0.1.1</summary>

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
</details>

<details><summary>grdr-schema-lint: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-sensor-host: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-sensor-linux: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-sensor-macos: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-sensor-windows: 0.1.1</summary>

### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * grdr-wire bumped from 0.1.0 to 0.1.1
</details>

<details><summary>grdr-server: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-server-v0.1.0...grdr-server-v0.1.1) (2026-12-25)


### Features

* **ai:** org judge port, adapters, settings, and verdict cache ([#1334](https://github.com/416rehman/Guardrails/issues/1334)) ([0e06a92](https://github.com/416rehman/Guardrails/commit/0e06a927d59041d0b8a689b0ea924e8b8e9951ab))
* **airgap:** export and import signed organisation policy bundles ([#1318](https://github.com/416rehman/Guardrails/issues/1318)) ([a6ec6b2](https://github.com/416rehman/Guardrails/commit/a6ec6b29c5580815e031d84d559c39b867e78d45))
* **auth:** permission catalogue with built-in and custom roles ([#868](https://github.com/416rehman/Guardrails/issues/868)) ([f0568b1](https://github.com/416rehman/Guardrails/commit/f0568b138efae9cca112e0389525ffac697e664d))
* **browser:** native messaging host with event outbox and reconnect ([#1250](https://github.com/416rehman/Guardrails/issues/1250)) ([3ade7ee](https://github.com/416rehman/Guardrails/commit/3ade7ee8bfa57d6935a1903a7b19b0ee0bfb1e9b))
* **daemon:** scan agents and send the real inventory to the server ([#1214](https://github.com/416rehman/Guardrails/issues/1214)) ([5a14c00](https://github.com/416rehman/Guardrails/commit/5a14c00627a305763441a56191b7b0f165c2198a))
* **daemon:** verify fleet key against pinned deployment root ([#1353](https://github.com/416rehman/Guardrails/issues/1353)) ([9c26c87](https://github.com/416rehman/Guardrails/commit/9c26c87ed426637fd3a2914a066006a25026d124))
* **deploy:** package WSL plug-in, AMSI provider and guest helper in MSI ([#1282](https://github.com/416rehman/Guardrails/issues/1282)) ([182ef0b](https://github.com/416rehman/Guardrails/commit/182ef0b9369a91ce45333666e72c08b66e437a3c))
* **deploy:** silent installs read one install settings file and enrol ([#1229](https://github.com/416rehman/Guardrails/issues/1229)) ([3beda78](https://github.com/416rehman/Guardrails/commit/3beda780d55e3f72c26bfcbe03321e9d66e1305e))
* **detect:** run the signed detection pack on the server ([#1234](https://github.com/416rehman/Guardrails/issues/1234)) ([375cb3d](https://github.com/416rehman/Guardrails/commit/375cb3d14e4557a2e771932bfae9fb8fa8c85ab5))
* **detect:** scoped, expiring suppressions and typed rule tunables ([#1362](https://github.com/416rehman/Guardrails/issues/1362)) ([d1336df](https://github.com/416rehman/Guardrails/commit/d1336dfd501b7c7a4b6893b48b2face17bbf6e10))
* **enrol:** let workloads and attested machines join by rule ([#1204](https://github.com/416rehman/Guardrails/issues/1204)) ([b5a8de4](https://github.com/416rehman/Guardrails/commit/b5a8de49e1b75111456d5767f4f33e873c334474))
* **enrol:** make grdr join enrol the machine end to end ([#866](https://github.com/416rehman/Guardrails/issues/866)) ([a4cf73e](https://github.com/416rehman/Guardrails/commit/a4cf73e642a884ab90a5ab174ac4d45a6d8f3ad3))
* **enrol:** place online keys at server init and drop fleet fallback ([#1359](https://github.com/416rehman/Guardrails/issues/1359)) ([2090554](https://github.com/416rehman/Guardrails/commit/20905545f5cc0c1aa62a64f81adc400f53913753))
* **fleet:** rotate check-in keys with a fleet-signed statement ([#1264](https://github.com/416rehman/Guardrails/issues/1264)) ([228ec97](https://github.com/416rehman/Guardrails/commit/228ec973ae72b7fe3b84efe83fdc7b154edae5cd))
* **integrations:** per-organisation credentials and bounce lists ([#1233](https://github.com/416rehman/Guardrails/issues/1233)) ([76e2c54](https://github.com/416rehman/Guardrails/commit/76e2c545fc471b9000ba84704b4c937db7e60bc3))
* **intel:** signed organisation intel packs ([#1093](https://github.com/416rehman/Guardrails/issues/1093)) ([686165a](https://github.com/416rehman/Guardrails/commit/686165ad54ff05330d1a115a06782f58fbeab699))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **lake:** compressed, indexed Parquet on DataFusion for traces ([#1322](https://github.com/416rehman/Guardrails/issues/1322)) ([e3fe4fb](https://github.com/416rehman/Guardrails/commit/e3fe4fb92e5274c45e8565cedadc921f6a71ad2d))
* **operator:** health-gated apply, settings snapshot, no-content lint ([#1273](https://github.com/416rehman/Guardrails/issues/1273)) ([88643a2](https://github.com/416rehman/Guardrails/commit/88643a22106af5053e9d8e3a79e8645ef10bb42f))
* **policy:** give policy MCP identity and approval, ship allow-list ([#1344](https://github.com/416rehman/Guardrails/issues/1344)) ([74e9083](https://github.com/416rehman/Guardrails/commit/74e908317bf28374369d3c79b345f0d66d9c6ea4))
* **scim:** filter, PATCH and discovery for Okta and Entra ([#1235](https://github.com/416rehman/Guardrails/issues/1235)) ([17f98b0](https://github.com/416rehman/Guardrails/commit/17f98b0fe0383c45a674ea0dbd4bd3438c0e51b0))
* **server:** --target split, tier runtimes, cell router, benchmarks ([#1255](https://github.com/416rehman/Guardrails/issues/1255)) ([256d038](https://github.com/416rehman/Guardrails/commit/256d0383d968fdb7d085aa6131d4815c532ceb44))
* **server:** configured allowed origins for browser API clients ([#1223](https://github.com/416rehman/Guardrails/issues/1223)) ([ed29f93](https://github.com/416rehman/Guardrails/commit/ed29f93ad00acd845019303f68393703eca81890))
* **server:** enforce device PoP and TPM/Apple residency on enrolment ([#1378](https://github.com/416rehman/Guardrails/issues/1378)) ([1cf5b13](https://github.com/416rehman/Guardrails/commit/1cf5b135670820545def28575c42c2664d82ddfa))
* **server:** keep the cluster lake in S3 and migrate lakes into it ([#1276](https://github.com/416rehman/Guardrails/issues/1276)) ([952418a](https://github.com/416rehman/Guardrails/commit/952418a0e07c507d5d8738bbd9df04b34d3cd0c9))
* **server:** one documented table of standards-fixed HTTP routes ([#1142](https://github.com/416rehman/Guardrails/issues/1142)) ([0571333](https://github.com/416rehman/Guardrails/commit/0571333947ebb8097c5869b558edb9b17623fdf0))
* **server:** sign check-in replies with the certified fleet key ([#1305](https://github.com/416rehman/Guardrails/issues/1305)) ([97b239e](https://github.com/416rehman/Guardrails/commit/97b239ecdce8a987cfa809e6b46be30567e14af4))
* **tenancy:** service accounts with runtime roles and tokens ([#1201](https://github.com/416rehman/Guardrails/issues/1201)) ([85d01af](https://github.com/416rehman/Guardrails/commit/85d01afcf039fff7e98e8afbc8f1ed1acf6121e7))


### Bug Fixes

* **agents:** give each skill a stable id and count it once ([#1300](https://github.com/416rehman/Guardrails/issues/1300)) ([55922ba](https://github.com/416rehman/Guardrails/commit/55922bac090ee8ce76745147c9d761eeb4893010))
* **approvals:** enforce step-up grade, quorum and signing ([#1391](https://github.com/416rehman/Guardrails/issues/1391)) ([9d319d5](https://github.com/416rehman/Guardrails/commit/9d319d526b0ca7464562c0b0386bd777df95a5bd))
* **ci:** bump saml-rs and wasmtime, fix deploy-pages pin and gitleaks ([#1168](https://github.com/416rehman/Guardrails/issues/1168)) ([6300b67](https://github.com/416rehman/Guardrails/commit/6300b6758608e94f70f1165e533e3045e538a22b))
* **ci:** split fips tests, drop debuginfo, unserialize branch checks ([#1406](https://github.com/416rehman/Guardrails/issues/1406)) ([4dae79d](https://github.com/416rehman/Guardrails/commit/4dae79def5d0fb353566696eb88152edf88a1c87))
* **comply:** pin overdue holds and enforce works-council quorum ([#1390](https://github.com/416rehman/Guardrails/issues/1390)) ([80f4d4a](https://github.com/416rehman/Guardrails/commit/80f4d4aa353da85319eb1e3b86c0c4759cf0b47f))
* **connect:** unique deployment keys with one install profile type ([#1236](https://github.com/416rehman/Guardrails/issues/1236)) ([f9e0a79](https://github.com/416rehman/Guardrails/commit/f9e0a793dc16ba04c293505f8c6bdc8ab79134ed))
* **console:** add dry-run policy tester that records nothing ([#1371](https://github.com/416rehman/Guardrails/issues/1371)) ([cb89c9b](https://github.com/416rehman/Guardrails/commit/cb89c9b8b50db1f994abcf1e2ec04c8d8e6736b1))
* **console:** live updates that reconnect, resume and catch up ([#1323](https://github.com/416rehman/Guardrails/issues/1323)) ([4bf182f](https://github.com/416rehman/Guardrails/commit/4bf182f45d688b250891b830abab984abbd88196))
* **console:** one setup checklist that shows real progress ([#1194](https://github.com/416rehman/Guardrails/issues/1194)) ([7af60f9](https://github.com/416rehman/Guardrails/commit/7af60f96215adc192f9658e04209557332254d4d))
* **console:** server-side inventory totals and protection counts ([#1310](https://github.com/416rehman/Guardrails/issues/1310)) ([45667bf](https://github.com/416rehman/Guardrails/commit/45667bf7745ebe37e66723c1192979b776bb308a))
* **discovery:** inventory plugin, managed and workspace skills ([#1345](https://github.com/416rehman/Guardrails/issues/1345)) ([f022dc2](https://github.com/416rehman/Guardrails/commit/f022dc2e718bf2396f48b35aeda906999ce1c451))
* **egress:** retry 425 and parse Retry-After HTTP dates ([#1349](https://github.com/416rehman/Guardrails/issues/1349)) ([186619a](https://github.com/416rehman/Guardrails/commit/186619afa393df062d9c1d36a7b95f278c3dde1e))
* **helm:** unify server secret, stamp digests, and add chart checks ([#1352](https://github.com/416rehman/Guardrails/issues/1352)) ([e685c13](https://github.com/416rehman/Guardrails/commit/e685c139eb573cd0527aa62f99fc6e0c16430000))
* **operator:** own database role and an external audit anchor ([#1270](https://github.com/416rehman/Guardrails/issues/1270)) ([873cfd9](https://github.com/416rehman/Guardrails/commit/873cfd957329e70c897d763ff6cdb423ec58e593))
* **operator:** real upgrade preflight, health and backup state ([#1224](https://github.com/416rehman/Guardrails/issues/1224)) ([ce461e3](https://github.com/416rehman/Guardrails/commit/ce461e3baeb0cac42fc66fe420e6fda5fd90f14b))
* **server:** give operator_kv its own Postgres role and grants ([#1256](https://github.com/416rehman/Guardrails/issues/1256)) ([b3ae17a](https://github.com/416rehman/Guardrails/commit/b3ae17a9bfbca5685ebbb6c8d48c716e1f20f020))
* **server:** hold signing key and lake KEK in the Keys back end ([#1254](https://github.com/416rehman/Guardrails/issues/1254)) ([576aebe](https://github.com/416rehman/Guardrails/commit/576aebeba1b0b23110aacc20f2059dafad1767b7))
* **server:** list real installers and join the configured origin ([#1178](https://github.com/416rehman/Guardrails/issues/1178)) ([3f1dca4](https://github.com/416rehman/Guardrails/commit/3f1dca453075a7dfa0527c8d5010def101dabd82))
* **server:** server-checked confirmations for preview, typed and quorum ([#1084](https://github.com/416rehman/Guardrails/issues/1084)) ([60d69f0](https://github.com/416rehman/Guardrails/commit/60d69f0a15eef399698660dc1e142db3d06a1170))
* **server:** validate MCP declared_reads and fail closed on new GitOps packs ([#1389](https://github.com/416rehman/Guardrails/issues/1389)) ([449d408](https://github.com/416rehman/Guardrails/commit/449d4087ec6ad30e3b8d1e2b4d3864eaab56c079))
* **session:** bind session state and peer checks to process tree ([#1062](https://github.com/416rehman/Guardrails/issues/1062)) ([b4d8cc6](https://github.com/416rehman/Guardrails/commit/b4d8cc6851196b493a6af80990af2444ae56b56e))
* **web:** rename retire handler in the device retire dialog ([#1211](https://github.com/416rehman/Guardrails/issues/1211)) ([fa5b067](https://github.com/416rehman/Guardrails/commit/fa5b0670c5f73cd4463eff189c25edde69eae2b4))
</details>

<details><summary>grdr-server-config: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-session-join: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-store-local: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-strings: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-strings-v0.1.0...grdr-strings-v0.1.1) (2026-12-25)


### Features

* **health:** register sensor coverage health codes and tokens ([#1301](https://github.com/416rehman/Guardrails/issues/1301)) ([d690ef0](https://github.com/416rehman/Guardrails/commit/d690ef00d2e39679dd6752ed6fc8e158553d95cc))
* **interface:** entity, action and shortcut registries ([#1473](https://github.com/416rehman/Guardrails/issues/1473)) ([6c40492](https://github.com/416rehman/Guardrails/commit/6c40492e49e55a986a82d13c1360424b59b2290d))
* **kit:** page templates and navigation patterns on Astryx ([#1460](https://github.com/416rehman/Guardrails/issues/1460)) ([1e8a83a](https://github.com/416rehman/Guardrails/commit/1e8a83a2ccfc7c9a87f6391231a7b0c7045c6ed0))
* **ui-model:** shared Lens model and filter parser for web and desktop ([#1325](https://github.com/416rehman/Guardrails/issues/1325)) ([6fb6635](https://github.com/416rehman/Guardrails/commit/6fb6635794a7c7bc97805bbfcdac238a2bae2595))


### Bug Fixes

* **approvals:** show when a local approval request comes from a sandboxed process ([#1388](https://github.com/416rehman/Guardrails/issues/1388)) ([565c213](https://github.com/416rehman/Guardrails/commit/565c21302e3ead416c2b297c500c7989bc8f7b13))
* **connect:** unique deployment keys with one install profile type ([#1236](https://github.com/416rehman/Guardrails/issues/1236)) ([f9e0a79](https://github.com/416rehman/Guardrails/commit/f9e0a793dc16ba04c293505f8c6bdc8ab79134ed))
* **console:** live updates that reconnect, resume and catch up ([#1323](https://github.com/416rehman/Guardrails/issues/1323)) ([4bf182f](https://github.com/416rehman/Guardrails/commit/4bf182f45d688b250891b830abab984abbd88196))
* **console:** one setup checklist that shows real progress ([#1194](https://github.com/416rehman/Guardrails/issues/1194)) ([7af60f9](https://github.com/416rehman/Guardrails/commit/7af60f96215adc192f9658e04209557332254d4d))
* **web:** localize Support Access UI and add loading, retry, labels ([#1191](https://github.com/416rehman/Guardrails/issues/1191)) ([c544493](https://github.com/416rehman/Guardrails/commit/c544493378a3f035fdbf6d7910efcb2dd886b2c0))
</details>

<details><summary>grdr-tray: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-ui-model: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-update: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-updater: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-uplink: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-wire: 0.1.1</summary>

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
</details>

<details><summary>grdr-wsl-guest: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-wsl-plugin: 0.1.1</summary>

### Dependencies


</details>

---
This PR was generated with [Release Please](https://github.com/googleapis/release-please). See [documentation](https://github.com/googleapis/release-please#release-please).