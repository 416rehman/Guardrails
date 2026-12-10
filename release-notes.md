Release pull request from release-please. It is squash-merged like any other pull request; release-please then creates the tags and GitHub releases, and the release workflow signs and attests the artefacts.
---


<details><summary>grdr: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-v0.1.0...grdr-v0.1.1) (2026-12-10)


### Features

* **agents:** complete P14 discovery, hop attribution, and hook broker ([#179](https://github.com/416rehman/Guardrails/issues/179)) ([ac2f3b7](https://github.com/416rehman/Guardrails/commit/ac2f3b7a2cb2b0be176030598e0b449a0d29e030))
* **agents:** dynamic P14 catalogue, discovery, and hook broker ([#131](https://github.com/416rehman/Guardrails/issues/131)) ([b977a7f](https://github.com/416rehman/Guardrails/commit/b977a7f5eddcde3433819e7ae91f435f7a676f8b))
* **agents:** map a subsystem read-only before editing it ([7005572](https://github.com/416rehman/Guardrails/commit/70055722f137cd0785eb7548ceed5521959c793b))
* **airgap:** add bundles, mirrors, TUF cohorts, and verify CLI ([#175](https://github.com/416rehman/Guardrails/issues/175)) ([8e4cde7](https://github.com/416rehman/Guardrails/commit/8e4cde764f21c36334ab1b2e0d5dff693cebe30e))
* **airgap:** add S-31 conformance, CLI ops, signed packs, and CRA docs ([#94](https://github.com/416rehman/Guardrails/issues/94)) ([d6ea3b0](https://github.com/416rehman/Guardrails/commit/d6ea3b09a50f509d4ebc3e68cbc5a5412271edf3))
* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **api:** harden descriptor quotas, etags, access audit and LRO ([#894](https://github.com/416rehman/Guardrails/issues/894)) ([77ce961](https://github.com/416rehman/Guardrails/commit/77ce961583ffe7055d040f6bc54b8647ae53c872))
* **api:** migrate grdr-server to Protobuf Connect API ([#71](https://github.com/416rehman/Guardrails/issues/71)) ([1839bff](https://github.com/416rehman/Guardrails/commit/1839bfffbe805f0daf5f006c70a12e462d6ae86a))
* **approvals:** wire daemon-owned local approval queue ([#743](https://github.com/416rehman/Guardrails/issues/743)) ([bda289d](https://github.com/416rehman/Guardrails/commit/bda289d480a64c9421eb4235afb3b9b166e71c9f))
* **audit:** record who changed a policy and what changed ([#1030](https://github.com/416rehman/Guardrails/issues/1030)) ([80b5ce8](https://github.com/416rehman/Guardrails/commit/80b5ce82f094d949916d873e1f1417eb64314f7e))
* **bindings:** implement fastpath-ffi, ffi, and wasm bindings ([#21](https://github.com/416rehman/Guardrails/issues/21)) ([81501bc](https://github.com/416rehman/Guardrails/commit/81501bc42e42c2cdb5b200f1b23a9f8f05952325))
* **browser:** add browser AI DLP policy controls and evaluator ([#45](https://github.com/416rehman/Guardrails/issues/45)) ([e75d2ef](https://github.com/416rehman/Guardrails/commit/e75d2ef231cac9b20f8b72535087a01903e9c39a))
* **cli:** grdr uninstall restores agent settings and removes state ([#879](https://github.com/416rehman/Guardrails/issues/879)) ([1952151](https://github.com/416rehman/Guardrails/commit/1952151331bd915cea49c7ceda23fcc0cbdcf86b))
* **compliance:** wire YAML packs, dual-approver holds, DSAR, and OSCAL ([#170](https://github.com/416rehman/Guardrails/issues/170)) ([017d603](https://github.com/416rehman/Guardrails/commit/017d60308bf8000565019ba45f18328d46e5b7d9))
* **comply:** add grdr-comply, policy-ref, schema-lint, and conformance ([#83](https://github.com/416rehman/Guardrails/issues/83)) ([81360f1](https://github.com/416rehman/Guardrails/commit/81360f10505773c8b749f2ff0aa7c6bf5c9cbd11))
* **connect:** add deployment keys, MDM renderer, OTLP, and IdP sync ([#40](https://github.com/416rehman/Guardrails/issues/40)) ([b41aa7c](https://github.com/416rehman/Guardrails/commit/b41aa7c67bc0e2e3db315ce37bbeef26e1d0bd8a))
* **console:** add named users, trace waterfall, and skills inventory ([#37](https://github.com/416rehman/Guardrails/issues/37)) ([306bd36](https://github.com/416rehman/Guardrails/commit/306bd36c4ffc58e98889a5e93e3c8729a2ec79cd))
* **core:** add session rules, normalizers, and incident correlation ([#7](https://github.com/416rehman/Guardrails/issues/7)) ([ec134e1](https://github.com/416rehman/Guardrails/commit/ec134e142048658d76d633142851708244a26ced))
* **core:** implement grdr-ports, testkit, grdr-schema, and grdr-wire ([#17](https://github.com/416rehman/Guardrails/issues/17)) ([0a30770](https://github.com/416rehman/Guardrails/commit/0a30770b503cf3513c99b9238ef7bba0d52ee783))
* **crates:** add mcp-proto, compat, review, broker, and export ([#29](https://github.com/416rehman/Guardrails/issues/29)) ([8cce9cd](https://github.com/416rehman/Guardrails/commit/8cce9cd391c40edeb9951d473ae0195e20b9f171))
* **crypto:** add Ed25519 signing, fastpath floor tables, and verification ([#9](https://github.com/416rehman/Guardrails/issues/9)) ([2075375](https://github.com/416rehman/Guardrails/commit/2075375bab40abe64abc3bf8ff75674c1370d5f9))
* **daemon:** seal daemon state snapshot with rollback HWM ([#757](https://github.com/416rehman/Guardrails/issues/757)) ([42a33a4](https://github.com/416rehman/Guardrails/commit/42a33a4df3ed191241d92222f08faedfebc251a6))
* **daemon:** verify approver step-up proofs and enrolled approver keys ([#727](https://github.com/416rehman/Guardrails/issues/727)) ([d3fc393](https://github.com/416rehman/Guardrails/commit/d3fc3931a0a395abc9e1c5a6f93c5dcb67994486))
* **daemon:** wire live sensors, engine/detect/intel loop, uplink Dialer, CLI OS-IPC, and fix service flags ([#181](https://github.com/416rehman/Guardrails/issues/181)) ([0e0301a](https://github.com/416rehman/Guardrails/commit/0e0301a29224edc80bd152a6dbd31c2dcafc9c87))
* **deploy:** add packaging, Helm, Terraform, and config registries ([#93](https://github.com/416rehman/Guardrails/issues/93)) ([cbe387b](https://github.com/416rehman/Guardrails/commit/cbe387b049dae07e8882ec5ec99dad91458503a8))
* **deploy:** harden systemd, helm, docker, and airgap qa smoke ([#177](https://github.com/416rehman/Guardrails/issues/177)) ([497a9b6](https://github.com/416rehman/Guardrails/commit/497a9b6b97564174e675cabb094d077bfef31d9e))
* **design:** add signs-of-ai-design hooks and Guardrails Studio UI ([#26](https://github.com/416rehman/Guardrails/issues/26)) ([dfe94e3](https://github.com/416rehman/Guardrails/commit/dfe94e318f56592c2ef7e90554c780f16adeb031))
* **desktop:** connect grdr-desktop, grdr-tray, and grdr-approve to live daemon IPC with OS biometrics and CLI polish ([#186](https://github.com/416rehman/Guardrails/issues/186)) ([cffc228](https://github.com/416rehman/Guardrails/commit/cffc22856c44d70bec2233c0206437548c8eb087))
* **desktop:** implement Rune GPU app, ui-model, tray, and approve ([#27](https://github.com/416rehman/Guardrails/issues/27)) ([65d1156](https://github.com/416rehman/Guardrails/commit/65d11567042de7da3374dbebea7624777c02daf5))
* **detect:** ship Sigma engine, grdr-intel, DLP, and review pipeline ([#113](https://github.com/416rehman/Guardrails/issues/113)) ([379f8a8](https://github.com/416rehman/Guardrails/commit/379f8a8e2b3ebc9fc238864acfe4507bb49013e5))
* **detect:** typed Off, Watch, Ask, Block for detection packs ([#1040](https://github.com/416rehman/Guardrails/issues/1040)) ([0d00a77](https://github.com/416rehman/Guardrails/commit/0d00a77ce6612611139a1d8377a251f83222f961))
* **dev:** add GRDR_NO_KACHE opt-out to build-pool ([2504627](https://github.com/416rehman/Guardrails/commit/250462774f00776ee37773f4938503aeb911bb14))
* **docs:** add docs site, runbooks, governance, and SaaS control plane ([#178](https://github.com/416rehman/Guardrails/issues/178)) ([2c3da73](https://github.com/416rehman/Guardrails/commit/2c3da73c2e30cd84794fa2515a7ead02f11cda16))
* **docs:** build Fumadocs site on TanStack Start at resources/docs ([#1068](https://github.com/416rehman/Guardrails/issues/1068)) ([10abb67](https://github.com/416rehman/Guardrails/commit/10abb67cb1f44e549c0617a58106783f1bd81deb))
* **endpoint:** add local store, journaled hook installer, and codecs ([#11](https://github.com/416rehman/Guardrails/issues/11)) ([cbeef64](https://github.com/416rehman/Guardrails/commit/cbeef64551127711f472b35bea14042bd66de3f3))
* **ext:** add browser extension, wasm floor, and console policy ui ([#163](https://github.com/416rehman/Guardrails/issues/163)) ([6b75988](https://github.com/416rehman/Guardrails/commit/6b75988fc821a5ee4987a2cd80ea507a13f555cf))
* **hook:** move the watchdog margin into contracts/limits.toml ([#625](https://github.com/416rehman/Guardrails/issues/625)) ([cd04cce](https://github.com/416rehman/Guardrails/commit/cd04ccee3bc4e70b2bdd048e0f5313ea107708e3))
* **hooks:** add independent security audit judge gate ([#90](https://github.com/416rehman/Guardrails/issues/90)) ([07bb6bc](https://github.com/416rehman/Guardrails/commit/07bb6bce7d458e0d165eb2a205a571d5eb671750))
* **hooks:** ask once per session for AGENTS.md updates ([2a83cd8](https://github.com/416rehman/Guardrails/commit/2a83cd8b18c39b8eae5faf269edb7c508f47ebb6))
* **hooks:** automate grdr-structure and AGENTS rules in hooks ([#56](https://github.com/416rehman/Guardrails/issues/56)) ([dce543d](https://github.com/416rehman/Guardrails/commit/dce543d577ecb3255f912298dbae02842b6fd75a))
* **hooks:** refuse sleeping wait loops without a time limit ([7505c67](https://github.com/416rehman/Guardrails/commit/7505c674b4da1f5929ee9ccc4fa8dfba4cb34798))
* **identity:** SPIFFE identity, credential broker, and federation ([#167](https://github.com/416rehman/Guardrails/issues/167)) ([7d36f9e](https://github.com/416rehman/Guardrails/commit/7d36f9e754ee013c3948d23d61db05c1e09a0390))
* implement API server, endpoint agent, and Web Console ([963dba1](https://github.com/416rehman/Guardrails/commit/963dba1a8dfe1742e6ae97dfee333ff716b0771d))
* **integrations:** implement live HTTP/SMTP outbox worker, SIEM/GRC/paging sinks, importers, VPA, and Wasm plugin host ([#185](https://github.com/416rehman/Guardrails/issues/185)) ([3278b50](https://github.com/416rehman/Guardrails/commit/3278b505aabf1e78e94046dd65451c8506ca6134))
* **interface:** route registry v2 generates console navigation ([#889](https://github.com/416rehman/Guardrails/issues/889)) ([8744d28](https://github.com/416rehman/Guardrails/commit/8744d2884977101f91df103b6d9eb14f6095a790))
* **interface:** unify AL0-AL4 labels, P14 catalog, and MF2 i18n/RTL ([#165](https://github.com/416rehman/Guardrails/issues/165)) ([8c6a4c3](https://github.com/416rehman/Guardrails/commit/8c6a4c321ea36cf5a62e48927c74c09be333b888))
* **ipc:** harden endpoint IPC, daemon supervisor, hook, and spool ([#115](https://github.com/416rehman/Guardrails/issues/115)) ([9c3b2a3](https://github.com/416rehman/Guardrails/commit/9c3b2a3128fad9ec89947bfe688c2a40719a3cc5))
* **keys:** add Keys port, local and OpenBao roots, and KEK cache ([#824](https://github.com/416rehman/Guardrails/issues/824)) ([6da2388](https://github.com/416rehman/Guardrails/commit/6da2388db09be853e361c5051a2897d8724afdb4))
* **keys:** trust each signing key only for its stated purposes ([#626](https://github.com/416rehman/Guardrails/issues/626)) ([0a8857c](https://github.com/416rehman/Guardrails/commit/0a8857c7dab23ee8eb75f4e44e8060164d732a79))
* **os-service:** read child process memory on macOS ([#695](https://github.com/416rehman/Guardrails/issues/695)) ([e043730](https://github.com/416rehman/Guardrails/commit/e0437302c495081ad8654c11ec88c33c5d1f2c67))
* **os-service:** run the daemon as a native Windows service ([#701](https://github.com/416rehman/Guardrails/issues/701)) ([837ac51](https://github.com/416rehman/Guardrails/commit/837ac51bdd86e4084b78c00f5824838966adbaaa))
* **packaging:** add signed Linux user install script and systemd unit ([#1078](https://github.com/416rehman/Guardrails/issues/1078)) ([644cdc4](https://github.com/416rehman/Guardrails/commit/644cdc4ab65b144e4882f954847111f5ad016eb9))
* **platform:** add server auth, OCSF/JSONL exports, and console depth ([#15](https://github.com/416rehman/Guardrails/issues/15)) ([2dac3dd](https://github.com/416rehman/Guardrails/commit/2dac3dd019f76e0d26e770e253be12e3a07f8ac1))
* **policy:** implement sans-IO engine, packs, layers, and fastpath ([#114](https://github.com/416rehman/Guardrails/issues/114)) ([842511b](https://github.com/416rehman/Guardrails/commit/842511b339e192ae72f3c0090e51b67db11a5712))
* **policy:** migrate grdr-core evaluator to Cedar 4.x ([#59](https://github.com/416rehman/Guardrails/issues/59)) ([9b50033](https://github.com/416rehman/Guardrails/commit/9b5003348d69680da0ad7c7c58a604ed697692df))
* **proxy:** bind HTTP and tunnel ports on [::1] as well as 127.0.0.1 ([#627](https://github.com/416rehman/Guardrails/issues/627)) ([0ec57f2](https://github.com/416rehman/Guardrails/commit/0ec57f2b794bbf4bcf4d576ddacfba21c1f29eea))
* **proxy:** harden proxy, MCP broker, ACP IPC, streaming, and A2A JWS ([#128](https://github.com/416rehman/Guardrails/issues/128)) ([c768f98](https://github.com/416rehman/Guardrails/commit/c768f98274fc758abee81a70f1f0a0e0985c8cfc))
* **proxy:** implement selective TLS MITM, dynamic LLM/A2A provider schemas, cloud /v1/guard gateway, and phantom egress ([#184](https://github.com/416rehman/Guardrails/issues/184)) ([a2a16c7](https://github.com/416rehman/Guardrails/commit/a2a16c78e6eaeae374a7514f8de10f3981fdb58b))
* **qa:** add Docker and CI Slice 0 E2E, smoke, and DAST targets ([#67](https://github.com/416rehman/Guardrails/issues/67)) ([5049c8b](https://github.com/416rehman/Guardrails/commit/5049c8bb8bd88c8e52fef101355009e860dc34d1))
* **qa:** add live Playwright Web Console E2E suite ([#74](https://github.com/416rehman/Guardrails/issues/74)) ([bcc1f36](https://github.com/416rehman/Guardrails/commit/bcc1f368c9ebd8a10871ca1c7c81df670ef11287))
* **qa:** add Tier-B VMware and WSL2 snapshot-revert E2E harness ([#68](https://github.com/416rehman/Guardrails/issues/68)) ([be838c7](https://github.com/416rehman/Guardrails/commit/be838c759ce19dbd647608cc487da78f33ed399b))
* **query:** add schema-hidden Query IR and progressive MCP tools ([#41](https://github.com/416rehman/Guardrails/issues/41)) ([13ca8f0](https://github.com/416rehman/Guardrails/commit/13ca8f0432049a481b15dc2733043c5243a7c811))
* **release-sec:** wire multi-os dist, sbom/vex/csaf, dast/fuzz, and fips ([#168](https://github.com/416rehman/Guardrails/issues/168)) ([7abe982](https://github.com/416rehman/Guardrails/commit/7abe982f4bade10683e88c1a69783ecd0c267548))
* **release:** split root ceremony keys per role and environment ([#854](https://github.com/416rehman/Guardrails/issues/854)) ([97e0cda](https://github.com/416rehman/Guardrails/commit/97e0cdacfcacb96d5d49cd70290f2a4c5d942e6a))
* **respond:** harden kill switch, verifier, infer, and soar ([#173](https://github.com/416rehman/Guardrails/issues/173)) ([007703c](https://github.com/416rehman/Guardrails/commit/007703c81d04ac00ecdff5da2425ab3835e2cade))
* **runtime:** add MCP stdio broker and process containment launcher ([#13](https://github.com/416rehman/Guardrails/issues/13)) ([18c9df4](https://github.com/416rehman/Guardrails/commit/18c9df41696cd66cb049d5f78300b3845ec49ed2))
* **runtime:** implement grdr-proto, grdr-sensor-linux, and grdr-engine ([#19](https://github.com/416rehman/Guardrails/issues/19)) ([b1243cd](https://github.com/416rehman/Guardrails/commit/b1243cd08167488ea996a37093b6f1cf567d5a0c))
* **runtime:** implement grdr-proxy, mcp, run, acp, and infer ([#91](https://github.com/416rehman/Guardrails/issues/91)) ([4176089](https://github.com/416rehman/Guardrails/commit/417608916d585f2b610fc8b27d8db0486ef7729f))
* **runtime:** implement grdr-uplink, grdr-updater, and S-23 herd sim ([#92](https://github.com/416rehman/Guardrails/issues/92)) ([dc894b4](https://github.com/416rehman/Guardrails/commit/dc894b4af52e998877d50d3752d60aa7b4c48675))
* **sandbox:** ship linux ebpf sensor, sandbox engine, and grdr-run ([#124](https://github.com/416rehman/Guardrails/issues/124)) ([dc5abba](https://github.com/416rehman/Guardrails/commit/dc5abbaa5470c4889bbdf5fce1ba2ee91ab04647))
* **schema:** complete canonical v1alpha1 schemas and audit chain ([#112](https://github.com/416rehman/Guardrails/issues/112)) ([0dbf7b4](https://github.com/416rehman/Guardrails/commit/0dbf7b454f2a5fa394690dc1bb544e72dbfae7fc))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))
* **sensor-linux:** implement eBPF, fanotify, seccomp, DNS, and CRI ([#183](https://github.com/416rehman/Guardrails/issues/183)) ([f8d7d1f](https://github.com/416rehman/Guardrails/commit/f8d7d1f543e9f84ea58535c9e8fa0cd311580e5e))
* **sensor-linux:** key /proc fallback by pid and start time ([#834](https://github.com/416rehman/Guardrails/issues/834)) ([0436076](https://github.com/416rehman/Guardrails/commit/04360765f0ac7e4b187d148d3ac7ae9db4414718))
* **sensor-macos:** harden ES fail-open, NE DNS/CONNECT, and Seatbelt ([#166](https://github.com/416rehman/Guardrails/issues/166)) ([2d2ee4f](https://github.com/416rehman/Guardrails/commit/2d2ee4fb586c7969ad33eff94b971c0c3102cd0e))
* **sensor-windows:** implement ETW TDH UserData parser, live EvtSubscribe, WFP/AMSI/WSL2, and Windows sandbox ([#182](https://github.com/416rehman/Guardrails/issues/182)) ([3855797](https://github.com/416rehman/Guardrails/commit/385579777c454133d50f6ad731f47e27055eccb0))
* **sensors:** add cross-OS Windows/macOS sensors and OS seam crates ([#80](https://github.com/416rehman/Guardrails/issues/80)) ([1021c95](https://github.com/416rehman/Guardrails/commit/1021c959dc9ad5d26a87a9f242abd3f5d497f09c))
* **sensors:** ship win/macos sensors, scaffolds, and identity ([#127](https://github.com/416rehman/Guardrails/issues/127)) ([626c89b](https://github.com/416rehman/Guardrails/commit/626c89bf31534ab3a0aad9ed644d547d85d84de6))
* **server-auth:** add BFF sessions, OIDC/SAML, passkeys, and Operator UI ([#733](https://github.com/416rehman/Guardrails/issues/733)) ([319c57f](https://github.com/416rehman/Guardrails/commit/319c57f85ff01e2960d2b13a922504a64e2806e0))
* **server:** audit sensitive reads on Console REST user/session routes ([#1031](https://github.com/416rehman/Guardrails/issues/1031)) ([d22d9ac](https://github.com/416rehman/Guardrails/commit/d22d9acbec090f853f2839d24ec8d350d5d845f6))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))
* **server:** wire live events to configured integrations ([#500](https://github.com/416rehman/Guardrails/issues/500)) ([3b4a030](https://github.com/416rehman/Guardrails/commit/3b4a0300ef0a4154493651ff563f2ab21d26bc84))
* **storage:** add embedded SQLite, log bus, blob, and jobs adapters ([#57](https://github.com/416rehman/Guardrails/issues/57)) ([d17e0f7](https://github.com/416rehman/Guardrails/commit/d17e0f715ce1ecf3790b3c4fd99e1517284eb61b))
* **storage:** implement lake, postgres, nats, and profile wiring ([#82](https://github.com/416rehman/Guardrails/issues/82)) ([85e2fce](https://github.com/416rehman/Guardrails/commit/85e2fce5e4345e0af36c793539d5117034773066))
* **storage:** implement PostgreSQL TLS/SCRAM, S3 blob, Parquet lake, and NATS TLS/NKey ([#164](https://github.com/416rehman/Guardrails/issues/164)) ([53ee4c4](https://github.com/416rehman/Guardrails/commit/53ee4c41e377a27bcd0986d2a7447c1a370cc768)), closes [#137](https://github.com/416rehman/Guardrails/issues/137)
* **supply-chain:** add cargo-vet store and unvetted-crate fixtures ([#2104](https://github.com/416rehman/Guardrails/issues/2104)) ([7011242](https://github.com/416rehman/Guardrails/commit/7011242ee351e90911a3f25d0855ed7b195bbe76))
* **supply-chain:** pin cargo-vet 0.10.3 with scoped waiver ([#2073](https://github.com/416rehman/Guardrails/issues/2073)) ([f9febbb](https://github.com/416rehman/Guardrails/commit/f9febbbe90e39c214677366ffb40e12d057b5fe5))
* **supply-chain:** split workspace and embedded cargo-deny profiles ([#2102](https://github.com/416rehman/Guardrails/issues/2102)) ([85062f1](https://github.com/416rehman/Guardrails/commit/85062f13d43366764aabcb070458a64b33bba059))
* **surfaces:** add c_header rows for grdr_fastpath.h and grdr.h ([#2013](https://github.com/416rehman/Guardrails/issues/2013)) ([5148e14](https://github.com/416rehman/Guardrails/commit/5148e14b37d91cb4f0a0f6a0e9d07f9941d711f3))
* **surfaces:** add crate row kind and RFC 0005 crate rows ([#2028](https://github.com/416rehman/Guardrails/issues/2028)) ([4021990](https://github.com/416rehman/Guardrails/commit/4021990fff4e2478506fde3f85e367318ca81b4d))
* **surfaces:** add grdr-ports and grdr-ports-testkit crate rows ([#2101](https://github.com/416rehman/Guardrails/issues/2101)) ([886782d](https://github.com/416rehman/Guardrails/commit/886782d780b8238196933721a974cb50de1c8d06))
* **surfaces:** add grdr-strings row and ARCH-024 closure metadata ([#2109](https://github.com/416rehman/Guardrails/issues/2109)) ([5a21f62](https://github.com/416rehman/Guardrails/commit/5a21f623370357cc1677d590c3d21a4f0a24d997))
* **tree-paths:** add icase matcher, tree check and git object view ([#2047](https://github.com/416rehman/Guardrails/issues/2047)) ([8679e51](https://github.com/416rehman/Guardrails/commit/8679e51cf6849279873d2754f5a553db8e9d077e))
* **trust:** add grdr-update, grdr-identity, and grdr-integrations ([#81](https://github.com/416rehman/Guardrails/issues/81)) ([fc3dae4](https://github.com/416rehman/Guardrails/commit/fc3dae4e441db9d33a4bc7bb18857eec77fb0495))
* **ui:** add fleet-scale visuals, Guardrails mark, and Lucide icons ([#32](https://github.com/416rehman/Guardrails/issues/32)) ([b9a8db5](https://github.com/416rehman/Guardrails/commit/b9a8db5f359b90a1d6741c392ce5ad6700b16c5b))
* **ui:** ship console surfaces, operator plane, and desktop why card ([#96](https://github.com/416rehman/Guardrails/issues/96)) ([ef1e578](https://github.com/416rehman/Guardrails/commit/ef1e578df781eb741e79305344e3ca3dd2421356))
* **ui:** standardize rich EntityLink, OS icons, and responsive UI ([#34](https://github.com/416rehman/Guardrails/issues/34)) ([b85be64](https://github.com/416rehman/Guardrails/commit/b85be64ddd1431b5cb88c13ca0d1870f60639d31))
* **verify-artefact:** pin SLSA v1 provenance and refusal codes ([#820](https://github.com/416rehman/Guardrails/issues/820)) ([a016645](https://github.com/416rehman/Guardrails/commit/a0166456b80fa8e406ed7378a7e184163a754381))
* **web:** add categorized sub-nav, breadcrumbs, and paginated inventory ([#60](https://github.com/416rehman/Guardrails/issues/60)) ([4a5cf9d](https://github.com/416rehman/Guardrails/commit/4a5cf9d7c2ddc0f77951f22f12a2cee434efc080))
* **web:** adopt Astryx and UI SDK workspace architecture ([#23](https://github.com/416rehman/Guardrails/issues/23)) ([6431e5e](https://github.com/416rehman/Guardrails/commit/6431e5e17412d1dfe8dd5fe42279808edf546b15))
* **web:** adopt TanStack Router, TanStack Query, and grdr-interface-gen ([#73](https://github.com/416rehman/Guardrails/issues/73)) ([fc87d7e](https://github.com/416rehman/Guardrails/commit/fc87d7ebfcb3772dfa3f700b64255005bbda7cb0))
* **web:** wire console live stream, kill switch, and cedar editor ([#161](https://github.com/416rehman/Guardrails/issues/161)) ([0550502](https://github.com/416rehman/Guardrails/commit/0550502b21e614f7d0be5ca8c814e28d7069a547))
* **web:** wire onboarding, compliance, privacy, and operator portal ([#160](https://github.com/416rehman/Guardrails/issues/160)) ([27a2b08](https://github.com/416rehman/Guardrails/commit/27a2b083a0669e06b97849277466e21610601b55))
* **windows:** add WSL/Windows agent discovery and doctor telemetry ([#66](https://github.com/416rehman/Guardrails/issues/66)) ([62ad1e4](https://github.com/416rehman/Guardrails/commit/62ad1e4d799743ca7f777cb8a4cd2e81aaa943c8))


### Bug Fixes

* **agents:** close review gaps in the agent setup ([8225f41](https://github.com/416rehman/Guardrails/commit/8225f41f956bc7c07d30353106bea026fc2836b6))
* **agents:** quote the grdr-work-issue description so #n is not a comment ([9f4c0f5](https://github.com/416rehman/Guardrails/commit/9f4c0f541e61cfd07b361a89e9b2475940102ee2))
* **agents:** refuse hook install and answers for unknown formats ([#574](https://github.com/416rehman/Guardrails/issues/574)) ([af9c302](https://github.com/416rehman/Guardrails/commit/af9c3027e5ac83196bf593cff1ac2718572d6b2d))
* **airgap:** anchor sites to the enrolled root across rotation ([#774](https://github.com/416rehman/Guardrails/issues/774)) ([f22ceaa](https://github.com/416rehman/Guardrails/commit/f22ceaaf82a39b07b03b2a779e9b10f35705315e))
* **airgap:** bundle only packs whose own signatures verify ([#714](https://github.com/416rehman/Guardrails/issues/714)) ([529ea8c](https://github.com/416rehman/Guardrails/commit/529ea8cadd6546eaf048fd643ab0edbc2490612c))
* **airgap:** enforce pack limits and test signed loaders ([#740](https://github.com/416rehman/Guardrails/issues/740)) ([e369f87](https://github.com/416rehman/Guardrails/commit/e369f876e9f979da9e6797ce80f2205f921e5d5a))
* **api:** list filters accept values exactly as lists return them ([#1083](https://github.com/416rehman/Guardrails/issues/1083)) ([64af612](https://github.com/416rehman/Guardrails/commit/64af6121b85ad6466c3e26a90c7bd850102b8ef5))
* **approve:** enforce and verify Protected live daemon challenges ([#756](https://github.com/416rehman/Guardrails/issues/756)) ([a1a2b3e](https://github.com/416rehman/Guardrails/commit/a1a2b3ebd652243fc3d0f49795df9579b46afa42))
* **broker:** test stall deadline without wall-clock bound ([#437](https://github.com/416rehman/Guardrails/issues/437)) ([b8a17f6](https://github.com/416rehman/Guardrails/commit/b8a17f623ebcad5af44b79371da324b98c0a4bc4))
* **browser-ext:** drop built-in sample organisation and tenant ids ([#1015](https://github.com/416rehman/Guardrails/issues/1015)) ([dea7292](https://github.com/416rehman/Guardrails/commit/dea7292a664d3ae767c4b12c050bf0448cc3aa1d))
* **browser-ext:** render options and popup in browser tabs ([#709](https://github.com/416rehman/Guardrails/issues/709)) ([28fa0b7](https://github.com/416rehman/Guardrails/commit/28fa0b7157c17d9419573ecc2fe61f5d4c16e739))
* **browser-ext:** validate work domains by label ([#694](https://github.com/416rehman/Guardrails/issues/694)) ([dd73495](https://github.com/416rehman/Guardrails/commit/dd7349591c5195190c5816046ffa499cb75d6ec0))
* **ci:** accept two-part release versions in pin reader ([f49648d](https://github.com/416rehman/Guardrails/commit/f49648d73bc74db8c1aec945174df32252dddf93))
* **ci:** fetch pinned semgrep rules outside workspace checkout ([#61](https://github.com/416rehman/Guardrails/issues/61)) ([1b3d757](https://github.com/416rehman/Guardrails/commit/1b3d75759fdaa93670f4715f5325d46fb7854b5e))
* **ci:** read tool pins through one validating composite action ([65e0356](https://github.com/416rehman/Guardrails/commit/65e0356a5dc180728bbcd0eb4b90c5b12a0c1c0d))
* **ci:** repair macOS clippy and Windows updater confinement ([#211](https://github.com/416rehman/Guardrails/issues/211)) ([518a40c](https://github.com/416rehman/Guardrails/commit/518a40c9c5db3e6e061b47f9d4c12b9a84a261ef))
* **ci:** skip Linux-container tests on non-Linux Docker engines ([#403](https://github.com/416rehman/Guardrails/issues/403)) ([524d18d](https://github.com/416rehman/Guardrails/commit/524d18dc6b62b5855a023feada9d28ceb983e909))
* **cli:** add hook status, audit verify, state backup, and Connect QA ([#72](https://github.com/416rehman/Guardrails/issues/72)) ([1bfa085](https://github.com/416rehman/Guardrails/commit/1bfa085d452883026fb33ac32e0d2daa723f8fba))
* **cli:** doctor checks service, enrolment and hooks, and fails ([#875](https://github.com/416rehman/Guardrails/issues/875)) ([a22057d](https://github.com/416rehman/Guardrails/commit/a22057d1b655bfc979d24adeef3c2e3c06aafa65))
* **cli:** follow exit-code contract and drop --daemon option ([#838](https://github.com/416rehman/Guardrails/issues/838)) ([f71558d](https://github.com/416rehman/Guardrails/commit/f71558dd030967c211fc673dcf3f53bee915c60c))
* **cli:** restore endpoint env vars, exit codes, and preflight order ([#1016](https://github.com/416rehman/Guardrails/issues/1016)) ([183db91](https://github.com/416rehman/Guardrails/commit/183db9128fba195e91af8dc77db499dba740abca))
* **contracts:** align compat, dialer, TCB, model, and audit verifier ([#169](https://github.com/416rehman/Guardrails/issues/169)) ([9d63e88](https://github.com/416rehman/Guardrails/commit/9d63e882a5ff35fb378cffcfcf070222da4e893f))
* **core:** derive policy caps strictly from embedded limits ([#738](https://github.com/416rehman/Guardrails/issues/738)) ([9db7ede](https://github.com/416rehman/Guardrails/commit/9db7ede73ba6088ae8422bac3be51b933014394b))
* **cross-os:** resolve owner SDDL LA and canonicalize cgroup test root ([#157](https://github.com/416rehman/Guardrails/issues/157)) ([cd42fe2](https://github.com/416rehman/Guardrails/commit/cd42fe2350d79e3a2329beab306c1652dd64e7f8))
* **crypto:** enforce key DACLs and hardware custody ([#745](https://github.com/416rehman/Guardrails/issues/745)) ([2bb959b](https://github.com/416rehman/Guardrails/commit/2bb959ba76c3d9c7d2e4a2f5a60cd5558b6df754))
* **crypto:** upgrade chacha20poly1305 0.11 and prost 0.14 ([#101](https://github.com/416rehman/Guardrails/issues/101)) ([3999879](https://github.com/416rehman/Guardrails/commit/3999879b3e7f4b617dd588b0db2f3efe79ef55fd))
* **daemon:** decouple sensor polling from supervision loop ([#861](https://github.com/416rehman/Guardrails/issues/861)) ([19f6e84](https://github.com/416rehman/Guardrails/commit/19f6e84a2ac2db694d8d4b3799ccc2c6867880e3))
* **daemon:** keep contained callers off standard approval sessions ([#888](https://github.com/416rehman/Guardrails/issues/888)) ([356cfb7](https://github.com/416rehman/Guardrails/commit/356cfb7eb32d138758f964a2e45f2d464e5bd7e8))
* **daemon:** load signed org intel packs from data dir for engine ([#511](https://github.com/416rehman/Guardrails/issues/511)) ([901eaa8](https://github.com/416rehman/Guardrails/commit/901eaa88400878b5b84bd9544978d959f59fed3c))
* **daemon:** preserve sensor routing across main merge ([#705](https://github.com/416rehman/Guardrails/issues/705)) ([4355523](https://github.com/416rehman/Guardrails/commit/43555237c2fdfe1fe415d999f473525ab568545b))
* **daemon:** prioritise heartbeats and keep engine bundles ordered ([#778](https://github.com/416rehman/Guardrails/issues/778)) ([6ae3aeb](https://github.com/416rehman/Guardrails/commit/6ae3aeb6614f903a2a9f6132321b42c22b7618be))
* **daemon:** set tls_pins in the Linux node sensor test reply ([#855](https://github.com/416rehman/Guardrails/issues/855)) ([d6c1f04](https://github.com/416rehman/Guardrails/commit/d6c1f040ecc576a933816ac6702a3c299abe7b08))
* **daemon:** start the packaged uplink from the enrolment record ([#501](https://github.com/416rehman/Guardrails/issues/501)) ([168d362](https://github.com/416rehman/Guardrails/commit/168d362d39bc50ab0c305ec9406b0cd101449a19))
* **deploy:** drop dangling hardware-key refs and check deploy paths ([#831](https://github.com/416rehman/Guardrails/issues/831)) ([ceea1fa](https://github.com/416rehman/Guardrails/commit/ceea1fa9fc093fcc48239d1c5ea6b3ccbf983d99))
* **deploy:** include uninstall.toml in .dockerignore build context ([#1005](https://github.com/416rehman/Guardrails/issues/1005)) ([30bb0e5](https://github.com/416rehman/Guardrails/commit/30bb0e514e7801ff7cf829eabc6cb1d183ed1ca4))
* **deploy:** one build context for every server image ([#763](https://github.com/416rehman/Guardrails/issues/763)) ([ba4a91b](https://github.com/416rehman/Guardrails/commit/ba4a91b58c1979e927d9e7cd0fd4bbaab5b1f485))
* **deps:** bump @ui-sdk/core from 0.1.0-beta.16 to 0.1.0-beta.18 in /web ([#607](https://github.com/416rehman/Guardrails/issues/607)) ([c8ef804](https://github.com/416rehman/Guardrails/commit/c8ef804adfc76dd85927770b36600f54b4db72fb))
* **deps:** bump @ui-sdk/core from 0.1.0-beta.18 to 0.1.0-beta.23 in /web ([#729](https://github.com/416rehman/Guardrails/issues/729)) ([f66e24c](https://github.com/416rehman/Guardrails/commit/f66e24c9e43db27dbb251c8f4b56e0a7d6a6cfcd))
* **deps:** bump @ui-sdk/core from 0.1.0-beta.23 to 0.1.0-beta.24 in /web ([#1020](https://github.com/416rehman/Guardrails/issues/1020)) ([810582e](https://github.com/416rehman/Guardrails/commit/810582ecacbc2b9a87c8abfefa0dc2ec642cae83))
* **deps:** bump @ui-sdk/react in /web ([#1019](https://github.com/416rehman/Guardrails/issues/1019)) ([e9dac3a](https://github.com/416rehman/Guardrails/commit/e9dac3a37bd12b143b846f50c3cccaa5933b2b0a))
* **deps:** bump @ui-sdk/react in /web ([#608](https://github.com/416rehman/Guardrails/issues/608)) ([8b2f6d6](https://github.com/416rehman/Guardrails/commit/8b2f6d6a7c35dc240481536765a23996b56a218a))
* **deps:** bump @ui-sdk/react in /web ([#730](https://github.com/416rehman/Guardrails/issues/730)) ([a67ad7b](https://github.com/416rehman/Guardrails/commit/a67ad7bf4cc383971e4036a0ee5ae5fbf1939dee))
* **deps:** bump curve25519-dalek to 5.1.0 for RUSTSEC-2026-0620 ([#405](https://github.com/416rehman/Guardrails/issues/405)) ([d0c34f3](https://github.com/416rehman/Guardrails/commit/d0c34f3dc210ca3b1e0614a9450dad2c8acc108d))
* **deps:** bump the cargo group across 1 directory with 2 updates ([#753](https://github.com/416rehman/Guardrails/issues/753)) ([624c256](https://github.com/416rehman/Guardrails/commit/624c256f13eaf592d44ad4c69bf1c85b904e1fbf))
* **deps:** bump the cargo group across 1 directory with 4 updates ([#632](https://github.com/416rehman/Guardrails/issues/632)) ([e77b924](https://github.com/416rehman/Guardrails/commit/e77b924ee7dcb2a527c5f9f03d39ce86cc0ea75d))
* **deps:** bump the cargo group with 2 updates ([#1021](https://github.com/416rehman/Guardrails/issues/1021)) ([a32c95a](https://github.com/416rehman/Guardrails/commit/a32c95afddd980a2de00271ef730a73b1cf9a83f))
* **deps:** bump the cargo-major group across 1 directory with 4 updates ([#30](https://github.com/416rehman/Guardrails/issues/30)) ([4212969](https://github.com/416rehman/Guardrails/commit/4212969ea19ef7dafb93aab2d502affffd4da9c5))
* **deps:** bump the npm group across 1 directory with 4 updates ([#1018](https://github.com/416rehman/Guardrails/issues/1018)) ([c0baaa5](https://github.com/416rehman/Guardrails/commit/c0baaa573e75671a044346e8cbdf97cb35f89a74))
* **deps:** bump the npm group across 1 directory with 5 updates ([#623](https://github.com/416rehman/Guardrails/issues/623)) ([3d2d408](https://github.com/416rehman/Guardrails/commit/3d2d4083aea8a360a1fd2fde7fb51e886704531c))
* **deps:** bump windows-sys to 0.101 via workspace dependency ([#762](https://github.com/416rehman/Guardrails/issues/762)) ([b48a946](https://github.com/416rehman/Guardrails/commit/b48a9465ade71267458be7c729cbd7b9ddc48a21))
* **deps:** update serde_json to 1.0.157 across Cargo lockfiles ([#1043](https://github.com/416rehman/Guardrails/issues/1043)) ([46b5d7e](https://github.com/416rehman/Guardrails/commit/46b5d7eaaace22993e1a7800d66666032397fe6f))
* **desktop:** read assurance labels from presentation.toml ([#893](https://github.com/416rehman/Guardrails/issues/893)) ([94b5504](https://github.com/416rehman/Guardrails/commit/94b5504d16e3c6b73e4b38dfe379c31aee4d7950))
* **desktop:** true kill-switch state, scroll, copy, stable confirm ([#765](https://github.com/416rehman/Guardrails/issues/765)) ([07ade87](https://github.com/416rehman/Guardrails/commit/07ade8765b7e8de11f8616c699b8869f3d20cf67))
* **detect:** enforce mode scope, step-up weakening, and locked floors ([#1072](https://github.com/416rehman/Guardrails/issues/1072)) ([be80889](https://github.com/416rehman/Guardrails/commit/be808896b9029974b69236d83b8583cb74818631))
* **dev-tooling:** self-recover stale fetch locks and batch hook reads ([#735](https://github.com/416rehman/Guardrails/issues/735)) ([0676dfb](https://github.com/416rehman/Guardrails/commit/0676dfb5b12f0e25afde4b427bfee1728d5a5131))
* **dev:** bound git worktree prune timeout in worktree.mjs ([9d3da0a](https://github.com/416rehman/Guardrails/commit/9d3da0aaf33b0c137561dbe0975fe8ede2bdab69))
* **dev:** chunk batch-audit diff generation past 120 files ([0d2c72f](https://github.com/416rehman/Guardrails/commit/0d2c72fa1183e708566543c8eb1229d98ac883aa))
* **dev:** clean workspace crates in pool and harden merge queue ([#725](https://github.com/416rehman/Guardrails/issues/725)) ([edcffb5](https://github.com/416rehman/Guardrails/commit/edcffb5b00c59cd82fac7664573716b87146abea))
* **dev:** clear Semgrep findings in verify-plan and gemini gate test ([338b2e6](https://github.com/416rehman/Guardrails/commit/338b2e6003c2e4304f906e16cb4f7e9d165a543a))
* **dev:** deduplicate merge queue checks by latest run ([#708](https://github.com/416rehman/Guardrails/issues/708)) ([f912fed](https://github.com/416rehman/Guardrails/commit/f912fed2c943c0f62a6b2d71ff12d72ac55b7bc0))
* **dev:** enforce FIFO ticket queueing in build-pool slots ([7512ba4](https://github.com/416rehman/Guardrails/commit/7512ba47191a22d46fa0ba154d4bc8e4b36bcda6))
* **dev:** order merge-queue check dedupe by run ID and attempt ([edbd90f](https://github.com/416rehman/Guardrails/commit/edbd90faf314ba7a2ecb044861ee5007e58da0d9))
* **discovery:** use the replay socket stream iterator ([#696](https://github.com/416rehman/Guardrails/issues/696)) ([d31e12a](https://github.com/416rehman/Guardrails/commit/d31e12ad1345f4f62725afe3850fa6065ba7c318))
* **e2e:** eliminate strict-mode locator violation and mobile SSE race ([#176](https://github.com/416rehman/Guardrails/issues/176)) ([57c0d3a](https://github.com/416rehman/Guardrails/commit/57c0d3a2205d70c7da2afa1541f2b0614e91b404)), closes [#172](https://github.com/416rehman/Guardrails/issues/172)
* **engine:** answer a stale-epoch decision instead of exiting ([#908](https://github.com/416rehman/Guardrails/issues/908)) ([b4679ad](https://github.com/416rehman/Guardrails/commit/b4679ad1092c8cea452210d1d2d542c64f23dde9))
* **export:** scrub spaced, JSON, and quoted SecretMarkerPack values ([#1029](https://github.com/416rehman/Guardrails/issues/1029)) ([a26e71a](https://github.com/416rehman/Guardrails/commit/a26e71a49e8116612856cb852d1857bae72d685f))
* **federation:** share one-time token use across replicas ([#899](https://github.com/416rehman/Guardrails/issues/899)) ([389fe89](https://github.com/416rehman/Guardrails/commit/389fe89e8be50da10fcccc6e0677e3ca83c49772))
* **federation:** token issuer and trusted issuers from server settings ([#723](https://github.com/416rehman/Guardrails/issues/723)) ([0d865b1](https://github.com/416rehman/Guardrails/commit/0d865b16e3e46f15a2111934847c77c71ea67ea3))
* **fleet:** sign device check-in replies so endpoints accept them ([#504](https://github.com/416rehman/Guardrails/issues/504)) ([0277b4c](https://github.com/416rehman/Guardrails/commit/0277b4ca35b8578eef8bcd804b85af13989e71da))
* **fs:** allow macOS root symlinks in ancestor directory checks ([#98](https://github.com/416rehman/Guardrails/issues/98)) ([17c392d](https://github.com/416rehman/Guardrails/commit/17c392db87faafcb9b6458d4638405acf7c036c5))
* **grdr:** handle mixed system CA bundles in preflight ([#700](https://github.com/416rehman/Guardrails/issues/700)) ([d887784](https://github.com/416rehman/Guardrails/commit/d887784e60aa1b761729920fe5faab216f5da587))
* **hook:** align Protected-profile offline spool writes with daemon ingestion ([#1066](https://github.com/416rehman/Guardrails/issues/1066)) ([9f80a62](https://github.com/416rehman/Guardrails/commit/9f80a62e7e4a71b5a3fe8b9989f8db423b5d454c))
* **hook:** exactly-once spool ingest, data-driven fields, upgrades ([#892](https://github.com/416rehman/Guardrails/issues/892)) ([0499c6c](https://github.com/416rehman/Guardrails/commit/0499c6c3861834c17a0637a82734d1ecab5429e0))
* **hooks:** avoid angle brackets in review-check template literal ([f5edfef](https://github.com/416rehman/Guardrails/commit/f5edfefa52994a6b6d9e3c189c940ccf3bf661ec))
* **hooks:** clear semgrep findings in skill-gate ([86870cc](https://github.com/416rehman/Guardrails/commit/86870ccba7f29878729b4537064acaf92af366e5))
* **hooks:** drop parse errors only for literal program names ([ea7fea2](https://github.com/416rehman/Guardrails/commit/ea7fea2c0b7fd815686f5b17fdc63b9301f13130))
* **hooks:** enforce checks across all commit-creating git commands ([25c983d](https://github.com/416rehman/Guardrails/commit/25c983da6b4eff93373205e2a4f0848757d4361d))
* **hooks:** enforce deterministic screenshot ban in Claude commits ([65a9750](https://github.com/416rehman/Guardrails/commit/65a9750d62ac2e54c0a44c7234937029ab5670e7))
* **hooks:** enforce wait-loop check in Antigravity PreToolUse hook ([843e610](https://github.com/416rehman/Guardrails/commit/843e6108632eaa9c629bfea2cbe3efbc03c66a73))
* **hooks:** find the program each wrapper runs before dropping errors ([321d116](https://github.com/416rehman/Guardrails/commit/321d116f55a9eace5352bed1d24813caf04c0aef))
* **hooks:** ignore shell redirections when parsing git push refspecs ([7e8814f](https://github.com/416rehman/Guardrails/commit/7e8814ff19fe60a9889ee8aac7f0f9fdedddcae4))
* **hooks:** judge only branch-owned paths in merge commits of main ([#618](https://github.com/416rehman/Guardrails/issues/618)) ([95a76a6](https://github.com/416rehman/Guardrails/commit/95a76a677a5e70f98ced95d0e6a70daf40f79a15))
* **hooks:** read the wait-loop command as words, not one regex ([14de341](https://github.com/416rehman/Guardrails/commit/14de3410058863e3d5c7dbb495b4a7b75687238b))
* **hooks:** skip parse errors for commands that cannot reach git ([baef076](https://github.com/416rehman/Guardrails/commit/baef076c00f9752e66890a326406b2e717caf386))
* **hooks:** skip screenshot audit for markdown-only UI changes ([#468](https://github.com/416rehman/Guardrails/issues/468)) ([a36b462](https://github.com/416rehman/Guardrails/commit/a36b462ce63d0ed5b6409bb1736168c8c7fa5f53))
* **hooks:** support CLI flags and stdin timeout in structure-check ([c48715a](https://github.com/416rehman/Guardrails/commit/c48715ac614c12ede410d50b5797686a32e876c6))
* **hooks:** use static switch dispatch in git-commit-gate ([9763ce8](https://github.com/416rehman/Guardrails/commit/9763ce849e29db42714eebbbc5cf85e1280841a2))
* **ipc:** scope grants to caller accounts and harden local trust ([#853](https://github.com/416rehman/Guardrails/issues/853)) ([f46fab1](https://github.com/416rehman/Guardrails/commit/f46fab143b1c97c0b42f5270c393da431f93eee5))
* **keys:** harden cloud KMS rotation, classification and binding ([#891](https://github.com/416rehman/Guardrails/issues/891)) ([5276dea](https://github.com/416rehman/Guardrails/commit/5276dea2df92de3ef8c1e1e7a9aa5c33eec2fbfc))
* **kit:** a model limit counts no attempt, and fable may have no agent ([964e399](https://github.com/416rehman/Guardrails/commit/964e3992f9e5555d728eba52a58c9f861cf6c42c))
* **kit:** anchor protected deny rules at the root and suffix staged copies ([285cf08](https://github.com/416rehman/Guardrails/commit/285cf080afc3715aaf6c532846e5131a52633fa0))
* **kit:** end a lock heartbeat with its lock and accept CRLF checkouts ([06e99f5](https://github.com/416rehman/Guardrails/commit/06e99f5127903ba8ba0dffe2dd99c6131dc1ecfd))
* **kit:** fix the flaky tests, the stale tree digest and pipe drain ([2faea40](https://github.com/416rehman/Guardrails/commit/2faea40533722c4fd7771d151f2cb7b263439052))
* **kit:** let agent sessions write in dontAsk and run the seed hands-off ([fa59d4b](https://github.com/416rehman/Guardrails/commit/fa59d4b462e24735949a9f8c90f5460d80692674))
* **kit:** make session locks, seed restarts and review records safe ([eb16e9f](https://github.com/416rehman/Guardrails/commit/eb16e9f01497a2ff2a5d35eb74493b1c6c6f7a01))
* **kit:** plan blocked work first and react to a session end at once ([ad99a25](https://github.com/416rehman/Guardrails/commit/ad99a25912c25050b086b67bc73417469bf873c6))
* **kit:** render Quoted agent text with auto direction, cap, flags ([#877](https://github.com/416rehman/Guardrails/issues/877)) ([b091f37](https://github.com/416rehman/Guardrails/commit/b091f37093125dc6b3fde087f45a01e3d1c30ac3))
* **kit:** the dispatcher leaves meta and agent-kit issues alone ([8edee60](https://github.com/416rehman/Guardrails/commit/8edee60e9234832e31b6f5b866f18425107b3e63))
* **kit:** unblock evaluators, planners and the merge queue in dontAsk ([6cd7a7e](https://github.com/416rehman/Guardrails/commit/6cd7a7e110ec29c787f825f474794126d88b5432))
* **lab:** enable Defender real-time monitoring on windows-2025 ([#2040](https://github.com/416rehman/Guardrails/issues/2040)) ([48350a6](https://github.com/416rehman/Guardrails/commit/48350a6710ce4d3b5b83253f7e32e19518ec7c84))
* **lake:** split flush output so large trace days stay readable ([#402](https://github.com/416rehman/Guardrails/issues/402)) ([daec0f6](https://github.com/416rehman/Guardrails/commit/daec0f6b3dfdc0406f0bad31153218a2fdf28259))
* **model:** cap repeated list lengths from limits.toml ([#741](https://github.com/416rehman/Guardrails/issues/741)) ([1962f09](https://github.com/416rehman/Guardrails/commit/1962f09d71d228166023ad2d2999346b295c443e))
* **notifications:** sign webhook notifications ([#712](https://github.com/416rehman/Guardrails/issues/712)) ([3c93327](https://github.com/416rehman/Guardrails/commit/3c93327edc0f7add16d2ad021b2c6f82f875f56e))
* **operator:** harden support access storage, policy and break-glass ([#860](https://github.com/416rehman/Guardrails/issues/860)) ([fc236f0](https://github.com/416rehman/Guardrails/commit/fc236f0497ed2392ac6d27e564aa718679fcac3e))
* **operator:** seal operator realm, audit and ceiling from tenants ([#822](https://github.com/416rehman/Guardrails/issues/822)) ([979f7e0](https://github.com/416rehman/Guardrails/commit/979f7e0929b55d4b0bff442a3d16cc6641bd2e5f))
* **owners:** route the macos, windows, content and server paths ([5bf76a9](https://github.com/416rehman/Guardrails/commit/5bf76a9364c82cf04e55d552d87b13733f87d10c))
* **packaging:** keep the generated plist header valid XML ([#842](https://github.com/416rehman/Guardrails/issues/842)) ([979935f](https://github.com/416rehman/Guardrails/commit/979935f9005b532ea1da7314cc002f0a05f5d82b))
* **packaging:** libexec discovery, Linux service, WiX, entitlements ([#1048](https://github.com/416rehman/Guardrails/issues/1048)) ([935eacf](https://github.com/416rehman/Guardrails/commit/935eacfa1101c97f8738675567e54fd6ba310ed8))
* **packs:** remove sample intel pack from shipped content ([#446](https://github.com/416rehman/Guardrails/issues/446)) ([f475d5a](https://github.com/416rehman/Guardrails/commit/f475d5a292d56b2b1524c3adc1f84e44b5b810f2))
* **peer-os:** end parent-chain walk at exited ancestors ([#602](https://github.com/416rehman/Guardrails/issues/602)) ([e79a39e](https://github.com/416rehman/Guardrails/commit/e79a39ed48489f1416440069b8599cfa65bc7320))
* **peer-os:** report an exited process as exited on Windows ([#710](https://github.com/416rehman/Guardrails/issues/710)) ([24c5a14](https://github.com/416rehman/Guardrails/commit/24c5a14e06d98d6c880181510cf741b3ccc5ba69))
* **peer-os:** use fixed-size chunks for Linux IPv6 parsing ([#706](https://github.com/416rehman/Guardrails/issues/706)) ([9a6abe9](https://github.com/416rehman/Guardrails/commit/9a6abe92a0a7949978f48f206ce1653300ca8da6))
* **policy:** enforce grant consumption, device scope, and approval expiry ([#6](https://github.com/416rehman/Guardrails/issues/6)) ([320d07a](https://github.com/416rehman/Guardrails/commit/320d07a85d75844b168d696a241fdb66bca3b31c))
* **policy:** preserve session verdicts, Cedar labels, and file taint ([#1052](https://github.com/416rehman/Guardrails/issues/1052)) ([8f7d320](https://github.com/416rehman/Guardrails/commit/8f7d320632a182fa9f3ca855ab31c7f115761331))
* **policy:** unify Essentials, YAML lists, pack signing, and Sigma ([#174](https://github.com/416rehman/Guardrails/issues/174)) ([0bca122](https://github.com/416rehman/Guardrails/commit/0bca122c556ae4ce42bc080f95acc74537792574)), closes [#134](https://github.com/416rehman/Guardrails/issues/134)
* **proxy:** decode Bedrock, Responses, WS, webhook, and SaaS checks ([#1055](https://github.com/416rehman/Guardrails/issues/1055)) ([f274e61](https://github.com/416rehman/Guardrails/commit/f274e6164f16d1d4204c57344925a71ef3ecad07))
* **proxy:** resolve desktop user-SID attribution in protected mode ([#739](https://github.com/416rehman/Guardrails/issues/739)) ([9a36036](https://github.com/416rehman/Guardrails/commit/9a36036f071535d189939a29ba633b04fe8ec497))
* **proxy:** serve available loopback addresses ([#711](https://github.com/416rehman/Guardrails/issues/711)) ([86c6c33](https://github.com/416rehman/Guardrails/commit/86c6c3367b683422b3c19879002e49b37147844c))
* **rel-postgres:** compare canonical jsonb in PutKvIfUnchanged ([#1032](https://github.com/416rehman/Guardrails/issues/1032)) ([1b66f7e](https://github.com/416rehman/Guardrails/commit/1b66f7e4db524f2230c3c040f240a1be6eb5271b))
* **release:** match only grdr crate folders in workspace members ([#902](https://github.com/416rehman/Guardrails/issues/902)) ([871b93a](https://github.com/416rehman/Guardrails/commit/871b93aeea8d7bbf55d89317b9ff31db97399245))
* **release:** resolve Cargo test dependency cycles ([#1095](https://github.com/416rehman/Guardrails/issues/1095)) ([4a9d991](https://github.com/416rehman/Guardrails/commit/4a9d9912696d4e160319d0070f6aec80533a028b))
* **release:** root signers verify draft time and keys ([#1046](https://github.com/416rehman/Guardrails/issues/1046)) ([14f2de8](https://github.com/416rehman/Guardrails/commit/14f2de8c2c5c5ac2cb8419be8acd7c281a4c3121))
* **sandbox:** contain workers by pack profile, Seatbelt files, jobs ([#864](https://github.com/416rehman/Guardrails/issues/864)) ([8ae2dbd](https://github.com/416rehman/Guardrails/commit/8ae2dbd1c257f8a181205698c911d46965797172))
* **sandbox:** serialize Linux proxy bridge socket unit tests ([#754](https://github.com/416rehman/Guardrails/issues/754)) ([612ad57](https://github.com/416rehman/Guardrails/commit/612ad577d38ee0eab6e54065f1535ab6593c32ed))
* **scripts:** scan past cfg(test) items and check unsafe register spans ([#406](https://github.com/416rehman/Guardrails/issues/406)) ([52876fc](https://github.com/416rehman/Guardrails/commit/52876fc5f83041c9c2b0e338587f017aef151d3d))
* **security:** put the fastpath crates in the trust core ([572e759](https://github.com/416rehman/Guardrails/commit/572e75915a7a6a8ae664bf4f38f18e896af7c16d))
* **sensor-macos:** enforce macOS allowlists, ES responses and XPC tiers ([#837](https://github.com/416rehman/Guardrails/issues/837)) ([1edfe7c](https://github.com/416rehman/Guardrails/commit/1edfe7c14343538f736cf901eb1c59b29ee6c1ca))
* **sensor-windows:** box Sysmon variant in CapturedWindowsEvent ([#689](https://github.com/416rehman/Guardrails/issues/689)) ([8724d1a](https://github.com/416rehman/Guardrails/commit/8724d1a9d05947940a5bd4625148f7a50c10bdbb))
* **sensor-windows:** re-arm BFE watch and keep state on client lag ([#1047](https://github.com/416rehman/Guardrails/issues/1047)) ([6f2068f](https://github.com/416rehman/Guardrails/commit/6f2068f2c492e6f97411a5c8b006a9c21c2d9792))
* **sensor-windows:** stream AMSI, complete WFP fences, native Dev Drive ([#843](https://github.com/416rehman/Guardrails/issues/843)) ([a816f7a](https://github.com/416rehman/Guardrails/commit/a816f7ac4a8313829ecdb3ca3a0a139290c1bd13))
* **server:** authenticate device check-ins with enrolled device keys ([#728](https://github.com/416rehman/Guardrails/issues/728)) ([ba95219](https://github.com/416rehman/Guardrails/commit/ba95219ef5a3cd7117921e5f41e6cd41319339dc))
* **server:** bracket host clock around the PostgreSQL skew probe ([#832](https://github.com/416rehman/Guardrails/issues/832)) ([a109233](https://github.com/416rehman/Guardrails/commit/a10923324d17ef449f9f5c4a72f2d61497c0e470))
* **server:** check start-up credentials before opening any port ([#886](https://github.com/416rehman/Guardrails/issues/886)) ([b1ec640](https://github.com/416rehman/Guardrails/commit/b1ec640d8560c47656f376f2355ad548217cb61b))
* **server:** create private outbox test directories on Unix ([#726](https://github.com/416rehman/Guardrails/issues/726)) ([c08b850](https://github.com/416rehman/Guardrails/commit/c08b850fd14f73b94c1f6ae42de492eb89266fe6))
* **server:** expire the Operator bootstrap token and keep it private ([#841](https://github.com/416rehman/Guardrails/issues/841)) ([fce3356](https://github.com/416rehman/Guardrails/commit/fce3356f12eb3e81481e976cde0eed85f5cbbfb2))
* **server:** fence-safe migrate, lease renewal and graceful stop ([#865](https://github.com/416rehman/Guardrails/issues/865)) ([7d136b7](https://github.com/416rehman/Guardrails/commit/7d136b7b311a86da99fc9e9b491dd422e3b4b65d))
* **server:** keep REST access audit path parameters authoritative ([#1086](https://github.com/416rehman/Guardrails/issues/1086)) ([1d494e3](https://github.com/416rehman/Guardrails/commit/1d494e34e38d90fb4da95c065857105a628b3844))
* **server:** lossless resumable migrate and live backend preflight ([#828](https://github.com/416rehman/Guardrails/issues/828)) ([c8fee00](https://github.com/416rehman/Guardrails/commit/c8fee004f3856aa93ebaa0bc492fa24c3c21e35e))
* **server:** require verified TLS to back ends in production profiles ([#827](https://github.com/416rehman/Guardrails/issues/827)) ([146f11b](https://github.com/416rehman/Guardrails/commit/146f11b248f7e4df0f3b0bd0ebe6cf0d49167dce))
* **server:** serialize writer lease renewal with graceful release ([#1010](https://github.com/416rehman/Guardrails/issues/1010)) ([511639e](https://github.com/416rehman/Guardrails/commit/511639e83a1ada1cadb45710b243981ec4f2e7a6))
* **server:** show a one-time console sign-in link ([#722](https://github.com/416rehman/Guardrails/issues/722)) ([3e7c10e](https://github.com/416rehman/Guardrails/commit/3e7c10e9450a5e4d8f155dbe5767649fab05989b))
* **server:** sign packs at publish and receipts at decision ([#699](https://github.com/416rehman/Guardrails/issues/699)) ([69d5f1a](https://github.com/416rehman/Guardrails/commit/69d5f1a5452140460a12bd8e15d47a4d85424f90))
* **storage:** create and upgrade relational DB safely on start ([#746](https://github.com/416rehman/Guardrails/issues/746)) ([18c2bea](https://github.com/416rehman/Guardrails/commit/18c2beac01eebad6ecc27c4bc47557b99e7cf95c))
* **store-local:** refuse every unsealed daemon state snapshot ([#867](https://github.com/416rehman/Guardrails/issues/867)) ([955972c](https://github.com/416rehman/Guardrails/commit/955972caddb80b35bcc1b03b5958fbf2ca6afdef))
* **test:** give engine and daemon IPC tests their own deadline ([#764](https://github.com/416rehman/Guardrails/issues/764)) ([68be359](https://github.com/416rehman/Guardrails/commit/68be35969dc6f120caf34e0dd4ee975775880594))
* **trace:** show steps with unknown origin as unverified ([#713](https://github.com/416rehman/Guardrails/issues/713)) ([db545dd](https://github.com/416rehman/Guardrails/commit/db545dd57fa6ad69012f4d4f937c2c52822f3e08))
* **trust-core:** add RFC 0002 entries to security/trust-core.paths ([#2081](https://github.com/416rehman/Guardrails/issues/2081)) ([ccbce21](https://github.com/416rehman/Guardrails/commit/ccbce21e0f42c39db09376791dd9f67feb5cc543))
* **ui:** show no-receipt trace steps as neutral instead of Allow ([#761](https://github.com/416rehman/Guardrails/issues/761)) ([2bd5897](https://github.com/416rehman/Guardrails/commit/2bd5897d00f8440f6a7ce2b8c9ff51dda3a200af))
* **uninstall:** wait for Windows services to stop before cleanup ([#1077](https://github.com/416rehman/Guardrails/issues/1077)) ([29fb3a4](https://github.com/416rehman/Guardrails/commit/29fb3a4566a1884852f9bae8bb09aff7eebdb430))
* **update:** enforce TUF 1.0 key uniqueness and verification ([#751](https://github.com/416rehman/Guardrails/issues/751)) ([0a03025](https://github.com/416rehman/Guardrails/commit/0a03025fa2302aa2f2ad0bda4107034518edca53))
* **updater:** keep journal key owner-only, refuse unverified state ([#823](https://github.com/416rehman/Guardrails/issues/823)) ([031141f](https://github.com/416rehman/Guardrails/commit/031141fe94dc5ae0c4f5bb228501d754be6da591))
* **uplink:** verify transport cert signatures, IP rules, TLS 1.3 and proxy ([#744](https://github.com/416rehman/Guardrails/issues/744)) ([55ffc1e](https://github.com/416rehman/Guardrails/commit/55ffc1ef3771f4679fbf278a8788dad9bd6f1539))
* **web:** make RuleHistoryDialog scrollable with distinct aria-labels ([#1087](https://github.com/416rehman/Guardrails/issues/1087)) ([b711ba9](https://github.com/416rehman/Guardrails/commit/b711ba93e37b03060ab7b5f3b6d55a3340fc3b11))
* **windows:** harden WFP SID validation and BFE FFI RAII guards ([#162](https://github.com/416rehman/Guardrails/issues/162)) ([c2178fa](https://github.com/416rehman/Guardrails/commit/c2178fa49df8dabcf1af649247c9d64d65766649))


### Performance Improvements

* **ci:** tune PR CodeQL queries and paths while keeping full scans ([#693](https://github.com/416rehman/Guardrails/issues/693)) ([7577ef1](https://github.com/416rehman/Guardrails/commit/7577ef1d994065fd4de842578732dd095da77334))
* **dev:** scale build-pool Rust slots to 5 on 16+ thread hosts ([b095c43](https://github.com/416rehman/Guardrails/commit/b095c437a1df68fb19a9820b79dd7a1ed8ea8bdd))
* **hooks:** batch git blob reads in security-audit-check ([#103](https://github.com/416rehman/Guardrails/issues/103)) ([c3aca90](https://github.com/416rehman/Guardrails/commit/c3aca90053881ccceddde746747417184363633f))
* **hooks:** run shell PreToolUse checks in one process ([4e0bce3](https://github.com/416rehman/Guardrails/commit/4e0bce3080801f2167eab5f389da3c02ba27f961))
</details>

<details><summary>chart-grdr-server: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/chart-grdr-server-v0.1.0...chart-grdr-server-v0.1.1) (2026-12-10)


### Features

* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **deploy:** add packaging, Helm, Terraform, and config registries ([#93](https://github.com/416rehman/Guardrails/issues/93)) ([cbe387b](https://github.com/416rehman/Guardrails/commit/cbe387b049dae07e8882ec5ec99dad91458503a8))
* **deploy:** harden systemd, helm, docker, and airgap qa smoke ([#177](https://github.com/416rehman/Guardrails/issues/177)) ([497a9b6](https://github.com/416rehman/Guardrails/commit/497a9b6b97564174e675cabb094d077bfef31d9e))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))


### Bug Fixes

* **deploy:** drop dangling hardware-key refs and check deploy paths ([#831](https://github.com/416rehman/Guardrails/issues/831)) ([ceea1fa](https://github.com/416rehman/Guardrails/commit/ceea1fa9fc093fcc48239d1c5ea6b3ccbf983d99))
* **federation:** token issuer and trusted issuers from server settings ([#723](https://github.com/416rehman/Guardrails/issues/723)) ([0d865b1](https://github.com/416rehman/Guardrails/commit/0d865b16e3e46f15a2111934847c77c71ea67ea3))
* **server:** create private outbox test directories on Unix ([#726](https://github.com/416rehman/Guardrails/issues/726)) ([c08b850](https://github.com/416rehman/Guardrails/commit/c08b850fd14f73b94c1f6ae42de492eb89266fe6))
* **server:** fence-safe migrate, lease renewal and graceful stop ([#865](https://github.com/416rehman/Guardrails/issues/865)) ([7d136b7](https://github.com/416rehman/Guardrails/commit/7d136b7b311a86da99fc9e9b491dd422e3b4b65d))
* **storage:** create and upgrade relational DB safely on start ([#746](https://github.com/416rehman/Guardrails/issues/746)) ([18c2bea](https://github.com/416rehman/Guardrails/commit/18c2beac01eebad6ecc27c4bc47557b99e7cf95c))
</details>

<details><summary>chart-grdr-node-sensor: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/chart-grdr-node-sensor-v0.1.0...chart-grdr-node-sensor-v0.1.1) (2026-12-10)


### Features

* **deploy:** add packaging, Helm, Terraform, and config registries ([#93](https://github.com/416rehman/Guardrails/issues/93)) ([cbe387b](https://github.com/416rehman/Guardrails/commit/cbe387b049dae07e8882ec5ec99dad91458503a8))
* **deploy:** harden systemd, helm, docker, and airgap qa smoke ([#177](https://github.com/416rehman/Guardrails/issues/177)) ([497a9b6](https://github.com/416rehman/Guardrails/commit/497a9b6b97564174e675cabb094d077bfef31d9e))
* **sensor-linux:** implement eBPF, fanotify, seccomp, DNS, and CRI ([#183](https://github.com/416rehman/Guardrails/issues/183)) ([f8d7d1f](https://github.com/416rehman/Guardrails/commit/f8d7d1f543e9f84ea58535c9e8fa0cd311580e5e))


### Bug Fixes

* **daemon:** start the packaged uplink from the enrolment record ([#501](https://github.com/416rehman/Guardrails/issues/501)) ([168d362](https://github.com/416rehman/Guardrails/commit/168d362d39bc50ab0c305ec9406b0cd101449a19))
</details>

<details><summary>tf-aws: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/tf-aws-v0.1.0...tf-aws-v0.1.1) (2026-12-10)


### Features

* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **deploy:** add packaging, Helm, Terraform, and config registries ([#93](https://github.com/416rehman/Guardrails/issues/93)) ([cbe387b](https://github.com/416rehman/Guardrails/commit/cbe387b049dae07e8882ec5ec99dad91458503a8))
* **deploy:** harden systemd, helm, docker, and airgap qa smoke ([#177](https://github.com/416rehman/Guardrails/issues/177)) ([497a9b6](https://github.com/416rehman/Guardrails/commit/497a9b6b97564174e675cabb094d077bfef31d9e))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))
</details>

<details><summary>tf-gcp: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/tf-gcp-v0.1.0...tf-gcp-v0.1.1) (2026-12-10)


### Features

* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **deploy:** add packaging, Helm, Terraform, and config registries ([#93](https://github.com/416rehman/Guardrails/issues/93)) ([cbe387b](https://github.com/416rehman/Guardrails/commit/cbe387b049dae07e8882ec5ec99dad91458503a8))
* **deploy:** harden systemd, helm, docker, and airgap qa smoke ([#177](https://github.com/416rehman/Guardrails/issues/177)) ([497a9b6](https://github.com/416rehman/Guardrails/commit/497a9b6b97564174e675cabb094d077bfef31d9e))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))
</details>

<details><summary>tf-azure: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/tf-azure-v0.1.0...tf-azure-v0.1.1) (2026-12-10)


### Features

* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **deploy:** add packaging, Helm, Terraform, and config registries ([#93](https://github.com/416rehman/Guardrails/issues/93)) ([cbe387b](https://github.com/416rehman/Guardrails/commit/cbe387b049dae07e8882ec5ec99dad91458503a8))
* **deploy:** harden systemd, helm, docker, and airgap qa smoke ([#177](https://github.com/416rehman/Guardrails/issues/177)) ([497a9b6](https://github.com/416rehman/Guardrails/commit/497a9b6b97564174e675cabb094d077bfef31d9e))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))
</details>

<details><summary>grdr-cli: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-cli-v0.1.0...grdr-cli-v0.1.1) (2026-12-10)


### Features

* **agents:** dynamic P14 catalogue, discovery, and hook broker ([#131](https://github.com/416rehman/Guardrails/issues/131)) ([b977a7f](https://github.com/416rehman/Guardrails/commit/b977a7f5eddcde3433819e7ae91f435f7a676f8b))
* **airgap:** add bundles, mirrors, TUF cohorts, and verify CLI ([#175](https://github.com/416rehman/Guardrails/issues/175)) ([8e4cde7](https://github.com/416rehman/Guardrails/commit/8e4cde764f21c36334ab1b2e0d5dff693cebe30e))
* **airgap:** add S-31 conformance, CLI ops, signed packs, and CRA docs ([#94](https://github.com/416rehman/Guardrails/issues/94)) ([d6ea3b0](https://github.com/416rehman/Guardrails/commit/d6ea3b09a50f509d4ebc3e68cbc5a5412271edf3))
* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **approvals:** wire daemon-owned local approval queue ([#743](https://github.com/416rehman/Guardrails/issues/743)) ([bda289d](https://github.com/416rehman/Guardrails/commit/bda289d480a64c9421eb4235afb3b9b166e71c9f))
* **cli:** grdr uninstall restores agent settings and removes state ([#879](https://github.com/416rehman/Guardrails/issues/879)) ([1952151](https://github.com/416rehman/Guardrails/commit/1952151331bd915cea49c7ceda23fcc0cbdcf86b))
* **compliance:** wire YAML packs, dual-approver holds, DSAR, and OSCAL ([#170](https://github.com/416rehman/Guardrails/issues/170)) ([017d603](https://github.com/416rehman/Guardrails/commit/017d60308bf8000565019ba45f18328d46e5b7d9))
* **console:** add named users, trace waterfall, and skills inventory ([#37](https://github.com/416rehman/Guardrails/issues/37)) ([306bd36](https://github.com/416rehman/Guardrails/commit/306bd36c4ffc58e98889a5e93e3c8729a2ec79cd))
* **daemon:** seal daemon state snapshot with rollback HWM ([#757](https://github.com/416rehman/Guardrails/issues/757)) ([42a33a4](https://github.com/416rehman/Guardrails/commit/42a33a4df3ed191241d92222f08faedfebc251a6))
* **daemon:** wire live sensors, engine/detect/intel loop, uplink Dialer, CLI OS-IPC, and fix service flags ([#181](https://github.com/416rehman/Guardrails/issues/181)) ([0e0301a](https://github.com/416rehman/Guardrails/commit/0e0301a29224edc80bd152a6dbd31c2dcafc9c87))
* **deploy:** harden systemd, helm, docker, and airgap qa smoke ([#177](https://github.com/416rehman/Guardrails/issues/177)) ([497a9b6](https://github.com/416rehman/Guardrails/commit/497a9b6b97564174e675cabb094d077bfef31d9e))
* **desktop:** connect grdr-desktop, grdr-tray, and grdr-approve to live daemon IPC with OS biometrics and CLI polish ([#186](https://github.com/416rehman/Guardrails/issues/186)) ([cffc228](https://github.com/416rehman/Guardrails/commit/cffc22856c44d70bec2233c0206437548c8eb087))
* **endpoint:** add local store, journaled hook installer, and codecs ([#11](https://github.com/416rehman/Guardrails/issues/11)) ([cbeef64](https://github.com/416rehman/Guardrails/commit/cbeef64551127711f472b35bea14042bd66de3f3))
* implement API server, endpoint agent, and Web Console ([963dba1](https://github.com/416rehman/Guardrails/commit/963dba1a8dfe1742e6ae97dfee333ff716b0771d))
* **interface:** route registry v2 generates console navigation ([#889](https://github.com/416rehman/Guardrails/issues/889)) ([8744d28](https://github.com/416rehman/Guardrails/commit/8744d2884977101f91df103b6d9eb14f6095a790))
* **keys:** trust each signing key only for its stated purposes ([#626](https://github.com/416rehman/Guardrails/issues/626)) ([0a8857c](https://github.com/416rehman/Guardrails/commit/0a8857c7dab23ee8eb75f4e44e8060164d732a79))
* **policy:** migrate grdr-core evaluator to Cedar 4.x ([#59](https://github.com/416rehman/Guardrails/issues/59)) ([9b50033](https://github.com/416rehman/Guardrails/commit/9b5003348d69680da0ad7c7c58a604ed697692df))
* **release-sec:** wire multi-os dist, sbom/vex/csaf, dast/fuzz, and fips ([#168](https://github.com/416rehman/Guardrails/issues/168)) ([7abe982](https://github.com/416rehman/Guardrails/commit/7abe982f4bade10683e88c1a69783ecd0c267548))
* **release:** split root ceremony keys per role and environment ([#854](https://github.com/416rehman/Guardrails/issues/854)) ([97e0cda](https://github.com/416rehman/Guardrails/commit/97e0cdacfcacb96d5d49cd70290f2a4c5d942e6a))
* **runtime:** add MCP stdio broker and process containment launcher ([#13](https://github.com/416rehman/Guardrails/issues/13)) ([18c9df4](https://github.com/416rehman/Guardrails/commit/18c9df41696cd66cb049d5f78300b3845ec49ed2))
* **schema:** complete canonical v1alpha1 schemas and audit chain ([#112](https://github.com/416rehman/Guardrails/issues/112)) ([0dbf7b4](https://github.com/416rehman/Guardrails/commit/0dbf7b454f2a5fa394690dc1bb544e72dbfae7fc))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))
* **server:** wire live events to configured integrations ([#500](https://github.com/416rehman/Guardrails/issues/500)) ([3b4a030](https://github.com/416rehman/Guardrails/commit/3b4a0300ef0a4154493651ff563f2ab21d26bc84))
* **storage:** implement lake, postgres, nats, and profile wiring ([#82](https://github.com/416rehman/Guardrails/issues/82)) ([85e2fce](https://github.com/416rehman/Guardrails/commit/85e2fce5e4345e0af36c793539d5117034773066))
* **verify-artefact:** pin SLSA v1 provenance and refusal codes ([#820](https://github.com/416rehman/Guardrails/issues/820)) ([a016645](https://github.com/416rehman/Guardrails/commit/a0166456b80fa8e406ed7378a7e184163a754381))
* **windows:** add WSL/Windows agent discovery and doctor telemetry ([#66](https://github.com/416rehman/Guardrails/issues/66)) ([62ad1e4](https://github.com/416rehman/Guardrails/commit/62ad1e4d799743ca7f777cb8a4cd2e81aaa943c8))


### Bug Fixes

* **agents:** refuse hook install and answers for unknown formats ([#574](https://github.com/416rehman/Guardrails/issues/574)) ([af9c302](https://github.com/416rehman/Guardrails/commit/af9c3027e5ac83196bf593cff1ac2718572d6b2d))
* **airgap:** anchor sites to the enrolled root across rotation ([#774](https://github.com/416rehman/Guardrails/issues/774)) ([f22ceaa](https://github.com/416rehman/Guardrails/commit/f22ceaaf82a39b07b03b2a779e9b10f35705315e))
* **airgap:** bundle only packs whose own signatures verify ([#714](https://github.com/416rehman/Guardrails/issues/714)) ([529ea8c](https://github.com/416rehman/Guardrails/commit/529ea8cadd6546eaf048fd643ab0edbc2490612c))
* **airgap:** enforce pack limits and test signed loaders ([#740](https://github.com/416rehman/Guardrails/issues/740)) ([e369f87](https://github.com/416rehman/Guardrails/commit/e369f876e9f979da9e6797ce80f2205f921e5d5a))
* **cli:** add hook status, audit verify, state backup, and Connect QA ([#72](https://github.com/416rehman/Guardrails/issues/72)) ([1bfa085](https://github.com/416rehman/Guardrails/commit/1bfa085d452883026fb33ac32e0d2daa723f8fba))
* **cli:** doctor checks service, enrolment and hooks, and fails ([#875](https://github.com/416rehman/Guardrails/issues/875)) ([a22057d](https://github.com/416rehman/Guardrails/commit/a22057d1b655bfc979d24adeef3c2e3c06aafa65))
* **cli:** follow exit-code contract and drop --daemon option ([#838](https://github.com/416rehman/Guardrails/issues/838)) ([f71558d](https://github.com/416rehman/Guardrails/commit/f71558dd030967c211fc673dcf3f53bee915c60c))
* **cli:** restore endpoint env vars, exit codes, and preflight order ([#1016](https://github.com/416rehman/Guardrails/issues/1016)) ([183db91](https://github.com/416rehman/Guardrails/commit/183db9128fba195e91af8dc77db499dba740abca))
* **contracts:** align compat, dialer, TCB, model, and audit verifier ([#169](https://github.com/416rehman/Guardrails/issues/169)) ([9d63e88](https://github.com/416rehman/Guardrails/commit/9d63e882a5ff35fb378cffcfcf070222da4e893f))
* **core:** derive policy caps strictly from embedded limits ([#738](https://github.com/416rehman/Guardrails/issues/738)) ([9db7ede](https://github.com/416rehman/Guardrails/commit/9db7ede73ba6088ae8422bac3be51b933014394b))
* **crypto:** enforce key DACLs and hardware custody ([#745](https://github.com/416rehman/Guardrails/issues/745)) ([2bb959b](https://github.com/416rehman/Guardrails/commit/2bb959ba76c3d9c7d2e4a2f5a60cd5558b6df754))
* **daemon:** set tls_pins in the Linux node sensor test reply ([#855](https://github.com/416rehman/Guardrails/issues/855)) ([d6c1f04](https://github.com/416rehman/Guardrails/commit/d6c1f040ecc576a933816ac6702a3c299abe7b08))
* **daemon:** start the packaged uplink from the enrolment record ([#501](https://github.com/416rehman/Guardrails/issues/501)) ([168d362](https://github.com/416rehman/Guardrails/commit/168d362d39bc50ab0c305ec9406b0cd101449a19))
* **federation:** share one-time token use across replicas ([#899](https://github.com/416rehman/Guardrails/issues/899)) ([389fe89](https://github.com/416rehman/Guardrails/commit/389fe89e8be50da10fcccc6e0677e3ca83c49772))
* **fleet:** sign device check-in replies so endpoints accept them ([#504](https://github.com/416rehman/Guardrails/issues/504)) ([0277b4c](https://github.com/416rehman/Guardrails/commit/0277b4ca35b8578eef8bcd804b85af13989e71da))
* **fs:** allow macOS root symlinks in ancestor directory checks ([#98](https://github.com/416rehman/Guardrails/issues/98)) ([17c392d](https://github.com/416rehman/Guardrails/commit/17c392db87faafcb9b6458d4638405acf7c036c5))
* **grdr:** handle mixed system CA bundles in preflight ([#700](https://github.com/416rehman/Guardrails/issues/700)) ([d887784](https://github.com/416rehman/Guardrails/commit/d887784e60aa1b761729920fe5faab216f5da587))
* **operator:** seal operator realm, audit and ceiling from tenants ([#822](https://github.com/416rehman/Guardrails/issues/822)) ([979f7e0](https://github.com/416rehman/Guardrails/commit/979f7e0929b55d4b0bff442a3d16cc6641bd2e5f))
* **proxy:** resolve desktop user-SID attribution in protected mode ([#739](https://github.com/416rehman/Guardrails/issues/739)) ([9a36036](https://github.com/416rehman/Guardrails/commit/9a36036f071535d189939a29ba633b04fe8ec497))
* **release:** resolve Cargo test dependency cycles ([#1095](https://github.com/416rehman/Guardrails/issues/1095)) ([4a9d991](https://github.com/416rehman/Guardrails/commit/4a9d9912696d4e160319d0070f6aec80533a028b))
* **release:** root signers verify draft time and keys ([#1046](https://github.com/416rehman/Guardrails/issues/1046)) ([14f2de8](https://github.com/416rehman/Guardrails/commit/14f2de8c2c5c5ac2cb8419be8acd7c281a4c3121))
* **sandbox:** contain workers by pack profile, Seatbelt files, jobs ([#864](https://github.com/416rehman/Guardrails/issues/864)) ([8ae2dbd](https://github.com/416rehman/Guardrails/commit/8ae2dbd1c257f8a181205698c911d46965797172))
* **server:** bracket host clock around the PostgreSQL skew probe ([#832](https://github.com/416rehman/Guardrails/issues/832)) ([a109233](https://github.com/416rehman/Guardrails/commit/a10923324d17ef449f9f5c4a72f2d61497c0e470))
* **server:** fence-safe migrate, lease renewal and graceful stop ([#865](https://github.com/416rehman/Guardrails/issues/865)) ([7d136b7](https://github.com/416rehman/Guardrails/commit/7d136b7b311a86da99fc9e9b491dd422e3b4b65d))
* **server:** lossless resumable migrate and live backend preflight ([#828](https://github.com/416rehman/Guardrails/issues/828)) ([c8fee00](https://github.com/416rehman/Guardrails/commit/c8fee004f3856aa93ebaa0bc492fa24c3c21e35e))
* **server:** require verified TLS to back ends in production profiles ([#827](https://github.com/416rehman/Guardrails/issues/827)) ([146f11b](https://github.com/416rehman/Guardrails/commit/146f11b248f7e4df0f3b0bd0ebe6cf0d49167dce))
* **storage:** create and upgrade relational DB safely on start ([#746](https://github.com/416rehman/Guardrails/issues/746)) ([18c2bea](https://github.com/416rehman/Guardrails/commit/18c2beac01eebad6ecc27c4bc47557b99e7cf95c))
* **uninstall:** wait for Windows services to stop before cleanup ([#1077](https://github.com/416rehman/Guardrails/issues/1077)) ([29fb3a4](https://github.com/416rehman/Guardrails/commit/29fb3a4566a1884852f9bae8bb09aff7eebdb430))
* **update:** enforce TUF 1.0 key uniqueness and verification ([#751](https://github.com/416rehman/Guardrails/issues/751)) ([0a03025](https://github.com/416rehman/Guardrails/commit/0a03025fa2302aa2f2ad0bda4107034518edca53))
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

<details><summary>grdr-compat: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-compat-v0.1.0...grdr-compat-v0.1.1) (2026-12-10)


### Features

* **crates:** add mcp-proto, compat, review, broker, and export ([#29](https://github.com/416rehman/Guardrails/issues/29)) ([8cce9cd](https://github.com/416rehman/Guardrails/commit/8cce9cd391c40edeb9951d473ae0195e20b9f171))


### Bug Fixes

* **contracts:** align compat, dialer, TCB, model, and audit verifier ([#169](https://github.com/416rehman/Guardrails/issues/169)) ([9d63e88](https://github.com/416rehman/Guardrails/commit/9d63e882a5ff35fb378cffcfcf070222da4e893f))
* **crypto:** enforce key DACLs and hardware custody ([#745](https://github.com/416rehman/Guardrails/issues/745)) ([2bb959b](https://github.com/416rehman/Guardrails/commit/2bb959ba76c3d9c7d2e4a2f5a60cd5558b6df754))
* **server:** fence-safe migrate, lease renewal and graceful stop ([#865](https://github.com/416rehman/Guardrails/issues/865)) ([7d136b7](https://github.com/416rehman/Guardrails/commit/7d136b7b311a86da99fc9e9b491dd422e3b4b65d))
* **server:** lossless resumable migrate and live backend preflight ([#828](https://github.com/416rehman/Guardrails/issues/828)) ([c8fee00](https://github.com/416rehman/Guardrails/commit/c8fee004f3856aa93ebaa0bc492fa24c3c21e35e))
* **server:** require verified TLS to back ends in production profiles ([#827](https://github.com/416rehman/Guardrails/issues/827)) ([146f11b](https://github.com/416rehman/Guardrails/commit/146f11b248f7e4df0f3b0bd0ebe6cf0d49167dce))
</details>

<details><summary>grdr-comply: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-conformance: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-core: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-core-v0.1.0...grdr-core-v0.1.1) (2026-12-10)


### Features

* **agents:** complete P14 discovery, hop attribution, and hook broker ([#179](https://github.com/416rehman/Guardrails/issues/179)) ([ac2f3b7](https://github.com/416rehman/Guardrails/commit/ac2f3b7a2cb2b0be176030598e0b449a0d29e030))
* **agents:** dynamic P14 catalogue, discovery, and hook broker ([#131](https://github.com/416rehman/Guardrails/issues/131)) ([b977a7f](https://github.com/416rehman/Guardrails/commit/b977a7f5eddcde3433819e7ae91f435f7a676f8b))
* **airgap:** add bundles, mirrors, TUF cohorts, and verify CLI ([#175](https://github.com/416rehman/Guardrails/issues/175)) ([8e4cde7](https://github.com/416rehman/Guardrails/commit/8e4cde764f21c36334ab1b2e0d5dff693cebe30e))
* **approvals:** wire daemon-owned local approval queue ([#743](https://github.com/416rehman/Guardrails/issues/743)) ([bda289d](https://github.com/416rehman/Guardrails/commit/bda289d480a64c9421eb4235afb3b9b166e71c9f))
* **console:** add named users, trace waterfall, and skills inventory ([#37](https://github.com/416rehman/Guardrails/issues/37)) ([306bd36](https://github.com/416rehman/Guardrails/commit/306bd36c4ffc58e98889a5e93e3c8729a2ec79cd))
* **core:** add session rules, normalizers, and incident correlation ([#7](https://github.com/416rehman/Guardrails/issues/7)) ([ec134e1](https://github.com/416rehman/Guardrails/commit/ec134e142048658d76d633142851708244a26ced))
* **crypto:** add Ed25519 signing, fastpath floor tables, and verification ([#9](https://github.com/416rehman/Guardrails/issues/9)) ([2075375](https://github.com/416rehman/Guardrails/commit/2075375bab40abe64abc3bf8ff75674c1370d5f9))
* **daemon:** verify approver step-up proofs and enrolled approver keys ([#727](https://github.com/416rehman/Guardrails/issues/727)) ([d3fc393](https://github.com/416rehman/Guardrails/commit/d3fc3931a0a395abc9e1c5a6f93c5dcb67994486))
* **desktop:** connect grdr-desktop, grdr-tray, and grdr-approve to live daemon IPC with OS biometrics and CLI polish ([#186](https://github.com/416rehman/Guardrails/issues/186)) ([cffc228](https://github.com/416rehman/Guardrails/commit/cffc22856c44d70bec2233c0206437548c8eb087))
* **detect:** ship Sigma engine, grdr-intel, DLP, and review pipeline ([#113](https://github.com/416rehman/Guardrails/issues/113)) ([379f8a8](https://github.com/416rehman/Guardrails/commit/379f8a8e2b3ebc9fc238864acfe4507bb49013e5))
* **detect:** typed Off, Watch, Ask, Block for detection packs ([#1040](https://github.com/416rehman/Guardrails/issues/1040)) ([0d00a77](https://github.com/416rehman/Guardrails/commit/0d00a77ce6612611139a1d8377a251f83222f961))
* implement API server, endpoint agent, and Web Console ([963dba1](https://github.com/416rehman/Guardrails/commit/963dba1a8dfe1742e6ae97dfee333ff716b0771d))
* **keys:** trust each signing key only for its stated purposes ([#626](https://github.com/416rehman/Guardrails/issues/626)) ([0a8857c](https://github.com/416rehman/Guardrails/commit/0a8857c7dab23ee8eb75f4e44e8060164d732a79))
* **policy:** implement sans-IO engine, packs, layers, and fastpath ([#114](https://github.com/416rehman/Guardrails/issues/114)) ([842511b](https://github.com/416rehman/Guardrails/commit/842511b339e192ae72f3c0090e51b67db11a5712))
* **policy:** migrate grdr-core evaluator to Cedar 4.x ([#59](https://github.com/416rehman/Guardrails/issues/59)) ([9b50033](https://github.com/416rehman/Guardrails/commit/9b5003348d69680da0ad7c7c58a604ed697692df))
* **respond:** harden kill switch, verifier, infer, and soar ([#173](https://github.com/416rehman/Guardrails/issues/173)) ([007703c](https://github.com/416rehman/Guardrails/commit/007703c81d04ac00ecdff5da2425ab3835e2cade))
* **schema:** complete canonical v1alpha1 schemas and audit chain ([#112](https://github.com/416rehman/Guardrails/issues/112)) ([0dbf7b4](https://github.com/416rehman/Guardrails/commit/0dbf7b454f2a5fa394690dc1bb544e72dbfae7fc))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))


### Bug Fixes

* **airgap:** bundle only packs whose own signatures verify ([#714](https://github.com/416rehman/Guardrails/issues/714)) ([529ea8c](https://github.com/416rehman/Guardrails/commit/529ea8cadd6546eaf048fd643ab0edbc2490612c))
* **cli:** add hook status, audit verify, state backup, and Connect QA ([#72](https://github.com/416rehman/Guardrails/issues/72)) ([1bfa085](https://github.com/416rehman/Guardrails/commit/1bfa085d452883026fb33ac32e0d2daa723f8fba))
* **core:** derive policy caps strictly from embedded limits ([#738](https://github.com/416rehman/Guardrails/issues/738)) ([9db7ede](https://github.com/416rehman/Guardrails/commit/9db7ede73ba6088ae8422bac3be51b933014394b))
* **detect:** enforce mode scope, step-up weakening, and locked floors ([#1072](https://github.com/416rehman/Guardrails/issues/1072)) ([be80889](https://github.com/416rehman/Guardrails/commit/be808896b9029974b69236d83b8583cb74818631))
* **policy:** enforce grant consumption, device scope, and approval expiry ([#6](https://github.com/416rehman/Guardrails/issues/6)) ([320d07a](https://github.com/416rehman/Guardrails/commit/320d07a85d75844b168d696a241fdb66bca3b31c))
* **policy:** preserve session verdicts, Cedar labels, and file taint ([#1052](https://github.com/416rehman/Guardrails/issues/1052)) ([8f7d320](https://github.com/416rehman/Guardrails/commit/8f7d320632a182fa9f3ca855ab31c7f115761331))
* **policy:** unify Essentials, YAML lists, pack signing, and Sigma ([#174](https://github.com/416rehman/Guardrails/issues/174)) ([0bca122](https://github.com/416rehman/Guardrails/commit/0bca122c556ae4ce42bc080f95acc74537792574)), closes [#134](https://github.com/416rehman/Guardrails/issues/134)
* **proxy:** decode Bedrock, Responses, WS, webhook, and SaaS checks ([#1055](https://github.com/416rehman/Guardrails/issues/1055)) ([f274e61](https://github.com/416rehman/Guardrails/commit/f274e6164f16d1d4204c57344925a71ef3ecad07))
* **trace:** show steps with unknown origin as unverified ([#713](https://github.com/416rehman/Guardrails/issues/713)) ([db545dd](https://github.com/416rehman/Guardrails/commit/db545dd57fa6ad69012f4d4f937c2c52822f3e08))
</details>

<details><summary>grdr-crypto: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-crypto-v0.1.0...grdr-crypto-v0.1.1) (2026-12-10)


### Features

* **api:** migrate grdr-server to Protobuf Connect API ([#71](https://github.com/416rehman/Guardrails/issues/71)) ([1839bff](https://github.com/416rehman/Guardrails/commit/1839bfffbe805f0daf5f006c70a12e462d6ae86a))
* **crypto:** add Ed25519 signing, fastpath floor tables, and verification ([#9](https://github.com/416rehman/Guardrails/issues/9)) ([2075375](https://github.com/416rehman/Guardrails/commit/2075375bab40abe64abc3bf8ff75674c1370d5f9))
* **daemon:** seal daemon state snapshot with rollback HWM ([#757](https://github.com/416rehman/Guardrails/issues/757)) ([42a33a4](https://github.com/416rehman/Guardrails/commit/42a33a4df3ed191241d92222f08faedfebc251a6))
* **daemon:** verify approver step-up proofs and enrolled approver keys ([#727](https://github.com/416rehman/Guardrails/issues/727)) ([d3fc393](https://github.com/416rehman/Guardrails/commit/d3fc3931a0a395abc9e1c5a6f93c5dcb67994486))
* **desktop:** connect grdr-desktop, grdr-tray, and grdr-approve to live daemon IPC with OS biometrics and CLI polish ([#186](https://github.com/416rehman/Guardrails/issues/186)) ([cffc228](https://github.com/416rehman/Guardrails/commit/cffc22856c44d70bec2233c0206437548c8eb087))
* **keys:** add Keys port, local and OpenBao roots, and KEK cache ([#824](https://github.com/416rehman/Guardrails/issues/824)) ([6da2388](https://github.com/416rehman/Guardrails/commit/6da2388db09be853e361c5051a2897d8724afdb4))
* **policy:** migrate grdr-core evaluator to Cedar 4.x ([#59](https://github.com/416rehman/Guardrails/issues/59)) ([9b50033](https://github.com/416rehman/Guardrails/commit/9b5003348d69680da0ad7c7c58a604ed697692df))
* **proxy:** harden proxy, MCP broker, ACP IPC, streaming, and A2A JWS ([#128](https://github.com/416rehman/Guardrails/issues/128)) ([c768f98](https://github.com/416rehman/Guardrails/commit/c768f98274fc758abee81a70f1f0a0e0985c8cfc))
* **release-sec:** wire multi-os dist, sbom/vex/csaf, dast/fuzz, and fips ([#168](https://github.com/416rehman/Guardrails/issues/168)) ([7abe982](https://github.com/416rehman/Guardrails/commit/7abe982f4bade10683e88c1a69783ecd0c267548))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))
* **server-auth:** add BFF sessions, OIDC/SAML, passkeys, and Operator UI ([#733](https://github.com/416rehman/Guardrails/issues/733)) ([319c57f](https://github.com/416rehman/Guardrails/commit/319c57f85ff01e2960d2b13a922504a64e2806e0))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))
* **storage:** implement PostgreSQL TLS/SCRAM, S3 blob, Parquet lake, and NATS TLS/NKey ([#164](https://github.com/416rehman/Guardrails/issues/164)) ([53ee4c4](https://github.com/416rehman/Guardrails/commit/53ee4c41e377a27bcd0986d2a7447c1a370cc768)), closes [#137](https://github.com/416rehman/Guardrails/issues/137)


### Bug Fixes

* **contracts:** align compat, dialer, TCB, model, and audit verifier ([#169](https://github.com/416rehman/Guardrails/issues/169)) ([9d63e88](https://github.com/416rehman/Guardrails/commit/9d63e882a5ff35fb378cffcfcf070222da4e893f))
* **crypto:** enforce key DACLs and hardware custody ([#745](https://github.com/416rehman/Guardrails/issues/745)) ([2bb959b](https://github.com/416rehman/Guardrails/commit/2bb959ba76c3d9c7d2e4a2f5a60cd5558b6df754))
* **crypto:** upgrade chacha20poly1305 0.11 and prost 0.14 ([#101](https://github.com/416rehman/Guardrails/issues/101)) ([3999879](https://github.com/416rehman/Guardrails/commit/3999879b3e7f4b617dd588b0db2f3efe79ef55fd))
* **deps:** bump windows-sys to 0.101 via workspace dependency ([#762](https://github.com/416rehman/Guardrails/issues/762)) ([b48a946](https://github.com/416rehman/Guardrails/commit/b48a9465ade71267458be7c729cbd7b9ddc48a21))
* **federation:** token issuer and trusted issuers from server settings ([#723](https://github.com/416rehman/Guardrails/issues/723)) ([0d865b1](https://github.com/416rehman/Guardrails/commit/0d865b16e3e46f15a2111934847c77c71ea67ea3))
* **server:** authenticate device check-ins with enrolled device keys ([#728](https://github.com/416rehman/Guardrails/issues/728)) ([ba95219](https://github.com/416rehman/Guardrails/commit/ba95219ef5a3cd7117921e5f41e6cd41319339dc))
* **server:** sign packs at publish and receipts at decision ([#699](https://github.com/416rehman/Guardrails/issues/699)) ([69d5f1a](https://github.com/416rehman/Guardrails/commit/69d5f1a5452140460a12bd8e15d47a4d85424f90))
* **uplink:** verify transport cert signatures, IP rules, TLS 1.3 and proxy ([#744](https://github.com/416rehman/Guardrails/issues/744)) ([55ffc1e](https://github.com/416rehman/Guardrails/commit/55ffc1ef3771f4679fbf278a8788dad9bd6f1539))
</details>

<details><summary>grdr-daemon: 0.1.1</summary>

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

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-fastpath-v0.1.0...grdr-fastpath-v0.1.1) (2026-12-10)


### Features

* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **crypto:** add Ed25519 signing, fastpath floor tables, and verification ([#9](https://github.com/416rehman/Guardrails/issues/9)) ([2075375](https://github.com/416rehman/Guardrails/commit/2075375bab40abe64abc3bf8ff75674c1370d5f9))
* **policy:** implement sans-IO engine, packs, layers, and fastpath ([#114](https://github.com/416rehman/Guardrails/issues/114)) ([842511b](https://github.com/416rehman/Guardrails/commit/842511b339e192ae72f3c0090e51b67db11a5712))


### Bug Fixes

* **sandbox:** contain workers by pack profile, Seatbelt files, jobs ([#864](https://github.com/416rehman/Guardrails/issues/864)) ([8ae2dbd](https://github.com/416rehman/Guardrails/commit/8ae2dbd1c257f8a181205698c911d46965797172))
* **sensor-macos:** enforce macOS allowlists, ES responses and XPC tiers ([#837](https://github.com/416rehman/Guardrails/issues/837)) ([1edfe7c](https://github.com/416rehman/Guardrails/commit/1edfe7c14343538f736cf901eb1c59b29ee6c1ca))
</details>

<details><summary>grdr-fastpath-ffi: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-fastpath-ffi-v0.1.0...grdr-fastpath-ffi-v0.1.1) (2026-12-10)


### Features

* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **bindings:** implement fastpath-ffi, ffi, and wasm bindings ([#21](https://github.com/416rehman/Guardrails/issues/21)) ([81501bc](https://github.com/416rehman/Guardrails/commit/81501bc42e42c2cdb5b200f1b23a9f8f05952325))
</details>

<details><summary>grdr-ffi: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-ffi-v0.1.0...grdr-ffi-v0.1.1) (2026-12-10)


### Features

* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **bindings:** implement fastpath-ffi, ffi, and wasm bindings ([#21](https://github.com/416rehman/Guardrails/issues/21)) ([81501bc](https://github.com/416rehman/Guardrails/commit/81501bc42e42c2cdb5b200f1b23a9f8f05952325))
</details>

<details><summary>grdr-hook: 0.1.1</summary>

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

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-intel-v0.1.0...grdr-intel-v0.1.1) (2026-12-10)


### Features

* **detect:** ship Sigma engine, grdr-intel, DLP, and review pipeline ([#113](https://github.com/416rehman/Guardrails/issues/113)) ([379f8a8](https://github.com/416rehman/Guardrails/commit/379f8a8e2b3ebc9fc238864acfe4507bb49013e5))


### Bug Fixes

* **daemon:** load signed org intel packs from data dir for engine ([#511](https://github.com/416rehman/Guardrails/issues/511)) ([901eaa8](https://github.com/416rehman/Guardrails/commit/901eaa88400878b5b84bd9544978d959f59fed3c))
* **packs:** remove sample intel pack from shipped content ([#446](https://github.com/416rehman/Guardrails/issues/446)) ([f475d5a](https://github.com/416rehman/Guardrails/commit/f475d5a292d56b2b1524c3adc1f84e44b5b810f2))
* **policy:** unify Essentials, YAML lists, pack signing, and Sigma ([#174](https://github.com/416rehman/Guardrails/issues/174)) ([0bca122](https://github.com/416rehman/Guardrails/commit/0bca122c556ae4ce42bc080f95acc74537792574)), closes [#134](https://github.com/416rehman/Guardrails/issues/134)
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

<details><summary>grdr-lake: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-llm-proto: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-llm-proto-v0.1.0...grdr-llm-proto-v0.1.1) (2026-12-10)


### Features

* **proxy:** harden proxy, MCP broker, ACP IPC, streaming, and A2A JWS ([#128](https://github.com/416rehman/Guardrails/issues/128)) ([c768f98](https://github.com/416rehman/Guardrails/commit/c768f98274fc758abee81a70f1f0a0e0985c8cfc))
* **proxy:** implement selective TLS MITM, dynamic LLM/A2A provider schemas, cloud /v1/guard gateway, and phantom egress ([#184](https://github.com/416rehman/Guardrails/issues/184)) ([a2a16c7](https://github.com/416rehman/Guardrails/commit/a2a16c78e6eaeae374a7514f8de10f3981fdb58b))
* **runtime:** add MCP stdio broker and process containment launcher ([#13](https://github.com/416rehman/Guardrails/issues/13)) ([18c9df4](https://github.com/416rehman/Guardrails/commit/18c9df41696cd66cb049d5f78300b3845ec49ed2))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))


### Bug Fixes

* **proxy:** decode Bedrock, Responses, WS, webhook, and SaaS checks ([#1055](https://github.com/416rehman/Guardrails/issues/1055)) ([f274e61](https://github.com/416rehman/Guardrails/commit/f274e6164f16d1d4204c57344925a71ef3ecad07))
</details>

<details><summary>grdr-mcp: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-mcp-proto: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-mcp-proto-v0.1.0...grdr-mcp-proto-v0.1.1) (2026-12-10)


### Features

* **console:** add named users, trace waterfall, and skills inventory ([#37](https://github.com/416rehman/Guardrails/issues/37)) ([306bd36](https://github.com/416rehman/Guardrails/commit/306bd36c4ffc58e98889a5e93e3c8729a2ec79cd))
* **crates:** add mcp-proto, compat, review, broker, and export ([#29](https://github.com/416rehman/Guardrails/issues/29)) ([8cce9cd](https://github.com/416rehman/Guardrails/commit/8cce9cd391c40edeb9951d473ae0195e20b9f171))
* **proxy:** harden proxy, MCP broker, ACP IPC, streaming, and A2A JWS ([#128](https://github.com/416rehman/Guardrails/issues/128)) ([c768f98](https://github.com/416rehman/Guardrails/commit/c768f98274fc758abee81a70f1f0a0e0985c8cfc))
* **query:** add schema-hidden Query IR and progressive MCP tools ([#41](https://github.com/416rehman/Guardrails/issues/41)) ([13ca8f0](https://github.com/416rehman/Guardrails/commit/13ca8f0432049a481b15dc2733043c5243a7c811))
</details>

<details><summary>grdr-messages: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-model: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-model-v0.1.0...grdr-model-v0.1.1) (2026-12-10)


### Features

* **agents:** dynamic P14 catalogue, discovery, and hook broker ([#131](https://github.com/416rehman/Guardrails/issues/131)) ([b977a7f](https://github.com/416rehman/Guardrails/commit/b977a7f5eddcde3433819e7ae91f435f7a676f8b))
* **airgap:** add bundles, mirrors, TUF cohorts, and verify CLI ([#175](https://github.com/416rehman/Guardrails/issues/175)) ([8e4cde7](https://github.com/416rehman/Guardrails/commit/8e4cde764f21c36334ab1b2e0d5dff693cebe30e))
* **api:** migrate grdr-server to Protobuf Connect API ([#71](https://github.com/416rehman/Guardrails/issues/71)) ([1839bff](https://github.com/416rehman/Guardrails/commit/1839bfffbe805f0daf5f006c70a12e462d6ae86a))
* **approvals:** wire daemon-owned local approval queue ([#743](https://github.com/416rehman/Guardrails/issues/743)) ([bda289d](https://github.com/416rehman/Guardrails/commit/bda289d480a64c9421eb4235afb3b9b166e71c9f))
* **audit:** record who changed a policy and what changed ([#1030](https://github.com/416rehman/Guardrails/issues/1030)) ([80b5ce8](https://github.com/416rehman/Guardrails/commit/80b5ce82f094d949916d873e1f1417eb64314f7e))
* **browser:** add browser AI DLP policy controls and evaluator ([#45](https://github.com/416rehman/Guardrails/issues/45)) ([e75d2ef](https://github.com/416rehman/Guardrails/commit/e75d2ef231cac9b20f8b72535087a01903e9c39a))
* **connect:** add deployment keys, MDM renderer, OTLP, and IdP sync ([#40](https://github.com/416rehman/Guardrails/issues/40)) ([b41aa7c](https://github.com/416rehman/Guardrails/commit/b41aa7c67bc0e2e3db315ce37bbeef26e1d0bd8a))
* **console:** add named users, trace waterfall, and skills inventory ([#37](https://github.com/416rehman/Guardrails/issues/37)) ([306bd36](https://github.com/416rehman/Guardrails/commit/306bd36c4ffc58e98889a5e93e3c8729a2ec79cd))
* **core:** add session rules, normalizers, and incident correlation ([#7](https://github.com/416rehman/Guardrails/issues/7)) ([ec134e1](https://github.com/416rehman/Guardrails/commit/ec134e142048658d76d633142851708244a26ced))
* **crypto:** add Ed25519 signing, fastpath floor tables, and verification ([#9](https://github.com/416rehman/Guardrails/issues/9)) ([2075375](https://github.com/416rehman/Guardrails/commit/2075375bab40abe64abc3bf8ff75674c1370d5f9))
* **daemon:** verify approver step-up proofs and enrolled approver keys ([#727](https://github.com/416rehman/Guardrails/issues/727)) ([d3fc393](https://github.com/416rehman/Guardrails/commit/d3fc3931a0a395abc9e1c5a6f93c5dcb67994486))
* implement API server, endpoint agent, and Web Console ([963dba1](https://github.com/416rehman/Guardrails/commit/963dba1a8dfe1742e6ae97dfee333ff716b0771d))
* **keys:** trust each signing key only for its stated purposes ([#626](https://github.com/416rehman/Guardrails/issues/626)) ([0a8857c](https://github.com/416rehman/Guardrails/commit/0a8857c7dab23ee8eb75f4e44e8060164d732a79))
* **platform:** add server auth, OCSF/JSONL exports, and console depth ([#15](https://github.com/416rehman/Guardrails/issues/15)) ([2dac3dd](https://github.com/416rehman/Guardrails/commit/2dac3dd019f76e0d26e770e253be12e3a07f8ac1))
* **policy:** implement sans-IO engine, packs, layers, and fastpath ([#114](https://github.com/416rehman/Guardrails/issues/114)) ([842511b](https://github.com/416rehman/Guardrails/commit/842511b339e192ae72f3c0090e51b67db11a5712))
* **policy:** migrate grdr-core evaluator to Cedar 4.x ([#59](https://github.com/416rehman/Guardrails/issues/59)) ([9b50033](https://github.com/416rehman/Guardrails/commit/9b5003348d69680da0ad7c7c58a604ed697692df))
* **query:** add schema-hidden Query IR and progressive MCP tools ([#41](https://github.com/416rehman/Guardrails/issues/41)) ([13ca8f0](https://github.com/416rehman/Guardrails/commit/13ca8f0432049a481b15dc2733043c5243a7c811))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))
* **server:** wire live events to configured integrations ([#500](https://github.com/416rehman/Guardrails/issues/500)) ([3b4a030](https://github.com/416rehman/Guardrails/commit/3b4a0300ef0a4154493651ff563f2ab21d26bc84))


### Bug Fixes

* **contracts:** align compat, dialer, TCB, model, and audit verifier ([#169](https://github.com/416rehman/Guardrails/issues/169)) ([9d63e88](https://github.com/416rehman/Guardrails/commit/9d63e882a5ff35fb378cffcfcf070222da4e893f))
* **daemon:** set tls_pins in the Linux node sensor test reply ([#855](https://github.com/416rehman/Guardrails/issues/855)) ([d6c1f04](https://github.com/416rehman/Guardrails/commit/d6c1f040ecc576a933816ac6702a3c299abe7b08))
* **daemon:** start the packaged uplink from the enrolment record ([#501](https://github.com/416rehman/Guardrails/issues/501)) ([168d362](https://github.com/416rehman/Guardrails/commit/168d362d39bc50ab0c305ec9406b0cd101449a19))
* **fleet:** sign device check-in replies so endpoints accept them ([#504](https://github.com/416rehman/Guardrails/issues/504)) ([0277b4c](https://github.com/416rehman/Guardrails/commit/0277b4ca35b8578eef8bcd804b85af13989e71da))
* **model:** cap repeated list lengths from limits.toml ([#741](https://github.com/416rehman/Guardrails/issues/741)) ([1962f09](https://github.com/416rehman/Guardrails/commit/1962f09d71d228166023ad2d2999346b295c443e))
* **policy:** enforce grant consumption, device scope, and approval expiry ([#6](https://github.com/416rehman/Guardrails/issues/6)) ([320d07a](https://github.com/416rehman/Guardrails/commit/320d07a85d75844b168d696a241fdb66bca3b31c))
* **proxy:** decode Bedrock, Responses, WS, webhook, and SaaS checks ([#1055](https://github.com/416rehman/Guardrails/issues/1055)) ([f274e61](https://github.com/416rehman/Guardrails/commit/f274e6164f16d1d4204c57344925a71ef3ecad07))
* **server:** sign packs at publish and receipts at decision ([#699](https://github.com/416rehman/Guardrails/issues/699)) ([69d5f1a](https://github.com/416rehman/Guardrails/commit/69d5f1a5452140460a12bd8e15d47a4d85424f90))
* **storage:** create and upgrade relational DB safely on start ([#746](https://github.com/416rehman/Guardrails/issues/746)) ([18c2bea](https://github.com/416rehman/Guardrails/commit/18c2beac01eebad6ecc27c4bc47557b99e7cf95c))
* **trace:** show steps with unknown origin as unverified ([#713](https://github.com/416rehman/Guardrails/issues/713)) ([db545dd](https://github.com/416rehman/Guardrails/commit/db545dd57fa6ad69012f4d4f937c2c52822f3e08))
* **update:** enforce TUF 1.0 key uniqueness and verification ([#751](https://github.com/416rehman/Guardrails/issues/751)) ([0a03025](https://github.com/416rehman/Guardrails/commit/0a03025fa2302aa2f2ad0bda4107034518edca53))
* **updater:** keep journal key owner-only, refuse unverified state ([#823](https://github.com/416rehman/Guardrails/issues/823)) ([031141f](https://github.com/416rehman/Guardrails/commit/031141fe94dc5ae0c4f5bb228501d754be6da591))


### Dependencies

* The following workspace dependencies were updated
  * dependencies
    * grdr-schema bumped from 0.1.0 to 0.1.1
</details>

<details><summary>grdr-os-clock: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-os-service: 0.1.1</summary>

### Dependencies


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

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-ports-v0.1.0...grdr-ports-v0.1.1) (2026-12-10)


### Features

* **agents:** dynamic P14 catalogue, discovery, and hook broker ([#131](https://github.com/416rehman/Guardrails/issues/131)) ([b977a7f](https://github.com/416rehman/Guardrails/commit/b977a7f5eddcde3433819e7ae91f435f7a676f8b))
* **airgap:** add bundles, mirrors, TUF cohorts, and verify CLI ([#175](https://github.com/416rehman/Guardrails/issues/175)) ([8e4cde7](https://github.com/416rehman/Guardrails/commit/8e4cde764f21c36334ab1b2e0d5dff693cebe30e))
* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **api:** harden descriptor quotas, etags, access audit and LRO ([#894](https://github.com/416rehman/Guardrails/issues/894)) ([77ce961](https://github.com/416rehman/Guardrails/commit/77ce961583ffe7055d040f6bc54b8647ae53c872))
* **core:** implement grdr-ports, testkit, grdr-schema, and grdr-wire ([#17](https://github.com/416rehman/Guardrails/issues/17)) ([0a30770](https://github.com/416rehman/Guardrails/commit/0a30770b503cf3513c99b9238ef7bba0d52ee783))
* **detect:** ship Sigma engine, grdr-intel, DLP, and review pipeline ([#113](https://github.com/416rehman/Guardrails/issues/113)) ([379f8a8](https://github.com/416rehman/Guardrails/commit/379f8a8e2b3ebc9fc238864acfe4507bb49013e5))
* **keys:** add Keys port, local and OpenBao roots, and KEK cache ([#824](https://github.com/416rehman/Guardrails/issues/824)) ([6da2388](https://github.com/416rehman/Guardrails/commit/6da2388db09be853e361c5051a2897d8724afdb4))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))
* **storage:** add embedded SQLite, log bus, blob, and jobs adapters ([#57](https://github.com/416rehman/Guardrails/issues/57)) ([d17e0f7](https://github.com/416rehman/Guardrails/commit/d17e0f715ce1ecf3790b3c4fd99e1517284eb61b))
* **storage:** implement lake, postgres, nats, and profile wiring ([#82](https://github.com/416rehman/Guardrails/issues/82)) ([85e2fce](https://github.com/416rehman/Guardrails/commit/85e2fce5e4345e0af36c793539d5117034773066))
* **verify-artefact:** pin SLSA v1 provenance and refusal codes ([#820](https://github.com/416rehman/Guardrails/issues/820)) ([a016645](https://github.com/416rehman/Guardrails/commit/a0166456b80fa8e406ed7378a7e184163a754381))


### Bug Fixes

* **contracts:** align compat, dialer, TCB, model, and audit verifier ([#169](https://github.com/416rehman/Guardrails/issues/169)) ([9d63e88](https://github.com/416rehman/Guardrails/commit/9d63e882a5ff35fb378cffcfcf070222da4e893f))
* **federation:** share one-time token use across replicas ([#899](https://github.com/416rehman/Guardrails/issues/899)) ([389fe89](https://github.com/416rehman/Guardrails/commit/389fe89e8be50da10fcccc6e0677e3ca83c49772))
* **keys:** harden cloud KMS rotation, classification and binding ([#891](https://github.com/416rehman/Guardrails/issues/891)) ([5276dea](https://github.com/416rehman/Guardrails/commit/5276dea2df92de3ef8c1e1e7a9aa5c33eec2fbfc))
* **operator:** harden support access storage, policy and break-glass ([#860](https://github.com/416rehman/Guardrails/issues/860)) ([fc236f0](https://github.com/416rehman/Guardrails/commit/fc236f0497ed2392ac6d27e564aa718679fcac3e))
* **operator:** seal operator realm, audit and ceiling from tenants ([#822](https://github.com/416rehman/Guardrails/issues/822)) ([979f7e0](https://github.com/416rehman/Guardrails/commit/979f7e0929b55d4b0bff442a3d16cc6641bd2e5f))
* **server:** authenticate device check-ins with enrolled device keys ([#728](https://github.com/416rehman/Guardrails/issues/728)) ([ba95219](https://github.com/416rehman/Guardrails/commit/ba95219ef5a3cd7117921e5f41e6cd41319339dc))
* **server:** create private outbox test directories on Unix ([#726](https://github.com/416rehman/Guardrails/issues/726)) ([c08b850](https://github.com/416rehman/Guardrails/commit/c08b850fd14f73b94c1f6ae42de492eb89266fe6))
* **server:** fence-safe migrate, lease renewal and graceful stop ([#865](https://github.com/416rehman/Guardrails/issues/865)) ([7d136b7](https://github.com/416rehman/Guardrails/commit/7d136b7b311a86da99fc9e9b491dd422e3b4b65d))
* **server:** require verified TLS to back ends in production profiles ([#827](https://github.com/416rehman/Guardrails/issues/827)) ([146f11b](https://github.com/416rehman/Guardrails/commit/146f11b248f7e4df0f3b0bd0ebe6cf0d49167dce))
* **server:** sign packs at publish and receipts at decision ([#699](https://github.com/416rehman/Guardrails/issues/699)) ([69d5f1a](https://github.com/416rehman/Guardrails/commit/69d5f1a5452140460a12bd8e15d47a4d85424f90))
* **storage:** create and upgrade relational DB safely on start ([#746](https://github.com/416rehman/Guardrails/issues/746)) ([18c2bea](https://github.com/416rehman/Guardrails/commit/18c2beac01eebad6ecc27c4bc47557b99e7cf95c))
* **update:** enforce TUF 1.0 key uniqueness and verification ([#751](https://github.com/416rehman/Guardrails/issues/751)) ([0a03025](https://github.com/416rehman/Guardrails/commit/0a03025fa2302aa2f2ad0bda4107034518edca53))
</details>

<details><summary>grdr-ports-testkit: 0.1.1</summary>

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
</details>

<details><summary>grdr-proto: 0.1.1</summary>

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

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-review-v0.1.0...grdr-review-v0.1.1) (2026-12-10)


### Features

* **crates:** add mcp-proto, compat, review, broker, and export ([#29](https://github.com/416rehman/Guardrails/issues/29)) ([8cce9cd](https://github.com/416rehman/Guardrails/commit/8cce9cd391c40edeb9951d473ae0195e20b9f171))
* **detect:** ship Sigma engine, grdr-intel, DLP, and review pipeline ([#113](https://github.com/416rehman/Guardrails/issues/113)) ([379f8a8](https://github.com/416rehman/Guardrails/commit/379f8a8e2b3ebc9fc238864acfe4507bb49013e5))
* **policy:** migrate grdr-core evaluator to Cedar 4.x ([#59](https://github.com/416rehman/Guardrails/issues/59)) ([9b50033](https://github.com/416rehman/Guardrails/commit/9b5003348d69680da0ad7c7c58a604ed697692df))
* **respond:** harden kill switch, verifier, infer, and soar ([#173](https://github.com/416rehman/Guardrails/issues/173)) ([007703c](https://github.com/416rehman/Guardrails/commit/007703c81d04ac00ecdff5da2425ab3835e2cade))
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

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-schema-v0.1.0...grdr-schema-v0.1.1) (2026-12-10)


### Features

* **agents:** dynamic P14 catalogue, discovery, and hook broker ([#131](https://github.com/416rehman/Guardrails/issues/131)) ([b977a7f](https://github.com/416rehman/Guardrails/commit/b977a7f5eddcde3433819e7ae91f435f7a676f8b))
* **airgap:** add bundles, mirrors, TUF cohorts, and verify CLI ([#175](https://github.com/416rehman/Guardrails/issues/175)) ([8e4cde7](https://github.com/416rehman/Guardrails/commit/8e4cde764f21c36334ab1b2e0d5dff693cebe30e))
* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **api:** harden descriptor quotas, etags, access audit and LRO ([#894](https://github.com/416rehman/Guardrails/issues/894)) ([77ce961](https://github.com/416rehman/Guardrails/commit/77ce961583ffe7055d040f6bc54b8647ae53c872))
* **approvals:** wire daemon-owned local approval queue ([#743](https://github.com/416rehman/Guardrails/issues/743)) ([bda289d](https://github.com/416rehman/Guardrails/commit/bda289d480a64c9421eb4235afb3b9b166e71c9f))
* **audit:** record who changed a policy and what changed ([#1030](https://github.com/416rehman/Guardrails/issues/1030)) ([80b5ce8](https://github.com/416rehman/Guardrails/commit/80b5ce82f094d949916d873e1f1417eb64314f7e))
* **core:** implement grdr-ports, testkit, grdr-schema, and grdr-wire ([#17](https://github.com/416rehman/Guardrails/issues/17)) ([0a30770](https://github.com/416rehman/Guardrails/commit/0a30770b503cf3513c99b9238ef7bba0d52ee783))
* **deploy:** harden systemd, helm, docker, and airgap qa smoke ([#177](https://github.com/416rehman/Guardrails/issues/177)) ([497a9b6](https://github.com/416rehman/Guardrails/commit/497a9b6b97564174e675cabb094d077bfef31d9e))
* **desktop:** connect grdr-desktop, grdr-tray, and grdr-approve to live daemon IPC with OS biometrics and CLI polish ([#186](https://github.com/416rehman/Guardrails/issues/186)) ([cffc228](https://github.com/416rehman/Guardrails/commit/cffc22856c44d70bec2233c0206437548c8eb087))
* **docs:** build Fumadocs site on TanStack Start at resources/docs ([#1068](https://github.com/416rehman/Guardrails/issues/1068)) ([10abb67](https://github.com/416rehman/Guardrails/commit/10abb67cb1f44e549c0617a58106783f1bd81deb))
* **hook:** move the watchdog margin into contracts/limits.toml ([#625](https://github.com/416rehman/Guardrails/issues/625)) ([cd04cce](https://github.com/416rehman/Guardrails/commit/cd04ccee3bc4e70b2bdd048e0f5313ea107708e3))
* **integrations:** implement live HTTP/SMTP outbox worker, SIEM/GRC/paging sinks, importers, VPA, and Wasm plugin host ([#185](https://github.com/416rehman/Guardrails/issues/185)) ([3278b50](https://github.com/416rehman/Guardrails/commit/3278b505aabf1e78e94046dd65451c8506ca6134))
* **keys:** add Keys port, local and OpenBao roots, and KEK cache ([#824](https://github.com/416rehman/Guardrails/issues/824)) ([6da2388](https://github.com/416rehman/Guardrails/commit/6da2388db09be853e361c5051a2897d8724afdb4))
* **keys:** trust each signing key only for its stated purposes ([#626](https://github.com/416rehman/Guardrails/issues/626)) ([0a8857c](https://github.com/416rehman/Guardrails/commit/0a8857c7dab23ee8eb75f4e44e8060164d732a79))
* **policy:** migrate grdr-core evaluator to Cedar 4.x ([#59](https://github.com/416rehman/Guardrails/issues/59)) ([9b50033](https://github.com/416rehman/Guardrails/commit/9b5003348d69680da0ad7c7c58a604ed697692df))
* **proxy:** implement selective TLS MITM, dynamic LLM/A2A provider schemas, cloud /v1/guard gateway, and phantom egress ([#184](https://github.com/416rehman/Guardrails/issues/184)) ([a2a16c7](https://github.com/416rehman/Guardrails/commit/a2a16c78e6eaeae374a7514f8de10f3981fdb58b))
* **sandbox:** ship linux ebpf sensor, sandbox engine, and grdr-run ([#124](https://github.com/416rehman/Guardrails/issues/124)) ([dc5abba](https://github.com/416rehman/Guardrails/commit/dc5abbaa5470c4889bbdf5fce1ba2ee91ab04647))
* **schema:** complete canonical v1alpha1 schemas and audit chain ([#112](https://github.com/416rehman/Guardrails/issues/112)) ([0dbf7b4](https://github.com/416rehman/Guardrails/commit/0dbf7b454f2a5fa394690dc1bb544e72dbfae7fc))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))
* **sensor-linux:** implement eBPF, fanotify, seccomp, DNS, and CRI ([#183](https://github.com/416rehman/Guardrails/issues/183)) ([f8d7d1f](https://github.com/416rehman/Guardrails/commit/f8d7d1f543e9f84ea58535c9e8fa0cd311580e5e))
* **sensor-windows:** implement ETW TDH UserData parser, live EvtSubscribe, WFP/AMSI/WSL2, and Windows sandbox ([#182](https://github.com/416rehman/Guardrails/issues/182)) ([3855797](https://github.com/416rehman/Guardrails/commit/385579777c454133d50f6ad731f47e27055eccb0))
* **server-auth:** add BFF sessions, OIDC/SAML, passkeys, and Operator UI ([#733](https://github.com/416rehman/Guardrails/issues/733)) ([319c57f](https://github.com/416rehman/Guardrails/commit/319c57f85ff01e2960d2b13a922504a64e2806e0))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))
* **server:** wire live events to configured integrations ([#500](https://github.com/416rehman/Guardrails/issues/500)) ([3b4a030](https://github.com/416rehman/Guardrails/commit/3b4a0300ef0a4154493651ff563f2ab21d26bc84))


### Bug Fixes

* **contracts:** align compat, dialer, TCB, model, and audit verifier ([#169](https://github.com/416rehman/Guardrails/issues/169)) ([9d63e88](https://github.com/416rehman/Guardrails/commit/9d63e882a5ff35fb378cffcfcf070222da4e893f))
* **daemon:** prioritise heartbeats and keep engine bundles ordered ([#778](https://github.com/416rehman/Guardrails/issues/778)) ([6ae3aeb](https://github.com/416rehman/Guardrails/commit/6ae3aeb6614f903a2a9f6132321b42c22b7618be))
* **daemon:** set tls_pins in the Linux node sensor test reply ([#855](https://github.com/416rehman/Guardrails/issues/855)) ([d6c1f04](https://github.com/416rehman/Guardrails/commit/d6c1f040ecc576a933816ac6702a3c299abe7b08))
* **daemon:** start the packaged uplink from the enrolment record ([#501](https://github.com/416rehman/Guardrails/issues/501)) ([168d362](https://github.com/416rehman/Guardrails/commit/168d362d39bc50ab0c305ec9406b0cd101449a19))
* **engine:** answer a stale-epoch decision instead of exiting ([#908](https://github.com/416rehman/Guardrails/issues/908)) ([b4679ad](https://github.com/416rehman/Guardrails/commit/b4679ad1092c8cea452210d1d2d542c64f23dde9))
* **federation:** share one-time token use across replicas ([#899](https://github.com/416rehman/Guardrails/issues/899)) ([389fe89](https://github.com/416rehman/Guardrails/commit/389fe89e8be50da10fcccc6e0677e3ca83c49772))
* **federation:** token issuer and trusted issuers from server settings ([#723](https://github.com/416rehman/Guardrails/issues/723)) ([0d865b1](https://github.com/416rehman/Guardrails/commit/0d865b16e3e46f15a2111934847c77c71ea67ea3))
* **fleet:** sign device check-in replies so endpoints accept them ([#504](https://github.com/416rehman/Guardrails/issues/504)) ([0277b4c](https://github.com/416rehman/Guardrails/commit/0277b4ca35b8578eef8bcd804b85af13989e71da))
* **hook:** exactly-once spool ingest, data-driven fields, upgrades ([#892](https://github.com/416rehman/Guardrails/issues/892)) ([0499c6c](https://github.com/416rehman/Guardrails/commit/0499c6c3861834c17a0637a82734d1ecab5429e0))
* **ipc:** scope grants to caller accounts and harden local trust ([#853](https://github.com/416rehman/Guardrails/issues/853)) ([f46fab1](https://github.com/416rehman/Guardrails/commit/f46fab143b1c97c0b42f5270c393da431f93eee5))
* **keys:** harden cloud KMS rotation, classification and binding ([#891](https://github.com/416rehman/Guardrails/issues/891)) ([5276dea](https://github.com/416rehman/Guardrails/commit/5276dea2df92de3ef8c1e1e7a9aa5c33eec2fbfc))
* **kit:** render Quoted agent text with auto direction, cap, flags ([#877](https://github.com/416rehman/Guardrails/issues/877)) ([b091f37](https://github.com/416rehman/Guardrails/commit/b091f37093125dc6b3fde087f45a01e3d1c30ac3))
* **lake:** split flush output so large trace days stay readable ([#402](https://github.com/416rehman/Guardrails/issues/402)) ([daec0f6](https://github.com/416rehman/Guardrails/commit/daec0f6b3dfdc0406f0bad31153218a2fdf28259))
* **model:** cap repeated list lengths from limits.toml ([#741](https://github.com/416rehman/Guardrails/issues/741)) ([1962f09](https://github.com/416rehman/Guardrails/commit/1962f09d71d228166023ad2d2999346b295c443e))
* **operator:** harden support access storage, policy and break-glass ([#860](https://github.com/416rehman/Guardrails/issues/860)) ([fc236f0](https://github.com/416rehman/Guardrails/commit/fc236f0497ed2392ac6d27e564aa718679fcac3e))
* **operator:** seal operator realm, audit and ceiling from tenants ([#822](https://github.com/416rehman/Guardrails/issues/822)) ([979f7e0](https://github.com/416rehman/Guardrails/commit/979f7e0929b55d4b0bff442a3d16cc6641bd2e5f))
* **release:** root signers verify draft time and keys ([#1046](https://github.com/416rehman/Guardrails/issues/1046)) ([14f2de8](https://github.com/416rehman/Guardrails/commit/14f2de8c2c5c5ac2cb8419be8acd7c281a4c3121))
* **sandbox:** contain workers by pack profile, Seatbelt files, jobs ([#864](https://github.com/416rehman/Guardrails/issues/864)) ([8ae2dbd](https://github.com/416rehman/Guardrails/commit/8ae2dbd1c257f8a181205698c911d46965797172))
* **sensor-windows:** re-arm BFE watch and keep state on client lag ([#1047](https://github.com/416rehman/Guardrails/issues/1047)) ([6f2068f](https://github.com/416rehman/Guardrails/commit/6f2068f2c492e6f97411a5c8b006a9c21c2d9792))
* **sensor-windows:** stream AMSI, complete WFP fences, native Dev Drive ([#843](https://github.com/416rehman/Guardrails/issues/843)) ([a816f7a](https://github.com/416rehman/Guardrails/commit/a816f7ac4a8313829ecdb3ca3a0a139290c1bd13))
* **server:** authenticate device check-ins with enrolled device keys ([#728](https://github.com/416rehman/Guardrails/issues/728)) ([ba95219](https://github.com/416rehman/Guardrails/commit/ba95219ef5a3cd7117921e5f41e6cd41319339dc))
* **server:** create private outbox test directories on Unix ([#726](https://github.com/416rehman/Guardrails/issues/726)) ([c08b850](https://github.com/416rehman/Guardrails/commit/c08b850fd14f73b94c1f6ae42de492eb89266fe6))
* **server:** expire the Operator bootstrap token and keep it private ([#841](https://github.com/416rehman/Guardrails/issues/841)) ([fce3356](https://github.com/416rehman/Guardrails/commit/fce3356f12eb3e81481e976cde0eed85f5cbbfb2))
* **server:** fence-safe migrate, lease renewal and graceful stop ([#865](https://github.com/416rehman/Guardrails/issues/865)) ([7d136b7](https://github.com/416rehman/Guardrails/commit/7d136b7b311a86da99fc9e9b491dd422e3b4b65d))
* **server:** lossless resumable migrate and live backend preflight ([#828](https://github.com/416rehman/Guardrails/issues/828)) ([c8fee00](https://github.com/416rehman/Guardrails/commit/c8fee004f3856aa93ebaa0bc492fa24c3c21e35e))
* **server:** show a one-time console sign-in link ([#722](https://github.com/416rehman/Guardrails/issues/722)) ([3e7c10e](https://github.com/416rehman/Guardrails/commit/3e7c10e9450a5e4d8f155dbe5767649fab05989b))
* **storage:** create and upgrade relational DB safely on start ([#746](https://github.com/416rehman/Guardrails/issues/746)) ([18c2bea](https://github.com/416rehman/Guardrails/commit/18c2beac01eebad6ecc27c4bc47557b99e7cf95c))
* **store-local:** refuse every unsealed daemon state snapshot ([#867](https://github.com/416rehman/Guardrails/issues/867)) ([955972c](https://github.com/416rehman/Guardrails/commit/955972caddb80b35bcc1b03b5958fbf2ca6afdef))
* **update:** enforce TUF 1.0 key uniqueness and verification ([#751](https://github.com/416rehman/Guardrails/issues/751)) ([0a03025](https://github.com/416rehman/Guardrails/commit/0a03025fa2302aa2f2ad0bda4107034518edca53))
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


</details>

<details><summary>grdr-server: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-server-v0.1.0...grdr-server-v0.1.1) (2026-12-10)


### Features

* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **api:** harden descriptor quotas, etags, access audit and LRO ([#894](https://github.com/416rehman/Guardrails/issues/894)) ([77ce961](https://github.com/416rehman/Guardrails/commit/77ce961583ffe7055d040f6bc54b8647ae53c872))
* **api:** migrate grdr-server to Protobuf Connect API ([#71](https://github.com/416rehman/Guardrails/issues/71)) ([1839bff](https://github.com/416rehman/Guardrails/commit/1839bfffbe805f0daf5f006c70a12e462d6ae86a))
* **audit:** record who changed a policy and what changed ([#1030](https://github.com/416rehman/Guardrails/issues/1030)) ([80b5ce8](https://github.com/416rehman/Guardrails/commit/80b5ce82f094d949916d873e1f1417eb64314f7e))
* **browser:** add browser AI DLP policy controls and evaluator ([#45](https://github.com/416rehman/Guardrails/issues/45)) ([e75d2ef](https://github.com/416rehman/Guardrails/commit/e75d2ef231cac9b20f8b72535087a01903e9c39a))
* **compliance:** wire YAML packs, dual-approver holds, DSAR, and OSCAL ([#170](https://github.com/416rehman/Guardrails/issues/170)) ([017d603](https://github.com/416rehman/Guardrails/commit/017d60308bf8000565019ba45f18328d46e5b7d9))
* **connect:** add deployment keys, MDM renderer, OTLP, and IdP sync ([#40](https://github.com/416rehman/Guardrails/issues/40)) ([b41aa7c](https://github.com/416rehman/Guardrails/commit/b41aa7c67bc0e2e3db315ce37bbeef26e1d0bd8a))
* **console:** add named users, trace waterfall, and skills inventory ([#37](https://github.com/416rehman/Guardrails/issues/37)) ([306bd36](https://github.com/416rehman/Guardrails/commit/306bd36c4ffc58e98889a5e93e3c8729a2ec79cd))
* **core:** add session rules, normalizers, and incident correlation ([#7](https://github.com/416rehman/Guardrails/issues/7)) ([ec134e1](https://github.com/416rehman/Guardrails/commit/ec134e142048658d76d633142851708244a26ced))
* **crypto:** add Ed25519 signing, fastpath floor tables, and verification ([#9](https://github.com/416rehman/Guardrails/issues/9)) ([2075375](https://github.com/416rehman/Guardrails/commit/2075375bab40abe64abc3bf8ff75674c1370d5f9))
* **detect:** typed Off, Watch, Ask, Block for detection packs ([#1040](https://github.com/416rehman/Guardrails/issues/1040)) ([0d00a77](https://github.com/416rehman/Guardrails/commit/0d00a77ce6612611139a1d8377a251f83222f961))
* **identity:** SPIFFE identity, credential broker, and federation ([#167](https://github.com/416rehman/Guardrails/issues/167)) ([7d36f9e](https://github.com/416rehman/Guardrails/commit/7d36f9e754ee013c3948d23d61db05c1e09a0390))
* implement API server, endpoint agent, and Web Console ([963dba1](https://github.com/416rehman/Guardrails/commit/963dba1a8dfe1742e6ae97dfee333ff716b0771d))
* **integrations:** implement live HTTP/SMTP outbox worker, SIEM/GRC/paging sinks, importers, VPA, and Wasm plugin host ([#185](https://github.com/416rehman/Guardrails/issues/185)) ([3278b50](https://github.com/416rehman/Guardrails/commit/3278b505aabf1e78e94046dd65451c8506ca6134))
* **interface:** route registry v2 generates console navigation ([#889](https://github.com/416rehman/Guardrails/issues/889)) ([8744d28](https://github.com/416rehman/Guardrails/commit/8744d2884977101f91df103b6d9eb14f6095a790))
* **keys:** trust each signing key only for its stated purposes ([#626](https://github.com/416rehman/Guardrails/issues/626)) ([0a8857c](https://github.com/416rehman/Guardrails/commit/0a8857c7dab23ee8eb75f4e44e8060164d732a79))
* **platform:** add server auth, OCSF/JSONL exports, and console depth ([#15](https://github.com/416rehman/Guardrails/issues/15)) ([2dac3dd](https://github.com/416rehman/Guardrails/commit/2dac3dd019f76e0d26e770e253be12e3a07f8ac1))
* **policy:** migrate grdr-core evaluator to Cedar 4.x ([#59](https://github.com/416rehman/Guardrails/issues/59)) ([9b50033](https://github.com/416rehman/Guardrails/commit/9b5003348d69680da0ad7c7c58a604ed697692df))
* **query:** add schema-hidden Query IR and progressive MCP tools ([#41](https://github.com/416rehman/Guardrails/issues/41)) ([13ca8f0](https://github.com/416rehman/Guardrails/commit/13ca8f0432049a481b15dc2733043c5243a7c811))
* **release-sec:** wire multi-os dist, sbom/vex/csaf, dast/fuzz, and fips ([#168](https://github.com/416rehman/Guardrails/issues/168)) ([7abe982](https://github.com/416rehman/Guardrails/commit/7abe982f4bade10683e88c1a69783ecd0c267548))
* **respond:** harden kill switch, verifier, infer, and soar ([#173](https://github.com/416rehman/Guardrails/issues/173)) ([007703c](https://github.com/416rehman/Guardrails/commit/007703c81d04ac00ecdff5da2425ab3835e2cade))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))
* **server-auth:** add BFF sessions, OIDC/SAML, passkeys, and Operator UI ([#733](https://github.com/416rehman/Guardrails/issues/733)) ([319c57f](https://github.com/416rehman/Guardrails/commit/319c57f85ff01e2960d2b13a922504a64e2806e0))
* **server:** audit sensitive reads on Console REST user/session routes ([#1031](https://github.com/416rehman/Guardrails/issues/1031)) ([d22d9ac](https://github.com/416rehman/Guardrails/commit/d22d9acbec090f853f2839d24ec8d350d5d845f6))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))
* **server:** wire live events to configured integrations ([#500](https://github.com/416rehman/Guardrails/issues/500)) ([3b4a030](https://github.com/416rehman/Guardrails/commit/3b4a0300ef0a4154493651ff563f2ab21d26bc84))
* **storage:** add embedded SQLite, log bus, blob, and jobs adapters ([#57](https://github.com/416rehman/Guardrails/issues/57)) ([d17e0f7](https://github.com/416rehman/Guardrails/commit/d17e0f715ce1ecf3790b3c4fd99e1517284eb61b))
* **storage:** implement lake, postgres, nats, and profile wiring ([#82](https://github.com/416rehman/Guardrails/issues/82)) ([85e2fce](https://github.com/416rehman/Guardrails/commit/85e2fce5e4345e0af36c793539d5117034773066))
* **ui:** ship console surfaces, operator plane, and desktop why card ([#96](https://github.com/416rehman/Guardrails/issues/96)) ([ef1e578](https://github.com/416rehman/Guardrails/commit/ef1e578df781eb741e79305344e3ca3dd2421356))


### Bug Fixes

* **api:** list filters accept values exactly as lists return them ([#1083](https://github.com/416rehman/Guardrails/issues/1083)) ([64af612](https://github.com/416rehman/Guardrails/commit/64af6121b85ad6466c3e26a90c7bd850102b8ef5))
* **browser-ext:** drop built-in sample organisation and tenant ids ([#1015](https://github.com/416rehman/Guardrails/issues/1015)) ([dea7292](https://github.com/416rehman/Guardrails/commit/dea7292a664d3ae767c4b12c050bf0448cc3aa1d))
* **daemon:** set tls_pins in the Linux node sensor test reply ([#855](https://github.com/416rehman/Guardrails/issues/855)) ([d6c1f04](https://github.com/416rehman/Guardrails/commit/d6c1f040ecc576a933816ac6702a3c299abe7b08))
* **detect:** enforce mode scope, step-up weakening, and locked floors ([#1072](https://github.com/416rehman/Guardrails/issues/1072)) ([be80889](https://github.com/416rehman/Guardrails/commit/be808896b9029974b69236d83b8583cb74818631))
* **federation:** share one-time token use across replicas ([#899](https://github.com/416rehman/Guardrails/issues/899)) ([389fe89](https://github.com/416rehman/Guardrails/commit/389fe89e8be50da10fcccc6e0677e3ca83c49772))
* **federation:** token issuer and trusted issuers from server settings ([#723](https://github.com/416rehman/Guardrails/issues/723)) ([0d865b1](https://github.com/416rehman/Guardrails/commit/0d865b16e3e46f15a2111934847c77c71ea67ea3))
* **fleet:** sign device check-in replies so endpoints accept them ([#504](https://github.com/416rehman/Guardrails/issues/504)) ([0277b4c](https://github.com/416rehman/Guardrails/commit/0277b4ca35b8578eef8bcd804b85af13989e71da))
* **model:** cap repeated list lengths from limits.toml ([#741](https://github.com/416rehman/Guardrails/issues/741)) ([1962f09](https://github.com/416rehman/Guardrails/commit/1962f09d71d228166023ad2d2999346b295c443e))
* **notifications:** sign webhook notifications ([#712](https://github.com/416rehman/Guardrails/issues/712)) ([3c93327](https://github.com/416rehman/Guardrails/commit/3c93327edc0f7add16d2ad021b2c6f82f875f56e))
* **operator:** harden support access storage, policy and break-glass ([#860](https://github.com/416rehman/Guardrails/issues/860)) ([fc236f0](https://github.com/416rehman/Guardrails/commit/fc236f0497ed2392ac6d27e564aa718679fcac3e))
* **operator:** seal operator realm, audit and ceiling from tenants ([#822](https://github.com/416rehman/Guardrails/issues/822)) ([979f7e0](https://github.com/416rehman/Guardrails/commit/979f7e0929b55d4b0bff442a3d16cc6641bd2e5f))
* **policy:** enforce grant consumption, device scope, and approval expiry ([#6](https://github.com/416rehman/Guardrails/issues/6)) ([320d07a](https://github.com/416rehman/Guardrails/commit/320d07a85d75844b168d696a241fdb66bca3b31c))
* **proxy:** decode Bedrock, Responses, WS, webhook, and SaaS checks ([#1055](https://github.com/416rehman/Guardrails/issues/1055)) ([f274e61](https://github.com/416rehman/Guardrails/commit/f274e6164f16d1d4204c57344925a71ef3ecad07))
* **server:** authenticate device check-ins with enrolled device keys ([#728](https://github.com/416rehman/Guardrails/issues/728)) ([ba95219](https://github.com/416rehman/Guardrails/commit/ba95219ef5a3cd7117921e5f41e6cd41319339dc))
* **server:** check start-up credentials before opening any port ([#886](https://github.com/416rehman/Guardrails/issues/886)) ([b1ec640](https://github.com/416rehman/Guardrails/commit/b1ec640d8560c47656f376f2355ad548217cb61b))
* **server:** create private outbox test directories on Unix ([#726](https://github.com/416rehman/Guardrails/issues/726)) ([c08b850](https://github.com/416rehman/Guardrails/commit/c08b850fd14f73b94c1f6ae42de492eb89266fe6))
* **server:** expire the Operator bootstrap token and keep it private ([#841](https://github.com/416rehman/Guardrails/issues/841)) ([fce3356](https://github.com/416rehman/Guardrails/commit/fce3356f12eb3e81481e976cde0eed85f5cbbfb2))
* **server:** fence-safe migrate, lease renewal and graceful stop ([#865](https://github.com/416rehman/Guardrails/issues/865)) ([7d136b7](https://github.com/416rehman/Guardrails/commit/7d136b7b311a86da99fc9e9b491dd422e3b4b65d))
* **server:** keep REST access audit path parameters authoritative ([#1086](https://github.com/416rehman/Guardrails/issues/1086)) ([1d494e3](https://github.com/416rehman/Guardrails/commit/1d494e34e38d90fb4da95c065857105a628b3844))
* **server:** lossless resumable migrate and live backend preflight ([#828](https://github.com/416rehman/Guardrails/issues/828)) ([c8fee00](https://github.com/416rehman/Guardrails/commit/c8fee004f3856aa93ebaa0bc492fa24c3c21e35e))
* **server:** require verified TLS to back ends in production profiles ([#827](https://github.com/416rehman/Guardrails/issues/827)) ([146f11b](https://github.com/416rehman/Guardrails/commit/146f11b248f7e4df0f3b0bd0ebe6cf0d49167dce))
* **server:** serialize writer lease renewal with graceful release ([#1010](https://github.com/416rehman/Guardrails/issues/1010)) ([511639e](https://github.com/416rehman/Guardrails/commit/511639e83a1ada1cadb45710b243981ec4f2e7a6))
* **server:** show a one-time console sign-in link ([#722](https://github.com/416rehman/Guardrails/issues/722)) ([3e7c10e](https://github.com/416rehman/Guardrails/commit/3e7c10e9450a5e4d8f155dbe5767649fab05989b))
* **server:** sign packs at publish and receipts at decision ([#699](https://github.com/416rehman/Guardrails/issues/699)) ([69d5f1a](https://github.com/416rehman/Guardrails/commit/69d5f1a5452140460a12bd8e15d47a4d85424f90))
* **storage:** create and upgrade relational DB safely on start ([#746](https://github.com/416rehman/Guardrails/issues/746)) ([18c2bea](https://github.com/416rehman/Guardrails/commit/18c2beac01eebad6ecc27c4bc47557b99e7cf95c))
* **trace:** show steps with unknown origin as unverified ([#713](https://github.com/416rehman/Guardrails/issues/713)) ([db545dd](https://github.com/416rehman/Guardrails/commit/db545dd57fa6ad69012f4d4f937c2c52822f3e08))
* **uplink:** verify transport cert signatures, IP rules, TLS 1.3 and proxy ([#744](https://github.com/416rehman/Guardrails/issues/744)) ([55ffc1e](https://github.com/416rehman/Guardrails/commit/55ffc1ef3771f4679fbf278a8788dad9bd6f1539))
</details>

<details><summary>grdr-server-config: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-store-local: 0.1.1</summary>

### Dependencies


</details>

<details><summary>grdr-strings: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-strings-v0.1.0...grdr-strings-v0.1.1) (2026-12-10)


### Features

* **approvals:** wire daemon-owned local approval queue ([#743](https://github.com/416rehman/Guardrails/issues/743)) ([bda289d](https://github.com/416rehman/Guardrails/commit/bda289d480a64c9421eb4235afb3b9b166e71c9f))
* **audit:** record who changed a policy and what changed ([#1030](https://github.com/416rehman/Guardrails/issues/1030)) ([80b5ce8](https://github.com/416rehman/Guardrails/commit/80b5ce82f094d949916d873e1f1417eb64314f7e))
* **desktop:** connect grdr-desktop, grdr-tray, and grdr-approve to live daemon IPC with OS biometrics and CLI polish ([#186](https://github.com/416rehman/Guardrails/issues/186)) ([cffc228](https://github.com/416rehman/Guardrails/commit/cffc22856c44d70bec2233c0206437548c8eb087))
* **desktop:** implement Rune GPU app, ui-model, tray, and approve ([#27](https://github.com/416rehman/Guardrails/issues/27)) ([65d1156](https://github.com/416rehman/Guardrails/commit/65d11567042de7da3374dbebea7624777c02daf5))
* **docs:** build Fumadocs site on TanStack Start at resources/docs ([#1068](https://github.com/416rehman/Guardrails/issues/1068)) ([10abb67](https://github.com/416rehman/Guardrails/commit/10abb67cb1f44e549c0617a58106783f1bd81deb))
* **interface:** route registry v2 generates console navigation ([#889](https://github.com/416rehman/Guardrails/issues/889)) ([8744d28](https://github.com/416rehman/Guardrails/commit/8744d2884977101f91df103b6d9eb14f6095a790))
* **interface:** unify AL0-AL4 labels, P14 catalog, and MF2 i18n/RTL ([#165](https://github.com/416rehman/Guardrails/issues/165)) ([8c6a4c3](https://github.com/416rehman/Guardrails/commit/8c6a4c321ea36cf5a62e48927c74c09be333b888))
* **server:** wire live events to configured integrations ([#500](https://github.com/416rehman/Guardrails/issues/500)) ([3b4a030](https://github.com/416rehman/Guardrails/commit/3b4a0300ef0a4154493651ff563f2ab21d26bc84))
* **web:** adopt TanStack Router, TanStack Query, and grdr-interface-gen ([#73](https://github.com/416rehman/Guardrails/issues/73)) ([fc87d7e](https://github.com/416rehman/Guardrails/commit/fc87d7ebfcb3772dfa3f700b64255005bbda7cb0))


### Bug Fixes

* **desktop:** read assurance labels from presentation.toml ([#893](https://github.com/416rehman/Guardrails/issues/893)) ([94b5504](https://github.com/416rehman/Guardrails/commit/94b5504d16e3c6b73e4b38dfe379c31aee4d7950))
* **kit:** render Quoted agent text with auto direction, cap, flags ([#877](https://github.com/416rehman/Guardrails/issues/877)) ([b091f37](https://github.com/416rehman/Guardrails/commit/b091f37093125dc6b3fde087f45a01e3d1c30ac3))
* **operator:** harden support access storage, policy and break-glass ([#860](https://github.com/416rehman/Guardrails/issues/860)) ([fc236f0](https://github.com/416rehman/Guardrails/commit/fc236f0497ed2392ac6d27e564aa718679fcac3e))
* **trace:** show steps with unknown origin as unverified ([#713](https://github.com/416rehman/Guardrails/issues/713)) ([db545dd](https://github.com/416rehman/Guardrails/commit/db545dd57fa6ad69012f4d4f937c2c52822f3e08))
* **web:** make RuleHistoryDialog scrollable with distinct aria-labels ([#1087](https://github.com/416rehman/Guardrails/issues/1087)) ([b711ba9](https://github.com/416rehman/Guardrails/commit/b711ba93e37b03060ab7b5f3b6d55a3340fc3b11))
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

<details><summary>grdr-wasm: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-wasm-v0.1.0...grdr-wasm-v0.1.1) (2026-12-10)


### Features

* **api:** complete REST/GitOps/MCP surfaces, SDKs, and WASM/FFI OEM ([#180](https://github.com/416rehman/Guardrails/issues/180)) ([4d33d27](https://github.com/416rehman/Guardrails/commit/4d33d274270ff8155e4cd192e6229faebb6c1062))
* **bindings:** implement fastpath-ffi, ffi, and wasm bindings ([#21](https://github.com/416rehman/Guardrails/issues/21)) ([81501bc](https://github.com/416rehman/Guardrails/commit/81501bc42e42c2cdb5b200f1b23a9f8f05952325))
* **console:** add named users, trace waterfall, and skills inventory ([#37](https://github.com/416rehman/Guardrails/issues/37)) ([306bd36](https://github.com/416rehman/Guardrails/commit/306bd36c4ffc58e98889a5e93e3c8729a2ec79cd))


### Bug Fixes

* **trace:** show steps with unknown origin as unverified ([#713](https://github.com/416rehman/Guardrails/issues/713)) ([db545dd](https://github.com/416rehman/Guardrails/commit/db545dd57fa6ad69012f4d4f937c2c52822f3e08))
</details>

<details><summary>grdr-wire: 0.1.1</summary>

## [0.1.1](https://github.com/416rehman/Guardrails/compare/grdr-wire-v0.1.0...grdr-wire-v0.1.1) (2026-12-10)


### Features

* **approvals:** wire daemon-owned local approval queue ([#743](https://github.com/416rehman/Guardrails/issues/743)) ([bda289d](https://github.com/416rehman/Guardrails/commit/bda289d480a64c9421eb4235afb3b9b166e71c9f))
* **core:** implement grdr-ports, testkit, grdr-schema, and grdr-wire ([#17](https://github.com/416rehman/Guardrails/issues/17)) ([0a30770](https://github.com/416rehman/Guardrails/commit/0a30770b503cf3513c99b9238ef7bba0d52ee783))
* **daemon:** verify approver step-up proofs and enrolled approver keys ([#727](https://github.com/416rehman/Guardrails/issues/727)) ([d3fc393](https://github.com/416rehman/Guardrails/commit/d3fc3931a0a395abc9e1c5a6f93c5dcb67994486))
* **desktop:** connect grdr-desktop, grdr-tray, and grdr-approve to live daemon IPC with OS biometrics and CLI polish ([#186](https://github.com/416rehman/Guardrails/issues/186)) ([cffc228](https://github.com/416rehman/Guardrails/commit/cffc22856c44d70bec2233c0206437548c8eb087))
* **hook:** move the watchdog margin into contracts/limits.toml ([#625](https://github.com/416rehman/Guardrails/issues/625)) ([cd04cce](https://github.com/416rehman/Guardrails/commit/cd04ccee3bc4e70b2bdd048e0f5313ea107708e3))
* **ipc:** harden endpoint IPC, daemon supervisor, hook, and spool ([#115](https://github.com/416rehman/Guardrails/issues/115)) ([9c3b2a3](https://github.com/416rehman/Guardrails/commit/9c3b2a3128fad9ec89947bfe688c2a40719a3cc5))
* **keys:** trust each signing key only for its stated purposes ([#626](https://github.com/416rehman/Guardrails/issues/626)) ([0a8857c](https://github.com/416rehman/Guardrails/commit/0a8857c7dab23ee8eb75f4e44e8060164d732a79))
* **packaging:** add signed Linux user install script and systemd unit ([#1078](https://github.com/416rehman/Guardrails/issues/1078)) ([644cdc4](https://github.com/416rehman/Guardrails/commit/644cdc4ab65b144e4882f954847111f5ad016eb9))
* **sandbox:** ship linux ebpf sensor, sandbox engine, and grdr-run ([#124](https://github.com/416rehman/Guardrails/issues/124)) ([dc5abba](https://github.com/416rehman/Guardrails/commit/dc5abbaa5470c4889bbdf5fce1ba2ee91ab04647))
* **security:** enforce arch, fuzzing, CodeQL and governance gates ([#105](https://github.com/416rehman/Guardrails/issues/105)) ([1c6cc9c](https://github.com/416rehman/Guardrails/commit/1c6cc9c3f88bb12d11febd54bc2b48045fe4f6e0))
* **server:** serve HTTPS and set up a private CA so machines can join ([#747](https://github.com/416rehman/Guardrails/issues/747)) ([a882ee8](https://github.com/416rehman/Guardrails/commit/a882ee815da2fe66737528aa0b6ceb343b8ecf59))


### Bug Fixes

* **contracts:** align compat, dialer, TCB, model, and audit verifier ([#169](https://github.com/416rehman/Guardrails/issues/169)) ([9d63e88](https://github.com/416rehman/Guardrails/commit/9d63e882a5ff35fb378cffcfcf070222da4e893f))
* **daemon:** preserve sensor routing across main merge ([#705](https://github.com/416rehman/Guardrails/issues/705)) ([4355523](https://github.com/416rehman/Guardrails/commit/43555237c2fdfe1fe415d999f473525ab568545b))
* **daemon:** prioritise heartbeats and keep engine bundles ordered ([#778](https://github.com/416rehman/Guardrails/issues/778)) ([6ae3aeb](https://github.com/416rehman/Guardrails/commit/6ae3aeb6614f903a2a9f6132321b42c22b7618be))
* **daemon:** set tls_pins in the Linux node sensor test reply ([#855](https://github.com/416rehman/Guardrails/issues/855)) ([d6c1f04](https://github.com/416rehman/Guardrails/commit/d6c1f040ecc576a933816ac6702a3c299abe7b08))
* **daemon:** start the packaged uplink from the enrolment record ([#501](https://github.com/416rehman/Guardrails/issues/501)) ([168d362](https://github.com/416rehman/Guardrails/commit/168d362d39bc50ab0c305ec9406b0cd101449a19))
* **desktop:** true kill-switch state, scroll, copy, stable confirm ([#765](https://github.com/416rehman/Guardrails/issues/765)) ([07ade87](https://github.com/416rehman/Guardrails/commit/07ade8765b7e8de11f8616c699b8869f3d20cf67))
* **engine:** answer a stale-epoch decision instead of exiting ([#908](https://github.com/416rehman/Guardrails/issues/908)) ([b4679ad](https://github.com/416rehman/Guardrails/commit/b4679ad1092c8cea452210d1d2d542c64f23dde9))
* **fleet:** sign device check-in replies so endpoints accept them ([#504](https://github.com/416rehman/Guardrails/issues/504)) ([0277b4c](https://github.com/416rehman/Guardrails/commit/0277b4ca35b8578eef8bcd804b85af13989e71da))
* **hook:** align Protected-profile offline spool writes with daemon ingestion ([#1066](https://github.com/416rehman/Guardrails/issues/1066)) ([9f80a62](https://github.com/416rehman/Guardrails/commit/9f80a62e7e4a71b5a3fe8b9989f8db423b5d454c))
* **hook:** exactly-once spool ingest, data-driven fields, upgrades ([#892](https://github.com/416rehman/Guardrails/issues/892)) ([0499c6c](https://github.com/416rehman/Guardrails/commit/0499c6c3861834c17a0637a82734d1ecab5429e0))
* **ipc:** scope grants to caller accounts and harden local trust ([#853](https://github.com/416rehman/Guardrails/issues/853)) ([f46fab1](https://github.com/416rehman/Guardrails/commit/f46fab143b1c97c0b42f5270c393da431f93eee5))
* **model:** cap repeated list lengths from limits.toml ([#741](https://github.com/416rehman/Guardrails/issues/741)) ([1962f09](https://github.com/416rehman/Guardrails/commit/1962f09d71d228166023ad2d2999346b295c443e))
* **packaging:** keep the generated plist header valid XML ([#842](https://github.com/416rehman/Guardrails/issues/842)) ([979935f](https://github.com/416rehman/Guardrails/commit/979935f9005b532ea1da7314cc002f0a05f5d82b))
* **packaging:** libexec discovery, Linux service, WiX, entitlements ([#1048](https://github.com/416rehman/Guardrails/issues/1048)) ([935eacf](https://github.com/416rehman/Guardrails/commit/935eacfa1101c97f8738675567e54fd6ba310ed8))
* **proxy:** decode Bedrock, Responses, WS, webhook, and SaaS checks ([#1055](https://github.com/416rehman/Guardrails/issues/1055)) ([f274e61](https://github.com/416rehman/Guardrails/commit/f274e6164f16d1d4204c57344925a71ef3ecad07))
* **server:** authenticate device check-ins with enrolled device keys ([#728](https://github.com/416rehman/Guardrails/issues/728)) ([ba95219](https://github.com/416rehman/Guardrails/commit/ba95219ef5a3cd7117921e5f41e6cd41319339dc))
* **store-local:** refuse every unsealed daemon state snapshot ([#867](https://github.com/416rehman/Guardrails/issues/867)) ([955972c](https://github.com/416rehman/Guardrails/commit/955972caddb80b35bcc1b03b5958fbf2ca6afdef))
</details>

<details><summary>grdr-wsl-plugin: 0.1.1</summary>

### Dependencies


</details>

---
This PR was generated with [Release Please](https://github.com/googleapis/release-please). See [documentation](https://github.com/googleapis/release-please#release-please).