# Guardrails Browser Extension MDM Deployment Templates

Use `render-mdm.mjs` to generate policies for force-installing the Guardrails MV3 extension and registering the `grdr.browser` Native Messaging host across managed endpoints. The build writes reference templates to `dist/mdm/` with intentionally invalid placeholders for deployment values.

## Merge hygiene for Chromium policies
Never overwrite an existing `ExtensionInstallForcelist` array or third-party keys inside `ExtensionSettings`. Merge the Guardrails extension ID entry additively so existing enterprise security or SSO extensions stay intact.

## Templates rendered into `dist/mdm/`
- `chrome-enterprise.json` and `chrome-update-manifest.xml`: Chrome/Brave force-install, internal CRX3 update mirror URL, `RemoteDebuggingAllowed=false`, `IncognitoModeAvailability=1`, and managed storage payload.
- `edge-enterprise.json`: Edge force-install plus Copilot browser controls (`CopilotBrowserUseAllowList`, `CopilotBrowserUseBlockList`, `AgentProfileEnabled=false`).
- `firefox-policies.json`, `mozilla-grdr-browser.admx`, and `en-US/mozilla-grdr-browser.adml`: Firefox Enterprise policy JSON and Windows Active Directory GPO definitions for `adr@guardrails.dev`.
- `jamf-macos.mobileconfig`, `intune-oma-uri.json`, and `hexnode-policy.json`: MDM profile payloads for macOS and Windows.
- `grdr.browser.native-messaging.chrome.json` and `grdr.browser.native-messaging.firefox.json`: Native Messaging stdio manifests for `grdr-hook`.

The extension version in the update manifest and the install links is the `version` of `../package.json`.

## Custom mirror rendering
```bash
node platform/browser-ext/mdm/render-mdm.mjs --format chrome_enterprise --origin "$MIRROR_ORIGIN" --org "$ORGANISATION_ID" --tenant-file "$TENANT_FILE"
```
Set `MIRROR_ORIGIN` to your update mirror's HTTPS origin. Formats that carry managed storage (Chrome, Edge, Firefox policies and Hexnode) also require your Guardrails organisation ID and tenant identifiers supplied via `--tenant-file` (a JSON object mapping provider keys to non-empty arrays) or repeated `--tenant <provider>=<id>` flags. The supported keys are `anthropic`, `openai_chatgpt`, `google_workspace`, `entra_id` and `github_enterprise`. Include only the providers your organisation restricts. Pass each identifier as its own array entry or `--tenant` flag.

To cover work profiles only, pass `--profile-scope work-only --organization-domain your-company.example` when rendering a policy. Use the exact browser account email domain for your organisation. Profiles with an unverifiable account stay outside coverage.
