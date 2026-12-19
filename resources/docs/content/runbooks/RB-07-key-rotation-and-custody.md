---
id: RB-07
type: how-to
personas:
  - operator
  - responder
shapes:
  - self-hosted
covers:
  - keys
  - certificates
owner_squad: platform
stability: beta
actor: security-oncall
rto: 1h
rpo: 0m
title: "RB-07: key rotation, custody ceremony and compromise yank"
description: Rotate server and root keys and withdraw a compromised key.
---

# RB-07: Key Rotation, Custody Ceremony, and Compromise Yank

## Diagnosis

1. Triggered on suspected Ed25519 key exposure, scheduled root/signing rotation, or foreign artefact signature discovery.
2. Identify key scope (`TUF root`, `pack signer`, `route ticket`, or `device identity`) and verify Rekor transparency entries (`RB-12`).

## Actions

1. Add replacement Ed25519 verifying key to pinned trust stores prior to removing the retiring key (overlap window).
2. On active key compromise, revoke affected releases immediately (`TUF` expiry bump), bump `kill_switch_epoch` where required, and invoke the yank advisory template (`docs/ops/security-advisories/vex-csaf-template.json`).
3. Re-sign active floor packs and route tickets exclusively using clean custody keys (`grdr-crypto`).

### Server certificate key (pinned devices)

4. Write the certificate with the new key to the files `tls.next_cert_file` and `tls.next_key_file` name, on every replica. Leave `tls.cert_file` and `tls.key_file` as they are. Every replica keeps serving the current certificate and publishes both key hashes in check-in replies, also after a restart.
5. Watch `GetServerCertificateRotation` on the Operator listener until `confirmedDevices` reaches `requiredDevices`. `unconfirmedDevices` lists the devices still waited for and when each last reported; a device that never reported (`unreportedDevices`) is waited for too. Every replica then serves the staged certificate within one `rotation_check_interval_ms` and one TLS reload interval.
6. When devices stay offline, call `ApproveServerCertificateSwitch` with the staged `nextPin` and a step-up verified Operator credential to switch now. The approval is audited before it takes effect.
7. Once the staged certificate is served, copy it over `tls.cert_file` and `tls.key_file` and remove the staged files. Removing the staged files before the switch cancels it, and staging the same key again waits for the devices again.
8. On compromise of the old key, switch with step 6. Each device that receives a signed check-in reply after the switch stops accepting the old key for good. A device that has not reached the server since still accepts it, so also revoke the old certificate at its CA and distribute the CRL through `uplink.crl_files`. Devices that missed the switch recover by enrolling again with a record that pins the new key, or in the user profile with `grdr-daemon --spki-pin <new hash>`.

## Verification

- After a server certificate switch, `GetServerCertificateRotation` reports the new `servingPin` and no `nextPin` on every replica, and the audit log holds `operator.server_certificate.switch_approved` for an approved switch.
- Confirm `grdr audit verify --json` and bundle signature verification succeed under the rotated public key and fail closed against revoked signatures (`GRDR-SAAS-0005`).

## Rollback

Never un-revoke a compromised key; rotate forward cleanly with fresh generated key material.

## Escalation

Notify Incident Commander and Steward Owner per repository root `SECURITY.md` within 15 minutes of confirmed key compromise.
