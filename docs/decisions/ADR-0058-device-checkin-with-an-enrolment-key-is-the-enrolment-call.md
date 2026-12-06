# ADR-0058: A device check-in that carries an enrolment key is the enrolment call

- Status: accepted
- Date: 2026-12-05
- Decided by: chief architect
- Spine: D-35, D-38, D-48, D-55, D-59, P4, P8
- Requires: [ADR-0051](ADR-0051-the-grdr-wire-slice-0-surface-adopted-by-rfc-0003.md)
- RFC: not required: no public contract changes; `EnrolService` stays in `grdr.fleet.v1alpha1` unchanged and is documented as not served
- Work items: #383

## Context
[Design 22](../design/22-transport-fleet-and-updates.md) section 4.2 drew enrolment as its own call, `EnrolService/Enrol`, answered with a fleet-signed `EnrolResponse`. The device API that ships is the inventory service over HTTPS: the uplink signs every request with the device key (`grdr-wire` `device_request`), posts `DeviceCheckin`, and the server answers with a reply signed by a response key certified by the fleet key. Serving a second enrolment call would duplicate the device-key proof, the tenant resolution, the quota and the admission rules, and give the server two paths to keep in step.

`grdr join` (#383) needs one path from an enrolment key to a device record in the key's organisation, with the admission state the key's policy sets, carried in a signed reply.

## Decision
1. A joining device first sends a `DeviceCheckin` signed by its device key, without the enrolment key. The server answers a device it does not know with a 404 `not_found` reply signed like any check-in reply. Only after verifying that signed answer does the uplink present the enrolment key, in the signed request of `EnrolDevice`, which runs the check-in function with the key: the server checks the key against its keyed digest, consumes one use of the key's quota in the same compare-and-swap that writes the device record, binds the device to the key's organisation, and sets the admission the key asks for (`Admitted`, or `Pending` when the key requires approval). The key never leaves the machine for a server that has not proved itself with the pinned fleet key.
2. The check-in reply carries `DeviceEnrolment` (organisation, admission, readers, locked rules). It is covered by the reply signature, so the daemon reads the admission only from a reply it verified against the pinned fleet key. A `Pending` or `Released` device receives no organisation packs and no grants.
3. Before it proves the key, `grdr join` reads the terms from `/v1/enrolment/verify`, which returns an `EnrolmentOffer` signed by the fleet key. The command verifies the offer against a fleet key pinned before it asked: the key in the signed enrolment file, the key presented over a channel whose certificate SPKI the person pinned (`--server-fingerprint`), or a key whose fingerprint the person confirmed at the terminal.
4. `EnrolService` remains in `grdr.fleet.v1alpha1` as declared by RFC 0003 and is not served. It is removed or adopted when the fleet schema leaves `v1alpha1`.

## Enforced by
- `programs/grdr-server/src/store/device_admission_tests.rs`: a pending device stays pending until approved, a joined device appears in `ListDevices` in its key's organisation, a key in organisation B enrols into B, no plaintext key is stored, a wrong or revoked key is refused, and the quota holds under concurrent joins.
- `programs/grdr/src/enrol_join_tests.rs`: an offer signed by any key other than the pinned root is refused.

## Consequences
- One enrolment path on the server, so tenant, quota, audit and admission rules live in one place.
- Design 22 section 4.2 describes the check-in flow.

## Alternatives rejected
- Serving `EnrolService/Enrol` beside the check-in: two paths with the same rules, and a second signed response type for the daemon to verify.
