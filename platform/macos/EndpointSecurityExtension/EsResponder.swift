// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#if os(macOS)
import EndpointSecurity

/// Answers an AUTH message with the response API its event type requires.
/// `AUTH_OPEN` is a flags event: Endpoint Security only accepts
/// `es_respond_flags_result` for it, and treats the answer as the open flags it
/// permits. Every other AUTH event takes `es_respond_auth_result`.
enum GrdrEsResponder {
    /// Permit every requested open flag (Apple's documented "allow all" mask).
    private static let allowAllOpenFlags: UInt32 = .max
    private static let denyAllOpenFlags: UInt32 = 0

    static func respond(
        client: OpaquePointer,
        message: UnsafePointer<es_message_t>,
        allow: Bool,
        cache: Bool
    ) {
        guard message.pointee.action_type == ES_ACTION_TYPE_AUTH else {
            return
        }
        let cacheable = allow && cache
        if message.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN {
            let flags = allow ? allowAllOpenFlags : denyAllOpenFlags
            _ = es_respond_flags_result(client, message, flags, cacheable)
        } else {
            let result = allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY
            _ = es_respond_auth_result(client, message, result, cacheable)
        }
    }
}
#endif
