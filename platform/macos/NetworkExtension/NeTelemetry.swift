// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#if os(macOS)
import Darwin.bsm
import Foundation

/// The process a DNS answer was resolved for. An answer only names flows of the
/// same process, so one agent's lookups never label another process's egress.
public struct GrdrDnsFlowScope: Hashable, Sendable {
    public let uid: UInt32
    public let auditSessionId: UInt32
    public let pid: Int32

    public static func from(auditTokenData: Data?) -> GrdrDnsFlowScope? {
        guard let data = auditTokenData, data.count >= MemoryLayout<audit_token_t>.size else {
            return nil
        }
        let token = data.withUnsafeBytes { $0.load(as: audit_token_t.self) }
        return GrdrDnsFlowScope(
            uid: audit_token_to_euid(token),
            auditSessionId: UInt32(bitPattern: audit_token_to_asid(token)),
            pid: audit_token_to_pid(token)
        )
    }
}

/// Who a DNS flow belongs to.
public struct GrdrDnsAttribution: Sendable {
    public let governed: Bool
    public let agentName: String
    public let scope: GrdrDnsFlowScope?
}

/// One Network Extension observation for the daemon: a flow verdict or a DNS answer.
/// Wire: "GRDN", version, kind, verdict, transport, pid u32, pidversion u32,
/// port u16, then `(len u16, bytes)` for agent, host, SNI and resolved IPs.
public struct GrdrNeTelemetryRecord: Sendable, Equatable {
    public enum Kind: UInt8, Sendable {
        case flow = 0
        case dns = 1
    }

    private static let magic: [UInt8] = [0x47, 0x52, 0x44, 0x4E] // "GRDN"
    private static let wireVersion: UInt8 = 1
    private static let maxFieldBytes = 1_024

    public let kind: Kind
    public let verdictCode: UInt8
    public let transportCode: UInt8
    public let pid: UInt32
    public let pidversion: UInt32
    public let remotePort: UInt16
    public let agentName: String
    public let host: String
    public let tlsSni: String
    public let resolvedIps: [String]

    public func encode() -> Data {
        var out = Data(Self.magic)
        out.append(Self.wireVersion)
        out.append(kind.rawValue)
        out.append(verdictCode)
        out.append(transportCode)
        appendLE(pid, to: &out)
        appendLE(pidversion, to: &out)
        appendLE(remotePort, to: &out)
        for field in [agentName, host, tlsSni, resolvedIps.joined(separator: ",")] {
            let bytes = Data(field.utf8.prefix(Self.maxFieldBytes))
            appendLE(UInt16(bytes.count), to: &out)
            out.append(bytes)
        }
        return out
    }

    private func appendLE<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }
}
#endif
