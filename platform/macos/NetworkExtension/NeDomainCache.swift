// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#if os(macOS)
import Foundation

/// IP-to-domain answers seen by the DNS proxy, keyed by the process that asked,
/// so one process's lookups never name another process's flows.
final class GrdrNeDomainCache: @unchecked Sendable {
    private static let maxEntries = 4_096
    private static let maxTtlSeconds: UInt32 = 86_400

    private struct Key: Hashable {
        let scope: GrdrDnsFlowScope
        let ip: String
    }

    private let lock = NSLock()
    private var entries: [Key: (domain: String, expiresAt: Date)] = [:]
    private var order: [Key] = []

    func record(ips: [String], domain: String, ttl: UInt32, scope: GrdrDnsFlowScope?) {
        guard !domain.isEmpty, !ips.isEmpty, let scope = scope else {
            return
        }
        let now = Date()
        let expiresAt = now.addingTimeInterval(TimeInterval(max(1, min(Self.maxTtlSeconds, ttl))))
        lock.lock()
        defer { lock.unlock() }
        pruneExpiredLocked(now: now)
        for ip in ips where !ip.isEmpty {
            let key = Key(scope: scope, ip: ip)
            if entries[key] == nil {
                while entries.count >= Self.maxEntries, let oldest = order.first {
                    order.removeFirst()
                    entries.removeValue(forKey: oldest)
                }
                order.append(key)
            }
            entries[key] = (domain: domain, expiresAt: expiresAt)
        }
    }

    func lookup(ipAddress: String, scope: GrdrDnsFlowScope?) -> String? {
        guard !ipAddress.isEmpty, let scope = scope else {
            return nil
        }
        let key = Key(scope: scope, ip: ipAddress)
        lock.lock()
        defer { lock.unlock() }
        guard let entry = entries[key] else {
            return nil
        }
        if entry.expiresAt <= Date() {
            entries.removeValue(forKey: key)
            order.removeAll { $0 == key }
            return nil
        }
        return entry.domain
    }

    func removeAll() {
        lock.lock()
        entries.removeAll()
        order.removeAll()
        lock.unlock()
    }

    private func pruneExpiredLocked(now: Date) {
        let expired = Set(entries.filter { $0.value.expiresAt <= now }.map(\.key))
        guard !expired.isEmpty else {
            return
        }
        for key in expired {
            entries.removeValue(forKey: key)
        }
        order.removeAll { expired.contains($0) }
    }
}
#endif
