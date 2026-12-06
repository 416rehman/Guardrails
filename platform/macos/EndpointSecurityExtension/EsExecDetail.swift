// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#if os(macOS)
import EndpointSecurity
import Foundation

/// What an `AUTH_EXEC` runs: bounded argv, working directory, interpreter script
/// and the target's cdhash. Bounds keep an oversized argv from overflowing the
/// telemetry record (design/09, Santa advisory test cases).
public struct GrdrEsExecDetail: Sendable, Equatable {
    static let maxArgs = 128
    static let maxArgBytes = 1_024
    static let maxArgvBytes = 16_384
    static let maxPathBytes = 4_096
    /// `es_message_t.version` that added `exec.script` and `exec.cwd`.
    private static let scriptMessageVersion: UInt32 = 2
    private static let cwdMessageVersion: UInt32 = 3

    /// <kern/cs_blobs.h> code-signing flags.
    private static let csValid: UInt32 = 0x0000_0001
    private static let csAdhoc: UInt32 = 0x0000_0002
    private static let csGetTaskAllow: UInt32 = 0x0000_0004
    private static let csForcedLv: UInt32 = 0x0000_0010
    private static let csHard: UInt32 = 0x0000_0100
    private static let csKill: UInt32 = 0x0000_0200
    private static let csRuntime: UInt32 = 0x0001_0000

    /// An exec decision may only be cached for a binary nobody but root can swap:
    /// valid hardened-runtime signature that kills on invalidation, and a root-owned
    /// file that group and others cannot write.
    static func isImmutableExecutable(_ process: es_process_t) -> Bool {
        let flags = process.codesigning_flags
        let required = csValid | csHard | csKill | csRuntime
        let forbidden = csAdhoc | csGetTaskAllow | csForcedLv
        guard (flags & required) == required && (flags & forbidden) == 0 else {
            return false
        }
        let stat = process.executable.pointee.stat
        let groupOrOtherWritable = mode_t(S_IWGRP | S_IWOTH)
        return stat.st_uid == 0 && (stat.st_mode & groupOrOtherWritable) == 0
    }

    public let argv: [String]
    public let argvTruncated: Bool
    public let cwd: String
    public let script: String
    public let cdhash: String

    static func extract(from message: UnsafePointer<es_message_t>) -> GrdrEsExecDetail {
        let msg = message.pointee
        var exec = msg.event.exec
        let argc = Int(es_exec_arg_count(&exec))
        var argv: [String] = []
        var used = 0
        var truncated = argc > maxArgs
        for index in 0..<min(argc, maxArgs) {
            let arg = boundedUtf8(es_exec_arg(&exec, UInt32(index)), maxBytes: maxArgBytes)
            if arg.truncated {
                truncated = true
            }
            guard used + arg.text.utf8.count <= maxArgvBytes else {
                truncated = true
                break
            }
            used += arg.text.utf8.count
            argv.append(arg.text)
        }
        var script = ""
        if msg.version >= scriptMessageVersion, let scriptFile = exec.script {
            script = boundedUtf8(scriptFile.pointee.path, maxBytes: maxPathBytes).text
        }
        var cwd = ""
        if msg.version >= cwdMessageVersion {
            cwd = boundedUtf8(exec.cwd.pointee.path, maxBytes: maxPathBytes).text
        }
        let cdhash = withUnsafeBytes(of: exec.target.pointee.cdhash) { raw in
            raw.map { String(format: "%02x", $0) }.joined()
        }
        return GrdrEsExecDetail(
            argv: argv,
            argvTruncated: truncated,
            cwd: cwd,
            script: script,
            cdhash: cdhash
        )
    }

    /// Appends `argc u16, truncated u8, (len u16, bytes)* argv, cwd, script, cdhash`.
    func encode(into out: inout Data) {
        appendLE(UInt16(argv.count), to: &out)
        out.append(argvTruncated ? 1 : 0)
        for field in argv + [cwd, script, cdhash] {
            let bytes = Data(field.utf8.prefix(Self.maxPathBytes))
            appendLE(UInt16(bytes.count), to: &out)
            out.append(bytes)
        }
    }

    private static func boundedUtf8(_ token: es_string_token_t, maxBytes: Int) -> (text: String, truncated: Bool) {
        guard let ptr = token.data, token.length > 0 else {
            return ("", false)
        }
        let count = min(token.length, maxBytes)
        let raw = UnsafeRawPointer(ptr).assumingMemoryBound(to: UInt8.self)
        let text = String(decoding: UnsafeBufferPointer(start: raw, count: count), as: UTF8.self)
        return (text, token.length > maxBytes)
    }

    private func appendLE<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }
}
#endif
