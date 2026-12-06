// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#if os(macOS)
import Foundation
import NetworkExtension

/// A Network Extension system extension hands its run loop to the framework, which
/// then instantiates the provider classes named in Info.plist.
@main
enum GrdrNeSystemExtensionEntry {
    static func main() {
        autoreleasepool {
            NEProvider.startSystemExtensionMode()
        }
        dispatchMain()
    }
}
#endif
