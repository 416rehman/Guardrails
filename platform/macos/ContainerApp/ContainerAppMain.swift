// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#if os(macOS)
import AppKit

@main
enum GrdrContainerAppEntry {
    @MainActor
    static func main() {
        let app = NSApplication.shared
        let delegate = GrdrContainerAppDelegate()
        app.delegate = delegate
        withExtendedLifetime(delegate) {
            app.run()
        }
    }
}
#endif
