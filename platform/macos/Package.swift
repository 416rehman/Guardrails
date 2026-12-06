// swift-tools-version: 6.0
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import PackageDescription

// Each product is a runnable binary whose name matches the CFBundleExecutable of
// the bundle it ships in: the menu-bar container app and the two system extensions.
let package = Package(
    name: "GrdrMacOSExtensions",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .executable(name: "GuardrailsADR", targets: ["GrdrContainerApp"]),
        .executable(name: "GrdrNetworkExtension", targets: ["GrdrNetworkExtension"]),
        .executable(name: "GrdrEndpointSecurityExtension", targets: ["GrdrEndpointSecurityExtension"])
    ],
    targets: [
        .systemLibrary(
            name: "GrdrSensorMacOSBridge",
            path: "Bridge"
        ),
        .executableTarget(
            name: "GrdrContainerApp",
            dependencies: ["GrdrSensorMacOSBridge"],
            path: "ContainerApp",
            exclude: ["Info.plist", "GuardrailsADR.entitlements"]
        ),
        .executableTarget(
            name: "GrdrNetworkExtension",
            dependencies: ["GrdrSensorMacOSBridge"],
            path: "NetworkExtension",
            exclude: ["Info.plist", "NetworkExtension.entitlements"]
        ),
        .executableTarget(
            name: "GrdrEndpointSecurityExtension",
            dependencies: ["GrdrSensorMacOSBridge"],
            path: "EndpointSecurityExtension",
            exclude: ["Info.plist", "EndpointSecurity.entitlements"]
        )
    ]
)
