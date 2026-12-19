// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

forbid (
    principal,
    action in [Grdr::Console::Action::"tenant.read", Grdr::Console::Action::"tenant.propose", Grdr::Console::Action::"tenant.change", Grdr::Console::Action::"tenant.approve"],
    resource
) unless { resource == context.organisation };

forbid (
    principal is Grdr::Console::AgentSession,
    action in [Grdr::Console::Action::"tenant.read", Grdr::Console::Action::"tenant.change", Grdr::Console::Action::"tenant.approve"],
    resource
);

forbid (
    principal,
    action == Grdr::Console::Action::"tenant.approve",
    resource
) when { principal == context.initiator };

permit (
    principal,
    action in [Grdr::Console::Action::"tenant.read", Grdr::Console::Action::"tenant.propose", Grdr::Console::Action::"tenant.change", Grdr::Console::Action::"tenant.approve"],
    resource
);
