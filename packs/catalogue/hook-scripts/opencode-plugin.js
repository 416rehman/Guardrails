// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// grdr-managed-hook
import { spawnSync } from "node:child_process"

const HOOK_ARGV = {argv_json}
const HOOK_EVENT = {event_json}
const HOOK_TIMEOUT_MS = {timeout_ms}

export const HookPlugin = async () => ({
  [HOOK_EVENT]: async (input, output) => {
    const payload = JSON.stringify({
      hook_event_name: HOOK_EVENT,
      session_id: input.sessionID,
      tool_name: input.tool,
      tool_input: output.args,
    })
    const [program, ...args] = HOOK_ARGV
    const run = spawnSync(program, args, {
      input: payload,
      encoding: "utf8",
      timeout: HOOK_TIMEOUT_MS,
    })
    if (run.error || run.status !== 0) {
      throw new Error(run.stderr?.trim() || "the hook did not answer")
    }
  },
})
