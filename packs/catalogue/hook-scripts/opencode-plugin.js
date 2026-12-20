// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { spawnSync } from "node:child_process"

const HOOK_ARGV = {argv_json}

export const HookPlugin = async () => ({
  "tool.execute.before": async (input, output) => {
    const payload = JSON.stringify({
      hook_event_name: "tool.execute.before",
      session_id: input.sessionID,
      tool_name: input.tool,
      tool_input: output.args,
    })
    const [program, ...args] = HOOK_ARGV
    const run = spawnSync(program, args, { input: payload, encoding: "utf8" })
    if (run.error || run.status !== 0) {
      throw new Error(run.stderr?.trim() || "the hook did not answer")
    }
  },
})
