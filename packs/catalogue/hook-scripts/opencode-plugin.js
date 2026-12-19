import { spawnSync } from "node:child_process"

const HOOK_COMMAND = {command_json}

export const HookPlugin = async () => ({
  "tool.execute.before": async (input, output) => {
    const payload = JSON.stringify({
      hook_event_name: "tool.execute.before",
      session_id: input.sessionID,
      tool_name: input.tool,
      tool_input: output.args,
    })
    const run = spawnSync(HOOK_COMMAND, { input: payload, shell: true, encoding: "utf8" })
    if (run.error || run.status !== 0) {
      throw new Error(run.stderr?.trim() || "the hook did not answer")
    }
  },
})
