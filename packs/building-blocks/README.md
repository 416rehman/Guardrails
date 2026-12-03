# building-blocks

The agent SDKs, frameworks and model runtimes that Guardrails looks for in a workspace, to find agents that were built by a team and are not in the agent catalogue.

## What it contains

- `blocks/<name>.yaml`: one file per building block, with the package names in each ecosystem (PyPI, npm, Cargo, Go, JVM, .NET), program names, environment variables and network addresses that give it away. 17 are described: Anthropic Agent SDK, Anthropic SDK, AutoGen, CrewAI, Eino ADK, LangChain4j, LangGraph, LiteLLM, Model Context Protocol (MCP) SDKs, Ollama, OpenAI Agents SDK, OpenAI SDK, Pydantic AI, Rig, Semantic Kernel, Vercel AI SDK and vLLM.
- `building-blocks.yaml`: all of them in one file, which the build embeds. A test fails if it drifts from `blocks/`.
- `classifier.yaml`: the weights and thresholds for deciding that a process is probably an agent from its behaviour. It is advisory only and cannot enforce anything.

## Use it

```sh
cargo run -p grdr -- scan
cargo test -p grdr-agents --locked
```

## Related

- [`catalogue`](../catalogue/): the known agents.
- [`grdr-agents`](../../crates/grdr-agents/): the scanner that reads these files.
