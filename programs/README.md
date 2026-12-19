# programs

The programs you build and run. Libraries are in [`crates/`](../crates/). Build one with `cargo build -p <name>` and run it with `cargo run -p <name> -- <options>`; every program takes `--help`.

## On each machine with agents

| Program | What it does |
| --- | --- |
| [`grdr`](grdr/) | The command line: scan, check, install hooks, run contained commands, compliance, server preflight |
| [`grdr-hook`](grdr-hook/) | The small program an agent runs before each tool call |
| [`grdr-daemon`](grdr-daemon/) | The background service that decides, signs and supervises |
| [`grdr-engine`](grdr-engine/) | The decision process the daemon starts |
| [`grdr-uplink`](grdr-uplink/) | Sends data to the server |
| [`grdr-updater`](grdr-updater/) | Checks and applies updates |
| [`grdr-run`](grdr-run/) | Starts an agent or a tool inside containment |
| [`grdr-mcp`](grdr-mcp/) | A broker in front of Model Context Protocol (MCP) servers |
| [`grdr-proxy`](grdr-proxy/) | A local network proxy for model, MCP and web traffic |
| [`grdr-acp`](grdr-acp/) | An adapter for open agent-control protocols |
| [`grdr-infer`](grdr-infer/) | An offline text risk scorer |
| [`grdr-approve`](grdr-approve/), [`grdr-tray`](grdr-tray/) | The approval prompt and the tray status helper. Both still use sample data |

## On the server

| Program | What it does |
| --- | --- |
| [`grdr-server`](grdr-server/) | The API, the Console and the separate Operator plane |
| [`grdr-keys-pkcs11`](grdr-keys-pkcs11/) | Holds the server's root key in a hardware security module, outside the server process |

For the web apps the server hosts, see [`web/`](../web/). To run the whole thing locally, follow the [Quickstart](../resources/docs/content/tutorials/quickstart.md).
