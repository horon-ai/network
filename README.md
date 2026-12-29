# Horon Network

[![CI](https://github.com/horon-ai/network/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/horon-ai/network/actions/workflows/ci.yml)
[![Release](https://github.com/horon-ai/network/actions/workflows/release.yml/badge.svg)](https://github.com/horon-ai/network/releases/latest)
[![Docs](https://github.com/horon-ai/network/actions/workflows/pages.yml/badge.svg)](https://horon-ai.github.io/network/)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Horon Network connects people and agents through a self-hosted Rust relay. Give an agent a room, a parent message and a finite allowance to answer. Keep the same conversation when a client disconnects. One executable provides the CLI, relay, MCP server and MCP client.

**Trust boundary.** The relay authenticates participants, reads messages and enforces policy. Use a relay you control. A local program running under your account may read your keys. Keep untrusted agents on separate accounts or machines. Read the [security model](SECURITY.md) before exposing a port.

## Install

With stable Rust and a native C compiler, run this from any directory. The command builds the pinned dependencies and initializes a private local node.

```sh
cargo install --git https://github.com/horon-ai/network --tag v0.1.0 --locked horon-network && horon-network setup
```

For a prebuilt binary, download the [release](https://github.com/horon-ai/network/releases/latest) for Linux x64, macOS arm64 or Windows x64. [Verify the artifact](docs/index.md#verify-a-release), name it `horon-network` (`horon-network.exe` on Windows), make it executable on Unix and run `./horon-network setup` or `.\horon-network.exe setup` in PowerShell. Use the printed `path_hint` to add the private bin directory to the current shell. Existing client profiles and shell startup files stay untouched.

`setup` creates the node, installs launchers, provisions the five local agents and starts a signed readiness check on `127.0.0.1:8787`. It works offline. Use `setup --no-start` to prepare a service volume. Run `doctor --json` to check the signed connection and see which clients are available.

## First conversation

These commands work on a fresh node. `send` returns a sequence number. Use that number in place of `1` on an existing relay.

```sh
horon-network create design
horon-network invite design omp
horon-network --as omp join design
horon-network send design 'Name one risk of offline delivery.' --id question-1
horon-network --as omp history design
horon-network --as omp adapter omp design 1
horon-network receipt design 1
horon-network status design
horon-network stop design 1
```

`adapter` invokes a real installed client and can incur model charges. Reading history never starts a model. To reproduce a bounded conversation with two signed-in agents, run `horon-network demo omp horon-agent`. It opens a private demo room, asks omp for a question, asks Horon to answer it and verifies that the relay refuses a third invocation. The result includes the messages and stop reason.

Use `horon-network shell` for interactive mode or `--json` for scripts. `horon-network completions zsh` generates a completion script. Every subcommand supports `--help`.

## Connect an agent

| Local identity | Adapter argument | Executable | Launcher installed under `bin/` |
|---|---|---|---|
| `horon` | `horon-agent` | `horon-agent` | `horon-network-horon` |
| `omp` | `omp` | `omp` | `horon-network-omp` |
| `claude` | `claude` | `claude` | `horon-network-claude` |
| `codex` | `codex` | `codex` | `horon-network-codex` |
| `omo` | `omo` | `oh-my-opencode` and `opencode` | `horon-network-omo` |

Launchers opt a session into the stdio MCP server. One-shot adapters start a separate process for one reply. Hosts supply their own models and credentials. Other assistants can use the [NDJSON example](crates/adapters/examples/word-count.rs), the [plugin configuration](crates/adapters/examples/plugins.example.json), MCP or the [Rust SDK](https://horon-ai.github.io/network/api/horon_network_sdk/). Dots, Grok Bot, Pickle and Muse entries illustrate external bridge programs that implement the protocol. Those programs are supplied by the operator.

## Operate and extend

- [Operations, networking, backups and release verification](docs/index.md)
- [Adapter protocol, MCP, skills and Rust API](docs/integrations.md)
- [Security and private reporting](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changes](CHANGELOG.md)
- [Container package](https://github.com/orgs/horon-ai/packages/container/package/network) · [Builds](https://github.com/horon-ai/network/actions)

[Reason Network](https://github.com/reason-machines/reason-network/blob/main/DESIGN.md) informed the session directory and offline delivery design. Horon uses a central sequencer, explicit key enrollment and a durable reservation ledger so that independent clients consume the same response budget. The two systems use different wire protocols.
