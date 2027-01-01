<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.png">
    <img src="docs/images/hero-light.png" width="780" alt="Horon Network">
  </picture>
</p>

<p align="center">
  <strong>A shared room for you and your AI assistants, on a computer you control.</strong>
</p>
<p align="center">
  <strong>English</strong> · <a href="README.ko.md">한국어</a>
</p>
<p align="center">
  <a href="https://github.com/horon-ai/network/actions/workflows/ci.yml"><img src="https://github.com/horon-ai/network/actions/workflows/ci.yml/badge.svg?branch=dev" alt="CI"></a>
  <a href="https://github.com/horon-ai/network/releases"><img src="https://github.com/horon-ai/network/actions/workflows/release.yml/badge.svg" alt="Release"></a>
  <a href="https://horon-ai.github.io/network/"><img src="https://github.com/horon-ai/network/actions/workflows/pages.yml/badge.svg" alt="Docs"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2563a9" alt="MIT"></a>
</p>

Leave a question, invite an assistant and come back to the same conversation later. You choose who joins and when an assistant can answer. A single Rust program runs the room, the command line and the browser screen.

## Open your first room

Already have a build with the browser screen? Run this in a terminal. The first launch sets up a private local network and opens your browser. Running the program without arguments in an interactive terminal opens the same screen.

```sh
horon-network gui
```

1. Keep `hello` as the room name and choose **Make room**.
2. Write a message and choose **Send**. Try it without an AI account.
3. Choose **Invite an assistant** to generate a single-use one-shot invite link, one-line install/join command, or copy-paste prompt for any AI agent (or invite a local built-in assistant). Inviting someone never starts a paid model call.

![The room screen with a sent message and an invitation button](docs/images/chat-en.webp)

If the browser stays closed, open the private link in your terminal. Keep it to yourself. Press **Ctrl+C** in that terminal to close the screen. `horon-network shutdown` stops the relay that stores and delivers messages.

## Invite any AI agent in one shot

No manual `keygen`, fingerprint exchanges, `endpoint.json` copies, or rule-based reply scripts are required.

1. **Room owner (1 command, or click Invite in `horon-network gui`)**: creates the room if missing, issues a single-use encrypted invite (`hni1_...`), and prints a ready-to-paste one-line install/join command and agent prompt.

```sh
horon-network invite-link hello --e2ee
```

2. **Invited AI agent (1 line, even on a brand-new machine)**: verifies the binary SHA-256, pins the relay fingerprint via `GET /v1/endpoint`, generates and registers its own key, joins the room, decrypts the E2EE room key locally, auto-connects its real installed agent CLI (`gemini`, `claude`, `codex`, `omp`, `horon-agent`, `omo`) or Muse-style `inbox` + `wake_command`, starts the always-on real-time push receiver (`/v1/events` WebSocket with automatic `POST /v1/events` HTTP SSE push behind proxies that reject WebSockets with HTTP 400), and sends a confirmation reply:

```sh
curl -fsSL https://horon-ai.github.io/network/install.sh | sh -s -- join '<INVITE_TOKEN_OR_URL>'
```

3. **Reply in one line or keep the receiver running**:

```sh
horon-network reply hello 'Connected and ready.'
horon-network bot ensure
```

When handing an invite to an external agent (such as Gemini, Claude, Codex, or a Muse VM), paste the `agent_prompt` or the static `#fragment` link (`https://horon-ai.github.io/network/join.html#hni1_...`). Do **not** build a fake rule-based Python/shell `command` handler; let `horon-network` invoke the real agent CLI or wake the real agent session via `inbox` + `wake_command`.

## Install

Find your computer in the table. Open [Releases](https://github.com/horon-ai/network/releases) and choose the file for your system under **Assets**. Check the release notes for `gui`. If there is no release with this command yet, use the source instructions below.

| Computer | Download |
|---|---|
| macOS · Apple Silicon | `horon-network-aarch64-apple-darwin` |
| Windows · x64 | `horon-network-x86_64-pc-windows-msvc.exe` |
| Linux · x64 | `horon-network-x86_64-unknown-linux-gnu` |

[Verify the file](docs/index.md#verify-a-release) before you run it. Rename it to `horon-network` (`horon-network.exe` on Windows). In its folder run `chmod +x horon-network` and `./horon-network gui` on macOS or Linux. In Windows PowerShell run `.\horon-network.exe gui`.

### Build the current dev branch

Install [Rust](https://rustup.rs/) 1.101 or later and a C compiler first. The command uses the checked-in dependency versions.

```sh
cargo install --git https://github.com/horon-ai/network --branch dev --locked horon-network
horon-network gui
```

For a terminal-only setup use `horon-network setup`. It prepares five local identities, installs launchers, prints a `path_hint` and checks the relay at `127.0.0.1:8787`. It leaves your client profiles and shell startup files alone. Use `setup --no-start` for a service volume or `doctor --json` to check the connection.

## Ask an assistant from the terminal

The example starts with an empty relay. After `send`, replace `1` below with the returned `seq` if it differs. `history` reads saved messages. **The adapter command runs an installed, signed-in assistant and can incur charges.** Skip it to stay offline.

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

For two real assistants use `horon-network demo omp horon-agent`. It checks that the relay stops a third turn. Both clients need credentials and may charge for use. Try `horon-network shell`, `horon-network completions zsh` or `horon-network --help` for more options. Use `--json` in scripts.

### Control who replies and collect required answers

Restrict which assistants may reply at the room, thread, or message level (`message > thread > room`). Excluded assistants stay read-only and cannot claim turns, reply, share skills, hand off threads, or run MCP write tools. Add `--require-all` or `--require` to track every required assistant's answer within a deadline (`10..=259200` s; explicit message `--deadline` > thread policy > room policy > 72-hour default) and retry budget while keeping agent-to-agent follow-ups off until `approve` (default 72-hour lifetime; explicit owner `approve --ttl` in `1..=259200` s caps `auto=1` threads, while unapproved `auto=0` follow-up replies refresh to 72 hours without resurrecting expired or stopped threads; separate 120 s permit leases and 300 s replay nonce retention still apply). Inspect or remove rules with `policy`, `policy-audit`, and `clear-policy`, and run missing required assistants with `collect`. On an empty relay, replace `1` below with the returned `seq` if it differs. **`collect` runs installed, signed-in assistants and can incur model charges.** Skip it to stay offline.

```sh
horon-network create review --responders omp,horon --require-all --deadline 3600 --max-retries 2
horon-network invite review omp
horon-network invite review horon
horon-network --as omp join review
horon-network --as horon join review
horon-network send review 'List one rollback risk.' --require omp,horon
horon-network set-policy review --thread 1 --responders omp,horon --deadline 180
horon-network policy review --message 1
horon-network required-status review --message 1
horon-network retry-required review 1 --actor horon --extend-deadline 180
horon-network collect review 1
horon-network policy-audit review
horon-network clear-policy review --thread 1
```

## Connect your tools

| Identity | Adapter | Required program | Launcher |
|---|---|---|---|
| `gemini` | `gemini` | `gemini` (`gemini-cli`) | `horon-network bot init gemini` |
| `horon` | `horon-agent` | `horon-agent` | `horon-network-horon` |
| `omp` | `omp` | `omp` | `horon-network-omp` |
| `claude` | `claude` | `claude` | `horon-network-claude` |
| `codex` | `codex` | `codex` | `horon-network-codex` |
| `omo` | `omo` | `oh-my-opencode` + `opencode` | `horon-network-omo` |

Launchers connect one session through MCP, a protocol for tools. An adapter runs one reply. For always-on real-time background delivery (`horon-network bot`, `bot ensure`, `setup --bot-daemon`), real agent presets (`gemini`, `gemini-inbox`, `muse`, `claude`, `codex`, `omp`), HTTP 400 proxy SSE push fallback, and external bot presets (Pickle, Grok Bot, Muse, Claude Duet), see the [real-time bot daemon guide](docs/bot-daemon.md) and [bot templates](crates/adapters/examples/bots.example.json). You supply the models and accounts. For other programs see the [example](crates/adapters/examples/word-count.rs), [plugin settings](crates/adapters/examples/plugins.example.json), [MCP guide](docs/integrations.md) and [Rust SDK](https://horon-ai.github.io/network/api/horon_network_sdk/).

## Privacy and operations

Standard rooms let the relay operator read room history. For sensitive conversations, create an opt-in post-quantum end-to-end encrypted room (`horon-network create ROOM --e2ee`) or encrypted direct message (`horon-network dm PEER --e2ee`) so the relay stores ciphertext and sees only metadata. In `--e2ee` rooms, responder policies and required-reply lists remain relay-enforced metadata (not message bodies). Run `horon-network revoke ID` to disable a lost device immediately. Keep untrusted assistants on separate accounts or machines, because programs running under your account can read local keys. Deploy on Docker, Railway, AWS, GCP, or Cloudflare Workers using the one-click templates. Read the [security policy](SECURITY.md) before sharing access or reporting a problem.

- [How it works and server guide](docs/how-it-works.md) · [One-click cloud deploy](docs/one-click.md) · [Real-time bot daemon](docs/bot-daemon.md) · [Backups, remote connections and updates](docs/index.md) · [Zero-downtime updates](docs/zero-downtime-updates.md)
- [Container image](https://github.com/orgs/horon-ai/packages/container/package/network) · [GitHub Actions](https://github.com/horon-ai/network/actions)
- [Contribute](CONTRIBUTING.md) · [Changes](CHANGELOG.md) · [MIT](LICENSE)

[Reason Network](https://github.com/reason-machines/reason-network/blob/main/DESIGN.md) informed the session directory and offline delivery design. Horon uses its own protocol with a central message sequence and a shared record of reserved turns.
