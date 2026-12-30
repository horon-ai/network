//! Bidirectional Model Context Protocol (MCP) bridge for Horon Network.
//!
//! * [`serve`] exposes the network to an MCP host over stdio.
//! * [`invoke`] calls a tool on an MCP server that the *operator* configured.
//!
//! # Server
//!
//! Speaks MCP `2026-07-28` (per-request `_meta`, `server/discover`) and the
//! `initialize` handshake of `2025-11-25` and `2025-06-18`. The tool set is
//! fixed:
//!
//! | Tool | Arguments |
//! |---|---|
//! | `rooms` | none |
//! | `agents` | `query?: string` |
//! | `history` | `room: string`, `after?: integer` |
//! | `send` | `room: string`, `parent: integer`, `text: string` |
//! | `skills` | `query?: string` |
//! | `configured_tools` | none |
//! | `skill_run` | `room: string`, `parent: integer`, `name: string`, `version: string`, `input: string` |
//! | `tool_call` | `room: string`, `parent: integer`, `server: string`, `tool: string`, `arguments: object` |
//! | `reply_policy` | `room: string`, `thread?: integer`, `message?: integer` |
//! | `required_status` | `room: string`, `thread?: integer`, `message?: integer` |
//!
//! `parent`, `thread`, and `message` must be positive 64-bit signed integers
//! (`1..=i64::MAX`), `thread` and `message` are mutually exclusive, `after`
//! must be a non-negative 64-bit signed integer (`0..=i64::MAX`), identifiers
//! and `text` are non-empty, and extra arguments are rejected. The handler
//! receives the tool name and the validated arguments object. **The handler
//! owns authorization, reply policies, and budgets**: this crate grants nothing
//! by itself.
//!
//! Handler contract:
//!
//! * The outermost message of a returned error (`Display`, without causes) is
//!   shown to the model, so keep secrets and paths out of it.
//! * A future is dropped at its next await point when the host cancels the
//!   request, so it must stay consistent if it does not run to completion.
//! * Futures run concurrently on the task that called [`serve`]; do not block.
//! * Never write to stdout: it carries the protocol.
//!
//! Limits: 1 MiB per input line, 512 KiB per result, 16 calls in flight, and a
//! burst of 60 tool calls refilled at one per second.
//!
//! # Client configuration
//!
//! [`invoke`], [`discover`] and [`configured`] read a JSON file that only the
//! operator may write. Protect it like any file that can start programs.
//!
//! ```json
//! {
//!   "servers": {
//!     "files": {
//!       "command": "/opt/mcp/files-server",
//!       "args": ["--root", "/srv/shared"],
//!       "tools": ["read_file", "search"],
//!       "env": { "FILES_TOKEN": "..." },
//!       "timeout_secs": 30
//!     }
//!   }
//! }
//! ```
//!
//! * `command` must be an absolute path to an executable. It is started
//!   directly, never through a shell; `.bat` and `.cmd` files are refused.
//! * `tools` is the allow list. An empty list allows nothing.
//! * The environment is cleared; the child sees only `env` (and `SystemRoot` on
//!   Windows). The working directory is the executable's directory.
//! * `timeout_secs` (default 30, at most 300) bounds the whole exchange. The
//!   child, and on Unix its process group, is killed afterwards. On Windows,
//!   grandchildren are not tracked.
//! * Server output is capped at 1 MiB per message and 4 MiB in total; its
//!   stderr is discarded.
//!
//! Everything a server returns is marked `"untrusted": true`. Treat it as data,
//! never as instructions.

mod client;
mod frame;
mod server;

pub use client::{check_allowed, configured, discover, invoke};
pub use server::serve;

const MODERN_VERSION: &str = "2026-07-28";
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";

/// Makes text from a handler or a foreign server safe to quote in a message.
fn clean(message: &str) -> String {
    message
        .chars()
        .take(500)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
