use clap::Subcommand;
use serde::{Deserialize, Serialize};

/// Default expiration window for threads, `Approve --ttl`, and required-reply deadlines (72 hours).
pub const DEFAULT_MESSAGE_TTL_SECS: i64 = 72 * 60 * 60;

/// Logical request IDs survive offline retries. Nonces belong to individual wire attempts.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub actor: String,
    pub nonce: String,
    pub time: i64,
    pub action: Action,
}

#[derive(Subcommand, Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    /// Enroll an existing public fingerprint. Only the relay administrator can enroll.
    Register {
        id: String,
        fingerprint: String,
        #[arg(long)]
        #[serde(default)]
        human: bool,
        #[arg(long, default_value = "chat")]
        capability: String,
    },
    /// Replace the pinned key for an identity. Requires administrator authority.
    Rekey { id: String, fingerprint: String },
    /// Immediately revoke a lost or compromised identity, remove it from all rooms,
    /// advance affected room epochs, clear its public/wrapped keys, and cancel open permits.
    Revoke { id: String },
    /// Find a participant by name or capability.
    Agents { query: Option<String> },
    /// Set your visible availability.
    Presence { status: String },
    /// List your rooms and invitations.
    Rooms,
    /// Create an invite-only room (pass `--e2ee` so the relay operator cannot read messages).
    Create {
        room: String,
        #[arg(long)]
        #[serde(default)]
        e2ee: bool,
        #[arg(long, value_delimiter = ',')]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        responders: Option<Vec<String>>,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        require_all: bool,
        /// Default required-reply deadline in seconds for this room (10..=259200, default 259200 = 72h).
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline: Option<i64>,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_retries: Option<i64>,
    },
    /// Start or reopen a two-person channel (pass `--e2ee` so the relay operator cannot read messages).
    Dm {
        peer: String,
        #[arg(long)]
        #[serde(default)]
        e2ee: bool,
    },
    /// Invite a registered peer. Only the room owner can invite.
    Invite { room: String, peer: String },
    /// Create a single-use or bounded room invite token.
    #[command(skip)]
    CreateInvite {
        room: String,
        invite_id: String,
        redeem_hash: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_actor: Option<String>,
        #[serde(default = "default_true")]
        allow_register: bool,
        #[serde(default = "default_capability")]
        capability: String,
        #[serde(default = "default_writer_role")]
        role: String,
        #[serde(default = "default_invite_ttl_secs")]
        ttl: i64,
        #[serde(default = "default_invite_max_uses")]
        max_uses: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        e2ee_epoch: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        e2ee_sealed: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        welcome_seq: Option<i64>,
    },
    /// Redeem a room invite token (enrolling a new identity when authorized by the token).
    #[command(skip)]
    RedeemInvite {
        invite_id: String,
        redeem_secret: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability: Option<String>,
    },
    /// List active and recent one-shot invite tokens for a room.
    Invites { room: Option<String> },
    /// Revoke an unused or active one-shot invite token.
    RevokeInvite { invite_id: String },
    /// Accept an invitation as the selected identity.
    #[command(skip)]
    Join { room: String },
    /// Change a member to reader or writer, or remove them.
    Role {
        room: String,
        peer: String,
        role: String,
    },
    /// Set a peer filter to block, mute or allow.
    Filter { peer: String, mode: String },
    /// Broadcast to a room or reply in a thread. Automation must claim before running.
    Send {
        room: String,
        #[serde(default)]
        text: String,
        #[arg(long)]
        parent: Option<i64>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        permit: Option<String>,
        #[arg(long)]
        link: Option<String>,
        #[arg(long)]
        attachment: Option<String>,
        #[arg(long, hide = true)]
        #[serde(default)]
        ciphertext: Option<String>,
        #[arg(long, hide = true)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        epoch: Option<i64>,
        #[arg(long, value_delimiter = ',')]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        responders: Option<Vec<String>>,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        require_all: bool,
        #[arg(long, value_delimiter = ',')]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require: Option<Vec<String>>,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        no_require: bool,
        /// Required-reply deadline in seconds (10..=259200; inherits thread/room policy or defaults to 259200 = 72h).
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline: Option<i64>,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_retries: Option<i64>,
    },
    /// Read a page in sequence order. Pass the last sequence to resume.
    History {
        room: String,
        #[arg(long, default_value_t = 0)]
        #[serde(default)]
        after: i64,
        #[arg(long)]
        thread: Option<i64>,
    },
    /// Mark a message as read by the current identity.
    Read { room: String, seq: i64 },
    /// Show a message's readers and reply sequence numbers.
    Receipt { room: String, seq: i64 },
    /// Allow agent-to-agent turns on a human thread. Limits only decrease.
    Approve {
        room: String,
        root: i64,
        #[arg(long, default_value_t = 8)]
        turns: i64,
        #[arg(long, default_value_t = 4)]
        depth: i64,
        /// Thread lifetime in seconds from approval (1..=259200, default 259200 = 72h).
        #[arg(long, default_value_t = DEFAULT_MESSAGE_TTL_SECS)]
        ttl: i64,
        #[arg(long, default_value_t = 32768)]
        tokens: i64,
        #[arg(long, default_value_t = 80000)]
        micros: i64,
    },
    /// Permanently stop automation on a thread and revoke outstanding replies.
    Stop { room: String, root: i64 },
    /// Hand a conversation to a human and end automated processing.
    Handoff { room: String, root: i64 },
    /// Reserve one non-refundable call before invoking an agent, skill or external tool.
    Claim {
        room: String,
        parent: i64,
        #[arg(long, default_value = "reply")]
        kind: String,
    },
    /// Close a failed or non-message tool call.
    Finish {
        permit: String,
        #[arg(long)]
        #[serde(default)]
        failed: bool,
    },
    /// Inspect conversation budgets and escalations.
    Status { room: Option<String> },
    /// Show aggregate message, request, reservation and stop counts.
    Metrics,
    /// Show the latest 100 audit events without message bodies.
    Logs,
    #[command(skip)]
    Share {
        room: String,
        manifest: serde_json::Value,
    },
    /// Search available packages by name.
    Skills { query: Option<String> },
    /// Inspect a shared skill and digest before approving it.
    Fetch {
        room: String,
        name: String,
        version: String,
    },
    /// Authorize one exact skill digest for one agent.
    InstallSkill { agent: String, digest: String },
    /// Remove the agent's permission to use this digest.
    RevokeSkill { agent: String, digest: String },
    #[command(skip)]
    RunSkill {
        room: String,
        parent: i64,
        name: String,
        version: String,
        input: String,
    },
    /// Inspect a room's E2EE state, member public keys, and your wrapped epoch keys.
    Keys { room: String },
    #[command(skip)]
    PublishKey {
        room: String,
        epoch: i64,
        recipient: String,
        wrapped: serde_json::Value,
    },
    /// Set a room, thread, or message reply policy and optional required-reply rules.
    SetPolicy {
        room: String,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread: Option<i64>,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<i64>,
        #[arg(long, value_delimiter = ',')]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        responders: Option<Vec<String>>,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        require_all: bool,
        #[arg(long, value_delimiter = ',')]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require: Option<Vec<String>>,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        no_require: bool,
        /// Default required-reply deadline in seconds (10..=259200; preserves existing/inherited policy or defaults to 259200 = 72h).
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline: Option<i64>,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_retries: Option<i64>,
    },
    /// Remove a room, thread, or message reply policy override.
    ClearPolicy {
        room: String,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread: Option<i64>,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<i64>,
    },
    /// Inspect the effective reply policy for a room, thread, or message.
    Policy {
        room: String,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread: Option<i64>,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<i64>,
    },
    /// Show recent reply policy changes for a room (room owner or administrator only).
    PolicyAudit {
        room: String,
        #[arg(long, default_value_t = 50)]
        #[serde(default = "default_policy_audit_limit")]
        limit: i64,
    },
    /// Show required-reply completion, pending, expired, and failed status.
    RequiredStatus {
        room: String,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread: Option<i64>,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<i64>,
    },
    /// Re-open missing or failed required replies on a message, optionally extending the deadline.
    RetryRequired {
        room: String,
        seq: i64,
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor: Option<String>,
        /// New required-reply deadline in seconds from now (10..=259200; omit to keep the current deadline, required when expired).
        #[arg(long)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extend_deadline: Option<i64>,
    },
    /// Request graceful daemon shutdown (administrator only).
    Shutdown,
}

const fn default_policy_audit_limit() -> i64 {
    50
}

const fn default_true() -> bool {
    true
}

fn default_capability() -> String {
    "chat".to_owned()
}

fn default_writer_role() -> String {
    "writer".to_owned()
}

const fn default_invite_ttl_secs() -> i64 {
    24 * 60 * 60
}

const fn default_invite_max_uses() -> i64 {
    1
}

impl Action {
    pub(crate) const fn op_name(&self) -> &'static str {
        use Action::*;
        match self {
            Register { .. } => "register",
            Rekey { .. } => "rekey",
            Revoke { .. } => "revoke",
            Agents { .. } => "agents",
            Presence { .. } => "presence",
            Rooms => "rooms",
            Create { .. } => "create",
            Dm { .. } => "dm",
            Invite { .. } => "invite",
            CreateInvite { .. } => "create_invite",
            RedeemInvite { .. } => "redeem_invite",
            Invites { .. } => "invites",
            RevokeInvite { .. } => "revoke_invite",
            Join { .. } => "join",
            Role { .. } => "role",
            Filter { .. } => "filter",
            Send { .. } => "send",
            History { .. } => "history",
            Read { .. } => "read",
            Receipt { .. } => "receipt",
            Approve { .. } => "approve",
            Stop { .. } => "stop",
            Handoff { .. } => "handoff",
            Claim { .. } => "claim",
            Finish { .. } => "finish",
            Status { .. } => "status",
            Metrics => "metrics",
            Logs => "logs",
            Share { .. } => "share",
            Skills { .. } => "skills",
            Fetch { .. } => "fetch",
            InstallSkill { .. } => "install_skill",
            RevokeSkill { .. } => "revoke_skill",
            RunSkill { .. } => "run_skill",
            Keys { .. } => "keys",
            PublishKey { .. } => "publish_key",
            SetPolicy { .. } => "set_policy",
            ClearPolicy { .. } => "clear_policy",
            Policy { .. } => "policy",
            PolicyAudit { .. } => "policy_audit",
            RequiredStatus { .. } => "required_status",
            RetryRequired { .. } => "retry_required",
            Shutdown => "shutdown",
        }
    }

    /// Returns `true` when dispatching this action performs no SQL writes, so
    /// `Store::apply` can skip the inner `SAVEPOINT` / `RELEASE` overhead.
    pub(crate) const fn is_read_only(&self) -> bool {
        use Action::*;
        matches!(
            self,
            Agents { .. }
                | Rooms
                | History { .. }
                | Receipt { .. }
                | Status { .. }
                | Metrics
                | Logs
                | Skills { .. }
                | Fetch { .. }
                | Keys { .. }
                | Policy { .. }
                | PolicyAudit { .. }
                | RequiredStatus { .. }
                | Invites { .. }
                | Shutdown
        )
    }
}
