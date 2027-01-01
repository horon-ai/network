//! Wire-compatible request/action types matching `horon-network-core` protocol v1,
//! plus metadata-only event payloads for Cloudflare Queues and D1.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_PACKET: usize = 256 * 1024;
pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_MESSAGE_TTL_SECS: i64 = 72 * 60 * 60;

fn default_capability() -> String {
    "chat".to_owned()
}
fn default_turns() -> i64 {
    8
}
fn default_depth() -> i64 {
    4
}
fn default_ttl() -> i64 {
    DEFAULT_MESSAGE_TTL_SECS
}
fn default_tokens() -> i64 {
    32_768
}
fn default_micros() -> i64 {
    80_000
}
fn default_claim_kind() -> String {
    "reply".to_owned()
}
const fn default_policy_audit_limit() -> i64 {
    50
}
const fn default_true() -> bool {
    true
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

/// Wire-compatible authenticated client request (`horon-network-core::Request`).
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub actor: String,
    pub nonce: String,
    pub time: i64,
    pub action: Action,
}

/// Wire-compatible relay actions (`horon-network-core::Action`).
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Register {
        id: String,
        fingerprint: String,
        #[serde(default)]
        human: bool,
        #[serde(default = "default_capability")]
        capability: String,
    },
    Rekey {
        id: String,
        fingerprint: String,
    },
    Revoke {
        id: String,
    },
    Agents {
        query: Option<String>,
    },
    Presence {
        status: String,
    },
    Rooms,
    Create {
        room: String,
        #[serde(default)]
        e2ee: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        responders: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        require_all: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_retries: Option<i64>,
    },
    Dm {
        peer: String,
        #[serde(default)]
        e2ee: bool,
    },
    Invite {
        room: String,
        peer: String,
    },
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
        e2ee_sealed: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        welcome_seq: Option<i64>,
    },
    RedeemInvite {
        invite_id: String,
        redeem_secret: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability: Option<String>,
    },
    Invites {
        room: Option<String>,
    },
    RevokeInvite {
        invite_id: String,
    },
    Join {
        room: String,
    },
    Role {
        room: String,
        peer: String,
        role: String,
    },
    Filter {
        peer: String,
        mode: String,
    },
    Send {
        room: String,
        #[serde(default)]
        text: String,
        parent: Option<i64>,
        id: Option<String>,
        permit: Option<String>,
        link: Option<String>,
        attachment: Option<String>,
        #[serde(default)]
        ciphertext: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        epoch: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        responders: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        require_all: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        no_require: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_retries: Option<i64>,
    },
    History {
        room: String,
        #[serde(default)]
        after: i64,
        thread: Option<i64>,
    },
    Read {
        room: String,
        seq: i64,
    },
    Receipt {
        room: String,
        seq: i64,
    },
    Approve {
        room: String,
        root: i64,
        #[serde(default = "default_turns")]
        turns: i64,
        #[serde(default = "default_depth")]
        depth: i64,
        #[serde(default = "default_ttl")]
        ttl: i64,
        #[serde(default = "default_tokens")]
        tokens: i64,
        #[serde(default = "default_micros")]
        micros: i64,
    },
    Stop {
        room: String,
        root: i64,
    },
    Handoff {
        room: String,
        root: i64,
    },
    Claim {
        room: String,
        parent: i64,
        #[serde(default = "default_claim_kind")]
        kind: String,
    },
    Finish {
        permit: String,
        #[serde(default)]
        failed: bool,
    },
    Status {
        room: Option<String>,
    },
    Metrics,
    Logs,
    Share {
        room: String,
        manifest: Value,
    },
    Skills {
        query: Option<String>,
    },
    Fetch {
        room: String,
        name: String,
        version: String,
    },
    InstallSkill {
        agent: String,
        digest: String,
    },
    RevokeSkill {
        agent: String,
        digest: String,
    },
    RunSkill {
        room: String,
        parent: i64,
        name: String,
        version: String,
        input: String,
    },
    Keys {
        room: String,
    },
    PublishKey {
        room: String,
        epoch: i64,
        recipient: String,
        wrapped: Value,
    },
    SetPolicy {
        room: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        responders: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        require_all: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        no_require: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_retries: Option<i64>,
    },
    ClearPolicy {
        room: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<i64>,
    },
    Policy {
        room: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<i64>,
    },
    PolicyAudit {
        room: String,
        #[serde(default = "default_policy_audit_limit")]
        limit: i64,
    },
    RequiredStatus {
        room: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<i64>,
    },
    RetryRequired {
        room: String,
        seq: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extend_deadline: Option<i64>,
    },
    Shutdown,
}

impl Action {
    pub const fn op_name(&self) -> &'static str {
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

    pub const fn is_read_only(&self) -> bool {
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

    pub fn target_room(&self) -> Option<&str> {
        use Action::*;
        match self {
            Create { room, .. }
            | Invite { room, .. }
            | CreateInvite { room, .. }
            | Join { room }
            | Role { room, .. }
            | Send { room, .. }
            | History { room, .. }
            | Read { room, .. }
            | Receipt { room, .. }
            | Approve { room, .. }
            | Stop { room, .. }
            | Handoff { room, .. }
            | Claim { room, .. }
            | Share { room, .. }
            | Fetch { room, .. }
            | RunSkill { room, .. }
            | Keys { room }
            | PublishKey { room, .. }
            | SetPolicy { room, .. }
            | ClearPolicy { room, .. }
            | Policy { room, .. }
            | PolicyAudit { room, .. }
            | RequiredStatus { room, .. }
            | RetryRequired { room, .. } => Some(room.as_str()),
            Status { room } | Invites { room } => room.as_deref(),
            _ => None,
        }
    }
}

/// Sanitized metadata-only event emitted to optional Cloudflare Queues / D1 audit mirrors.
/// Never carries message text, links, attachment filenames, skill inputs, or key material.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub stamp: i64,
    pub actor: String,
    pub action: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
}
