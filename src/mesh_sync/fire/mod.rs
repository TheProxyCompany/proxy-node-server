//! Signed fire-now requests between mesh peers.
//!
//! `proxy party fire <id>` on a device that is not the definition's target
//! forwards the fire as a **signed request** to the target's mesh listener:
//! `POST /party-fire`, body = the canonical bytes of a [`SignedOp`] envelope in
//! the transport-only `partyfire` store. The envelope reuses the op-log's
//! signing context and codec -- the same P-256 device identity that signs
//! replication ops signs fire requests -- so the receiving side verifies it
//! against exactly the trust state it already holds: the trusted-only device
//! registry loaded from the `devices` table ([`super::device_book`]). These
//! envelopes never enter the oplog; the op id doubles as a replay nonce.
//!
//! Checks on receipt, in order: envelope decodes; store is `partyfire`; sender
//! is a **trusted** device with a known key; signature verifies; the request
//! names *this* device as the target (a request signed for peer X cannot be
//! replayed at peer Y); the issue timestamp is within the skew window; the op
//! id has not been seen before (replay of the identical bytes -- the seen-set
//! is persisted beside the database, so a process restart inside the window
//! does not forget it, and entries are retained for twice the skew so a
//! sender clock running ahead cannot outlive them); and the sender's
//! fingerprint of the definition's files matches this device's replicated
//! copy, so a fire refuses loudly instead of executing a stale definition.

mod completed;
pub mod envelope;
pub mod server;

use std::time::Duration;

use crate::sqlite::SqliteError;
use serde::Serialize;

pub use completed::COMPLETED_OPERATION_RETENTION_HOURS;
pub use envelope::{
    EnvelopeError, FireReject, FireStage, VerifiedFire, seal_fire_request, seal_signed_envelope,
    verify_fire_request, verify_signed_envelope,
};
pub use server::{
    FireSendError, PartyFireState, ReplayGuard, base_url_host, fire_router, post_signed_envelope,
    send_fire_request,
};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FireOutcome {
    pub conversation_id: String,
    pub appended: bool,
    pub isolated_spawn: bool,
}

pub trait PartyFireDbHost: crate::mesh_sync::host::MeshDbHost {
    type PartyDef: Send + Sync + 'static;

    fn load_fire_party_definition(
        &self,
        party_id: &str,
    ) -> Result<Option<Self::PartyDef>, SqliteError>;

    fn party_definition_id(def: &Self::PartyDef) -> &str;

    fn set_party_definition_fired(&self, party_id: &str, fired_at: &str)
    -> Result<(), SqliteError>;

    fn conversation_title(&self, conversation_id: &str) -> Option<String>;

    fn record_firing_receipt(&self, _party_id: &str, _kind: &str, _title: &str, _summary: &str) {}
}

/// Transport-only store namespace for fire-request envelopes. Never logged;
/// the pull path would treat it as an unknown store and stop, which is
/// correct -- fire requests are not replication ops.
pub const FIRE_STORE_ID: &str = "partyfire";

/// The mesh route a start request posts to, mounted beside `/identity`/`/ops`
/// on the unified listener (outside the loopback/bearer middleware, like every
/// mesh route -- authentication is the device signature).
pub const START_ROUTE: &str = "/party-start";

/// Maximum |now - issued_at| a request may carry. Bounds how long captured
/// bytes stay usable; the seen-set below closes the window for exact replays.
pub const FIRE_MAX_SKEW: Duration = Duration::from_secs(300);

/// The signed payload: which party to fire, on which device.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FireRequest {
    pub party_id: String,
    /// The intended executor's device id (lowercase hex). Verified against the
    /// receiving device so an envelope cannot be re-aimed at another peer.
    pub target_device: String,
    /// Sender wall clock, unix milliseconds.
    pub issued_at_ms: u64,
    /// The sender's [`party_files::rows_hash`] of the definition's
    /// files. The target refuses the fire when its own replicated copy hashes
    /// differently -- an author edit that has not replicated yet -- instead of
    /// silently running the previous definition. Empty skips the check (the
    /// sender holds no rows for the party).
    pub definition_hash: String,
    /// The request this firing carries out (`proxy party fire -p`), posted as
    /// the kickoff ahead of the party's standing context. `None` fires the
    /// playbook alone.
    pub prompt: Option<String>,
    /// Optional custom session title (`POST /<slug>` JSON `title` or CLI
    /// `--title`). `None` falls back to the standing party's default title
    /// numbering. Appended after `prompt`, see [`FireRequest::decode`].
    pub title: Option<String>,
    /// Optional git ref override (`--base-ref`) for the party's worksite on
    /// this firing. Appended after `title`, see [`FireRequest::decode`].
    pub base_ref: Option<String>,
    /// Optional deterministic conversation id (`--conversation-id`) for
    /// upserting into an existing party session. Appended after `base_ref`,
    /// see [`FireRequest::decode`].
    pub conversation_id: Option<String>,
    /// Optional portable worksite source URI (`source`, e.g. git URL,
    /// `github:owner/repo`, or `file://...`) for this firing. Appended after
    /// `conversation_id`, see [`FireRequest::decode`].
    pub source: Option<String>,
    /// Optional parent conversation id for child-party lineage / inheritance.
    pub parent_conversation_id: Option<String>,
    pub operation_id: Option<String>,
}

impl FireRequest {
    /// A request stamped with the current time.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        party_id: &str,
        target_device: &str,
        definition_hash: &str,
        prompt: Option<String>,
        title: Option<String>,
        base_ref: Option<String>,
        conversation_id: Option<String>,
        source: Option<String>,
        parent_conversation_id: Option<String>,
    ) -> Self {
        let trim_opt = |opt: Option<String>| {
            opt.map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        };
        Self {
            party_id: party_id.to_string(),
            target_device: target_device.to_string(),
            issued_at_ms: unix_ms(),
            definition_hash: definition_hash.to_string(),
            prompt,
            title: trim_opt(title),
            base_ref: trim_opt(base_ref),
            conversation_id: trim_opt(conversation_id),
            source: trim_opt(source),
            parent_conversation_id: trim_opt(parent_conversation_id),
            operation_id: None,
        }
    }

    pub fn with_operation_id(mut self, id: String) -> Self {
        self.operation_id = Some(id);
        self
    }

    /// Decode a postcard payload. Postcard is positional and `title`,
    /// `base_ref`, `conversation_id`, and `source` were appended after the
    /// first five fields shipped, so a payload from an older peer ends early:
    /// read the original five, then each optional trailing field only when
    /// bytes remain.
    pub fn decode(payload: &[u8]) -> postcard::Result<Self> {
        let ((party_id, target_device, issued_at_ms, definition_hash, prompt), rest) =
            postcard::take_from_bytes::<(String, String, u64, String, Option<String>)>(payload)?;
        let (title, rest) = match rest {
            [] => (None, &[][..]),
            rest => postcard::take_from_bytes::<Option<String>>(rest)?,
        };
        let (base_ref, rest) = match rest {
            [] => (None, &[][..]),
            rest => postcard::take_from_bytes::<Option<String>>(rest)?,
        };
        let (conversation_id, rest) = match rest {
            [] => (None, &[][..]),
            rest => postcard::take_from_bytes::<Option<String>>(rest)?,
        };
        let (source, rest) = match rest {
            [] => (None, &[][..]),
            rest => postcard::take_from_bytes::<Option<String>>(rest)?,
        };
        let (parent_conversation_id, rest) = match rest {
            [] => (None, &[][..]),
            rest => postcard::take_from_bytes::<Option<String>>(rest)?,
        };
        let operation_id = match rest {
            [] => None,
            rest => postcard::take_from_bytes::<Option<String>>(rest)?.0,
        };
        Ok(Self {
            party_id,
            target_device,
            issued_at_ms,
            definition_hash,
            prompt,
            title,
            base_ref,
            conversation_id,
            source,
            parent_conversation_id,
            operation_id,
        })
    }
}

/// What executes a verified fire: given the definition, optional request
/// prompt, optional session title, optional worksite `base_ref`, optional
/// `conversation_id`, and optional portable worksite `source`, run it and
/// return the fire outcome.
/// Production wraps [`crate::party::recurrence::fire_standing_party`];
/// tests substitute a recorder.
pub type FireDispatch<D> = dyn Fn(&D, &<D as PartyFireDbHost>::PartyDef, &FireRequest) -> Result<FireOutcome, SqliteError>
    + Send
    + Sync;

pub(super) fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}
