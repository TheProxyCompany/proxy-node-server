//! Author trust policy evaluation (`PROXY_MESH_PARTY_AUTHORS`) for replicated party files.

use rusqlite::OptionalExtension;

use super::targeting::resolve_device;
use crate::mesh_sync::host::MeshDbHost;
use crate::sqlite::SqliteError;

/// Which mesh peers may author device-targeted parties that THIS device will
/// materialize, import, and schedule. Fleet replication alone must not plant
/// runnable definitions: the fire-now path verifies a signature per request,
/// so the planting path verifies the authenticated op-log author of the
/// replicated rows against this policy. Configured with
/// `PROXY_MESH_PARTY_AUTHORS`: unset defaults to
/// [`PartyAuthorPolicy::TrustedOwnerDevices`]; `none` refuses every author;
/// anything else is a comma-separated allowlist of device labels or device-id
/// hex -- the same specs manifest `device:` targeting accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartyAuthorPolicy {
    /// Devices the operator vouched for (local or `trusted = 1` rows) that are
    /// not agent-root identities. Gossiped keys are never trusted, so a device
    /// nobody approved can never author here; agent identities can replicate
    /// but not schedule work onto this machine.
    TrustedOwnerDevices,
    /// Only devices matching one of these specs (label or device-id hex),
    /// resolved against the same local-or-trusted rows as `device:` targeting.
    /// A narrowing selector, never a grant: a named device still has to clear
    /// [`Self::evaluate`], so naming an agent root here does not
    /// let it schedule.
    Allowlist(Vec<String>),
    /// No author is accepted; nothing materializes on this device.
    None,
}

impl PartyAuthorPolicy {
    pub fn from_env() -> Self {
        let Ok(raw) = std::env::var("PROXY_MESH_PARTY_AUTHORS") else {
            return Self::TrustedOwnerDevices;
        };
        let raw = raw.trim();
        if raw.is_empty() {
            Self::TrustedOwnerDevices
        } else if raw.eq_ignore_ascii_case("none") {
            Self::None
        } else {
            Self::Allowlist(
                raw.split(',')
                    .map(str::trim)
                    .filter(|spec| !spec.is_empty())
                    .map(str::to_string)
                    .collect(),
            )
        }
    }

    /// Whether `author` (device-id hex) may plant schedulable parties here.
    /// Shared with [`super::widget_files`], which applies the same policy to
    /// replicated widget folders, and with [`crate::pages::replicate`],
    /// which materializes page bundles only from authors it admits.
    ///
    /// A variant only *selects* which authors it is willing to consider; it
    /// never grants authority. Eligibility is one shared predicate every
    /// branch passes through, so a new variant cannot quietly skip a rule the
    /// others enforce -- which is exactly how the allowlist branch came to let
    /// an agent-root identity schedule work here.
    pub fn allows(&self, db: &impl MeshDbHost, author: &str) -> Result<bool, SqliteError> {
        Ok(self.evaluate(db, author)? == AuthorVerdict::Allowed)
    }

    pub(super) fn evaluate(
        &self,
        db: &impl MeshDbHost,
        author: &str,
    ) -> Result<AuthorVerdict, SqliteError> {
        if matches!(self, Self::None) || db.device_is_retired(author)? {
            return Ok(AuthorVerdict::DeniedPolicy);
        }
        if db.agent_id_for_device(author)?.is_some() {
            tracing::warn!(
                author = %author.chars().take(8).collect::<String>(),
                "author_ineligible: agent_identity"
            );
            return Ok(AuthorVerdict::DeniedPolicy);
        }
        let row: Option<(bool, bool)> = db
            .sqlite_conn()
            .query_row(
                "SELECT is_local != 0, trusted != 0
                 FROM devices WHERE device_id = ?1",
                rusqlite::params![author],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|error| SqliteError::Other(format!("author lookup: {error}")))?;
        let Some((is_local, trusted)) = row else {
            return Ok(AuthorVerdict::DeniedUnvouched);
        };
        let vouched = is_local || trusted;
        if !vouched {
            return Ok(AuthorVerdict::DeniedUnvouched);
        }
        match self {
            Self::None => Ok(AuthorVerdict::DeniedPolicy),
            Self::TrustedOwnerDevices => Ok(AuthorVerdict::Allowed),
            Self::Allowlist(specs) => {
                for spec in specs {
                    if resolve_device(db, spec)?.as_deref() == Some(author) {
                        return Ok(AuthorVerdict::Allowed);
                    }
                }
                Ok(AuthorVerdict::DeniedPolicy)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::mesh_sync) enum AuthorVerdict {
    Allowed,
    DeniedPolicy,
    DeniedUnvouched,
}
