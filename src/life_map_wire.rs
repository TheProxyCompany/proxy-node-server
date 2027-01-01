use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{DeviceIdentity, ENVELOPE_VERSION, Hlc, OpBody, OpId, OrderKey, SignedOp, StoreId};

const STORE: &str = "lifemap-channel-slice-v1";
pub const MAX_WIRE_BYTES: usize = 1024 * 1024;
pub const MAX_NODES: usize = 1024;
pub const MAX_EDGES: usize = 4096;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub id: String,
    pub business_id: String,
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
}

pub fn valid_phase(kind: &str, phase: &str) -> bool {
    kind == "ACTION" && matches!(phase, "planned" | "doing" | "done" | "stopped")
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub from: String,
    pub to: String,
    pub relationship: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Slice {
    pub owner: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub withdrawn: bool,
    pub nodes: Vec<Item>,
    pub edges: Vec<Link>,
}

impl Slice {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.withdrawn && !(self.nodes.is_empty() && self.edges.is_empty()) {
            return Err("A withdrawn connection cannot share items");
        }
        if self.nodes.len() > MAX_NODES || self.edges.len() > MAX_EDGES {
            return Err("Too many selected items");
        }
        let mut ids = BTreeSet::new();
        let mut business_ids = BTreeSet::new();
        for item in &self.nodes {
            if item.id.len() != 64
                || !item
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                || !ids.insert(item.id.as_str())
                || item.business_id.is_empty()
                || item.business_id.len() > 512
                || item.business_id == "me"
                || (item.kind == "PERSON" && item.business_id != format!("person:{}", self.owner))
                || (item.kind != "PERSON" && item.business_id.starts_with("person:"))
                || item.business_id.chars().any(char::is_control)
                || !business_ids.insert(item.business_id.as_str())
            {
                return Err("Invalid shared item identity");
            }
            if !matches!(
                item.kind.as_str(),
                "GOAL" | "ACTION" | "ENTITY" | "CONCEPT" | "EVENT" | "CONDITION" | "PERSON"
            ) || item.name.is_empty()
                || item.name.len() > 512
                || item
                    .phase
                    .as_deref()
                    .is_some_and(|phase| !valid_phase(&item.kind, phase))
                || item.working_on.as_ref().is_some_and(|value| {
                    item.kind != "PERSON"
                        || value.is_empty()
                        || value.len() > 512
                        || value.chars().any(char::is_control)
                })
                || (item.kind == "PERSON" && item.name != self.owner)
            {
                return Err("Invalid shared item");
            }
        }
        for link in &self.edges {
            if !ids.contains(link.from.as_str())
                || !ids.contains(link.to.as_str())
                || !matches!(
                    link.relationship.as_str(),
                    "HAS" | "FOR" | "IMPACTS" | "NEEDS" | "ABOUT"
                )
            {
                return Err("Invalid shared relationship");
            }
        }
        Ok(())
    }

    fn payload(&self, grant: OpId, recipient: &str) -> Result<Vec<u8>, &'static str> {
        self.validate()?;
        if self.owner == recipient {
            return Err("The slice does not belong to this connection");
        }
        let frame = Frame {
            grant: grant.to_hex(),
            recipient: recipient.into(),
            slice: self,
        };
        let bytes = serde_json::to_vec(&frame).map_err(|_| "Invalid slice")?;
        if SignedOp::max_encoded_size(STORE, &bytes).map_err(|_| "Invalid slice")? > MAX_WIRE_BYTES
        {
            return Err("Slice is too large");
        }
        Ok(bytes)
    }

    pub fn validate_for(&self, grant: OpId, recipient: &str) -> Result<(), &'static str> {
        self.payload(grant, recipient).map(drop)
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Frame<Contents = Slice> {
    grant: String,
    recipient: String,
    slice: Contents,
}

pub struct ChannelBinding<'grant> {
    pub grant: OpId,
    pub owner: &'grant str,
    pub recipient: &'grant str,
    pub owner_key: &'grant [u8],
}

impl ChannelBinding<'_> {
    fn check(&self, frame: &Frame) -> Result<(), &'static str> {
        if frame.grant != self.grant.to_hex()
            || frame.recipient != self.recipient
            || frame.slice.owner != self.owner
            || self.owner == self.recipient
        {
            return Err("The slice does not belong to this connection");
        }
        frame.slice.validate()
    }

    pub fn seal(
        &self,
        slice: Slice,
        identity: &DeviceIdentity,
        hlc: Hlc,
    ) -> Result<SignedOp, &'static str> {
        if identity.public_key_sec1().as_slice() != self.owner_key {
            return Err("Not the connection's signing key");
        }
        if slice.owner != self.owner {
            return Err("The slice does not belong to this connection");
        }
        let payload = slice.payload(self.grant, self.recipient)?;
        SignedOp::seal(
            OpBody {
                v: ENVELOPE_VERSION,
                hlc,
                device: identity.device_id(),
                store: StoreId::new(STORE).map_err(|_| "Invalid store")?,
                payload,
            },
            identity,
        )
        .map_err(|_| "Could not sign slice")
    }

    pub fn verify(
        &self,
        bytes: &[u8],
        previous: Option<OrderKey>,
    ) -> Result<(OrderKey, Slice), &'static str> {
        if bytes.len() > MAX_WIRE_BYTES {
            return Err("Slice is too large");
        }
        let op = SignedOp::from_bytes(bytes).map_err(|_| "Invalid signed slice")?;
        if op.body.store.as_str() != STORE || previous.is_some_and(|key| key >= op.order_key()) {
            return Err("Not a new channel slice");
        }
        op.verify_with_sec1(self.owner_key)
            .map_err(|_| "Unverified slice")?;
        if op.to_bytes().map_err(|_| "Invalid slice")? != bytes {
            return Err("Noncanonical envelope");
        }
        let frame: Frame =
            serde_json::from_slice(&op.body.payload).map_err(|_| "Invalid slice fields")?;
        self.check(&frame)?;
        if serde_json::to_vec(&frame).map_err(|_| "Invalid slice fields")? != op.body.payload {
            return Err("Noncanonical slice");
        }
        Ok((op.order_key(), frame.slice))
    }
}
