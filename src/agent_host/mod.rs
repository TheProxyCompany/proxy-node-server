//! Cross-platform `AgentHost` durable process supervisor, HTTP attachment router,
//! and P-256 signed `/peer/agents` wire protocol.

pub mod http;
pub mod peer_wire;
pub mod supervisor;

pub use supervisor::{
    AgentHost, AgentInput, AgentSpec, ComponentReadiness, EventSubscription, ForcedCancelReport,
    HostError, HostEvent, InstanceDescriptor, RuntimeReadiness, SupervisorHooks,
};
