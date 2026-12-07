//! Herdr headless PTY + agent screen-detection + session-resume engine,
//! embedded natively inside Grand Central's unified `agents::host`.
pub mod agent_resume;
pub mod detect;
pub mod pty;
pub mod screen;
pub mod session;
