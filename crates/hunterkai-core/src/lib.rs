//! Shared types for the HunterKai engine.
//!
//! Every engine crate depends on this one, and the TypeScript orchestrator reads the same
//! shapes as JSON. Changing a serialized shape is a schema change: bump [`SCHEMA_VERSION`].

pub mod atoms;
pub mod class;
pub mod config;
pub mod decisions;
pub mod derivation;
pub mod hash;
pub mod inventory;
pub mod lang;
pub mod ledger;
pub mod occurrence;
pub mod project;
pub mod record;
pub mod span;
pub mod tier;

pub use class::{ClassMask, Severity, VulnClass};
pub use derivation::Derivation;
pub use lang::{FileKind, Lang, LangFamily, LanguageBand, PlannedLang};
pub use span::{ByteRange, CompactSpan, Span};
pub use tier::{
    AtomOrigin, AttemptOutcome, BlockingCause, ClaimType, Disposition, EdgeTier, PathCondition,
    Tier,
};

/// Version of the record, ledger and RPC schema written by this engine.
pub const SCHEMA_VERSION: &str = "0.1";

/// Engine version, from Cargo.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The only precision wording a scan may print without a signed certificate.
pub const UNMEASURED: &str = "unmeasured";
