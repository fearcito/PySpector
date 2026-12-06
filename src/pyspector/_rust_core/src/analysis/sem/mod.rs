//! Semantic layer: everything that *describes* a finding without influencing detection.
//!
//! * `spans`      - byte-accurate source text from AST positions
//! * `astutil`    - small deterministic AST helpers
//! * `index`      - lazy per-file function/class index (qualnames) and the project `SemIndex`
//! * `trace`      - taint provenance chains (side map beside the taint state)
//! * `sources`    - classification of taint sources into `SOURCE_KINDS`
//! * `flow`       - flow-shape classification
//! * `frameworks` - static framework/route/auth/request-input inference
//! * `payload`    - rendering of `Issue.semantic_json`

pub mod astutil;
pub mod flow;
pub mod frameworks;
pub mod index;
pub mod payload;
pub mod sources;
pub mod spans;
pub mod trace;

pub use index::SemIndex;
