use pyo3::prelude::*;
use serde::Deserialize;
use sha1::{Sha1, Digest};

#[pyclass]
#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Hash)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[pyclass]
#[derive(Debug, Clone)]
pub struct Issue {
    #[pyo3(get)]
    pub rule_id: String,
    #[pyo3(get)]
    pub description: String,
    #[pyo3(get)]
    pub file_path: String,
    #[pyo3(get)]
    pub line_number: usize,
    #[pyo3(get)]
    pub code: String,
    #[pyo3(get)]
    pub severity: Severity,
    #[pyo3(get)]
    pub confidence: String,
    #[pyo3(get)]
    pub remediation: String,
    /// CWE identifier inherited from the rule (e.g. "CWE-502"). Used for
    /// cross-rule dedup and downstream SARIF/JSON output.
    #[pyo3(get)]
    pub cwe: Option<String>,
    /// Machine-readable description of the finding ("rust-semantic-v1" JSON object: enclosing
    /// function, source, sink, interprocedural trace, framework/route/auth, request inputs, flow
    /// shape). Read-only; `None` for issues the core could not enrich (e.g. issues constructed from
    /// Python). Never part of the fingerprint, so enrichment cannot change the issue set.
    #[pyo3(get)]
    pub semantic_json: Option<String>,
    /// Quality of the taint explanation behind `semantic_json` (lower is better; `u32::MAX` when
    /// there is none). Only used to choose between duplicate emissions of one finding. Not exposed.
    pub(crate) semantic_rank: u32,
    /// The taint engine reported this finding only because of the request-object model
    /// (`sem::requests`): the rules alone would not have produced it. Such a finding never displaces
    /// (or merges away) a finding the rules produced at the same location. Not exposed.
    pub(crate) additive: bool,
}

impl Issue {
    /// Rust-side constructor (unchanged signature; every call site in the core uses it). The
    /// semantic payload is attached afterwards with [`Issue::with_semantic`].
    pub fn new(
        rule_id: String,
        description: String,
        file_path: String,
        line_number: usize,
        code: String,
        severity: Severity,
        confidence: String,
        remediation: String,
        cwe: Option<String>,
    ) -> Self {
        Self {
            rule_id,
            description,
            file_path,
            line_number,
            code: code.trim().to_string(),
            severity,
            confidence,
            remediation,
            cwe,
            semantic_json: None,
            semantic_rank: u32::MAX,
            additive: false,
        }
    }

    /// Builder-style attachment of the semantic payload.
    pub fn with_semantic(mut self, semantic_json: Option<String>) -> Self {
        self.semantic_json = semantic_json;
        self
    }

    /// Mark the finding as additive (see `additive`).
    pub fn with_additive(mut self, additive: bool) -> Self {
        self.additive = additive;
        self
    }

    /// Attach a payload together with its explanation quality (see `semantic_rank`).
    pub fn with_semantic_ranked(mut self, semantic_json: Option<String>, rank: u32) -> Self {
        self.semantic_json = semantic_json;
        self.semantic_rank = rank;
        self
    }
}

// This new block exposes methods to Python
#[pymethods]
impl Issue {
    /// Python constructor. The positional signature is unchanged; `semantic_json` is a trailing
    /// optional keyword.
    #[new]
    #[pyo3(signature = (rule_id, description, file_path, line_number, code, severity, confidence, remediation, cwe=None, semantic_json=None))]
    #[allow(clippy::too_many_arguments)]
    fn py_new(
        rule_id: String,
        description: String,
        file_path: String,
        line_number: usize,
        code: String,
        severity: Severity,
        confidence: String,
        remediation: String,
        cwe: Option<String>,
        semantic_json: Option<String>,
    ) -> Self {
        Issue::new(
            rule_id, description, file_path, line_number, code, severity, confidence, remediation, cwe,
        )
        .with_semantic(semantic_json)
    }

    /// Creates a unique, stable fingerprint for an issue.
    pub fn get_fingerprint(&self) -> String {
        let unique_string = format!(
            "{}|{}|{}|{}",
            self.rule_id, self.file_path, self.line_number, self.code.trim()
        );

        let mut hasher = Sha1::new();
        hasher.update(unique_string.as_bytes());
        let result = hasher.finalize();
        
        format!("{:x}", result)
    }
}