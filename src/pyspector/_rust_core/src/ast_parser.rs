use serde::Deserialize;
use std::collections::HashMap;

/// Value used when the AST JSON carries no end position (AST caches written before spans were added
/// are rejected by `ast_cache.CACHE_VERSION`, but hand-written JSON in tests may still omit them).
fn missing_position() -> isize {
    -1
}

#[derive(Debug, Deserialize, Clone)]
pub struct AstNode {
    pub node_type: String,
    pub lineno: isize,
    pub col_offset: isize,
    /// 1-based line of the last character of the node (`ast` `end_lineno`), `-1` when unknown.
    #[serde(default = "missing_position")]
    pub end_lineno: isize,
    /// UTF-8 byte offset of the end of the node within `end_lineno` (`ast` `end_col_offset`),
    /// `-1` when unknown.
    #[serde(default = "missing_position")]
    pub end_col_offset: isize,
    #[serde(default)]
    pub children: HashMap<String, Vec<AstNode>>,
    #[serde(default)]
    pub fields: HashMap<String, Option<serde_json::Value>>,
}

#[derive(Debug)]
pub struct PythonFile {
    pub file_path: String,
    pub content: String,
    pub ast: Option<AstNode>,
}

impl PythonFile {
    pub fn new(file_path: String, content: String, ast_json: String) -> Self {
        let ast: Option<AstNode> = serde_json::from_str(&ast_json).ok();
        Self {
            file_path,
            content,
            ast,
        }
    }
}
