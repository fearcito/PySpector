//! Source spans and text extraction.
//!
//! Python's `ast` reports `lineno` (1-based) and `col_offset` (UTF-8 *byte* offset within the
//! line); the Python front end now also sends `end_lineno` / `end_col_offset`. This module turns
//! those into byte ranges of the file content so that findings can carry the exact source text of
//! a call, an argument or a decorator.
//!
//! Invariants: slicing never panics (every offset is bounds- and char-boundary-checked) and a node
//! without end information degrades to "the rest of its first line" rather than failing.

use crate::ast_parser::AstNode;

/// Longest expression text copied into a payload (in bytes, cut at a char boundary).
pub const MAX_TEXT: usize = 400;

/// 1-based line/0-based byte column span, as in Python's `ast`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub line: u32,
    pub col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

impl Span {
    /// Span of a node; an unknown end collapses to the start (callers then fall back to line text).
    pub fn of(node: &AstNode) -> Span {
        let line = node.lineno.max(0) as u32;
        let col = node.col_offset.max(0) as u32;
        if node.end_lineno >= 0 && node.end_col_offset >= 0 {
            Span { line, col, end_line: node.end_lineno as u32, end_col: node.end_col_offset as u32 }
        } else {
            Span { line, col, end_line: line, end_col: col }
        }
    }

    pub fn has_end(node: &AstNode) -> bool {
        node.end_lineno >= 0 && node.end_col_offset >= 0
    }
}

/// Byte offsets of the start of every line of a file.
#[derive(Debug, Clone)]
pub struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    pub fn new(content: &str) -> Self {
        let mut starts = Vec::with_capacity(content.len() / 32 + 2);
        starts.push(0);
        for (i, b) in content.bytes().enumerate() {
            if b == b'\n' {
                starts.push(i + 1);
            }
        }
        LineIndex { starts }
    }

    fn offset(&self, line: u32, col: u32) -> Option<usize> {
        if line == 0 {
            return None;
        }
        self.starts.get(line as usize - 1).map(|s| s + col as usize)
    }

    /// Text of a line without its terminator ("" past the end of the file).
    pub fn line_text<'a>(&self, content: &'a str, line: u32) -> &'a str {
        if line == 0 {
            return "";
        }
        let start = match self.starts.get(line as usize - 1) {
            Some(s) => *s,
            None => return "",
        };
        let end = self.starts.get(line as usize).copied().unwrap_or(content.len());
        content.get(start..end).unwrap_or("").trim_end_matches(&['\n', '\r'][..])
    }

    /// Exact source text between two (line, col) positions, if they are valid.
    pub fn slice<'a>(&self, content: &'a str, span: Span) -> Option<&'a str> {
        let start = self.offset(span.line, span.col)?;
        let end = self.offset(span.end_line, span.end_col)?;
        if start > end || end > content.len() {
            return None;
        }
        content.get(start..end)
    }

    /// Source text of a node (falls back to the remainder of its first line without end info).
    pub fn node_text<'a>(&self, content: &'a str, node: &AstNode) -> &'a str {
        let span = Span::of(node);
        if Span::has_end(node) {
            if let Some(t) = self.slice(content, span) {
                return t;
            }
        }
        let line = self.line_text(content, span.line);
        line.get(span.col as usize..).unwrap_or(line)
    }
}

/// Copy `text`, cutting it at `MAX_TEXT` bytes on a char boundary.
pub fn bounded(text: &str) -> String {
    if text.len() <= MAX_TEXT {
        return text.to_string();
    }
    let mut cut = MAX_TEXT;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text[..cut].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slices_by_byte_offsets_and_survives_garbage() {
        let src = "x = 1\nyy = f(\"é\", 2)\n";
        let li = LineIndex::new(src);
        // `f("é", 2)` starts at col 5 of line 2 and ends at col 15 (é is two bytes).
        let t = li.slice(src, Span { line: 2, col: 5, end_line: 2, end_col: 15 });
        assert_eq!(t, Some("f(\"é\", 2)"));
        assert_eq!(li.slice(src, Span { line: 9, col: 0, end_line: 9, end_col: 1 }), None);
        // Cutting inside the two-byte char must not panic.
        assert_eq!(li.slice(src, Span { line: 2, col: 5, end_line: 2, end_col: 9 }), None);
        assert_eq!(li.line_text(src, 2), "yy = f(\"é\", 2)");
        assert_eq!(li.line_text(src, 99), "");
    }

    #[test]
    fn bounded_cuts_on_char_boundary() {
        let s = "é".repeat(500);
        assert!(bounded(&s).len() <= MAX_TEXT);
        assert!(bounded(&s).chars().all(|c| c == 'é'));
    }
}
