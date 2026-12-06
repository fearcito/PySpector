//! Post-detection enrichment of AST and regex-pattern findings with `semantic_json`.
//!
//! Taint findings are enriched at the point they are reported (they need the engine's state).
//! Everything else - AST-rule matches and line-based pattern matches - is described here, after
//! deduplication, so only surviving issues pay for it. The payload names the enclosing function,
//! the matched call (when the finding is about a call), the framework/route context of the enclosing
//! handler and, when the taint probe found one, the tainted argument with its trace.
//!
//! This never adds, removes or modifies issues other than setting `semantic_json`.

use super::ast_analysis::check_node_match;
use super::sem::index::SemIndex;
use super::sem::payload::{pick_call, static_payload, ProbeHit};
use crate::ast_parser::AstNode;
use crate::issues::Issue;
use crate::rules::RuleSet;
use rayon::prelude::*;
use std::collections::HashMap;

/// True when the payload was produced by the taint engine.
pub fn is_taint_payload(json: &Option<String>) -> bool {
    json.as_deref().map_or(false, |j| j.contains("\"kind\":\"taint\""))
}

/// Probe results keyed by (file, line, column) of a call: the argument of that call that carries taint.
pub type ProbeMap = HashMap<(String, u32, u32), ProbeHit>;

/// Nodes starting on `line` that satisfy an AST-rule match pattern, outermost first.
fn ast_matches_on_line<'a>(root: &'a AstNode, line: i64, pattern: &str, out: &mut Vec<&'a AstNode>) {
    let covers = root.lineno < 0 || root.end_lineno < 0 || (root.lineno as i64 <= line && line <= root.end_lineno as i64);
    if !covers {
        return;
    }
    if root.lineno as i64 == line && check_node_match(root, pattern) {
        out.push(root);
    }
    for list in root.children.values() {
        for c in list {
            ast_matches_on_line(c, line, pattern, out);
        }
    }
}

pub fn enrich_issues(sem: &SemIndex<'_>, ruleset: &RuleSet, issues: &mut [Issue], probes: &ProbeMap) {
    let rules: HashMap<&str, &crate::rules::Rule> = ruleset.rules.iter().map(|r| (r.id.as_str(), r)).collect();
    issues.par_iter_mut().for_each(|issue| {
        if issue.semantic_json.is_some() {
            return;
        }
        let rule = rules.get(issue.rule_id.as_str());
        let kind = if rule.map_or(false, |r| r.ast_match.is_some()) { "ast" } else { "pattern" };
        let (file_idx, file) = match sem.index_for_path(&issue.file_path) {
            Some(x) => x,
            None => {
                issue.semantic_json = Some(super::sem::payload::minimal_payload(kind));
                return;
            }
        };
        let line = issue.line_number as u32;
        let is_ast = rule.map_or(false, |r| r.ast_match.is_some());
        let json = if is_ast {
            let pattern = rule.and_then(|r| r.ast_match.as_deref()).unwrap_or("");
            let mut found: Vec<&AstNode> = Vec::new();
            if let Some(root) = &file.file.ast {
                ast_matches_on_line(root, line as i64, pattern, &mut found);
            }
            super::sem::astutil::sort_by_position(&mut found);
            let target = found.first().copied();
            let probe = target.and_then(|t| probes.get(&(issue.file_path.clone(), t.lineno.max(0) as u32, t.col_offset.max(0) as u32)));
            static_payload(sem, file_idx, line, "ast", target, probe)
        } else {
            let regex = rule.and_then(|r| r.pattern.as_ref());
            let target = pick_call(file, line, &|_, text| regex.map_or(false, |re| re.is_match(text)));
            let probe = target.and_then(|t| probes.get(&(issue.file_path.clone(), t.lineno.max(0) as u32, t.col_offset.max(0) as u32)));
            static_payload(sem, file_idx, line, "pattern", target, probe)
        };
        issue.semantic_json = Some(json);
    });
}
