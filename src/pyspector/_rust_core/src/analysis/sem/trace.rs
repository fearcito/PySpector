//! Taint provenance: the source -> assign -> call-arg -> param -> return -> sink chain.
//!
//! The taint engine's `TaintState` (`HashMap<String, HashSet<TaintOrigin>>`) decides *whether* a
//! finding exists; its `Eq`/`Hash` semantics drive the fixpoint and must not change. Provenance is
//! therefore kept in a **side map keyed like the state** (`ProvMap`: variable name -> `Chain`) that
//! the fixpoint never compares: an improved chain does not re-queue a block, and a missing chain
//! never suppresses a finding.
//!
//! A `Chain` is an immutable, `Arc`-shared linked list (appending is O(1), prefixes are shared
//! between variables). Invariants:
//!   * length is bounded (`MAX_STEPS`); beyond the bound a chain is returned unchanged,
//!   * consecutive duplicate steps are collapsed,
//!   * when two chains compete for the same slot the **shortest** wins; ties are broken by a
//!     content hash (never by map/thread order), so the result is deterministic.

use super::spans::Span;
use std::collections::HashMap;
use std::sync::Arc;

pub const MAX_STEPS: usize = 48;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[allow(dead_code)] // `Sink` is part of the closed vocabulary; the sink step is rendered by `payload`
pub enum StepKind {
    Source,
    Assign,
    CallArg,
    Param,
    Return,
    Field,
    Sink,
}

impl StepKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StepKind::Source => "source",
            StepKind::Assign => "assign",
            StepKind::CallArg => "call-arg",
            StepKind::Param => "param",
            StepKind::Return => "return",
            StepKind::Field => "field",
            StepKind::Sink => "sink",
        }
    }
}

/// How a tainted value is embedded into the next expression (ARCHITECTURE FLOW_SHAPES).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Shape {
    Unknown,
    Direct,
    Concat,
    FString,
    FormatCall,
    PercentFormat,
    Join,
    WrapperCall,
    Container,
    Attribute,
    Subscript,
}

impl Shape {
    pub fn as_str(self) -> &'static str {
        match self {
            Shape::Unknown => "unknown",
            Shape::Direct => "direct",
            Shape::Concat => "concat",
            Shape::FString => "f-string",
            Shape::FormatCall => "format-call",
            Shape::PercentFormat => "percent-format",
            Shape::Join => "join",
            Shape::WrapperCall => "wrapper-call",
            Shape::Container => "container-element",
            Shape::Attribute => "attribute",
            Shape::Subscript => "subscript",
        }
    }
}

/// Classification of a `Source` step. `kind == None` means "the value is a handler parameter whose
/// location (path/query/body/...) is decided from the route context when the payload is rendered".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SrcTag {
    pub kind: Option<&'static str>,
    /// Parameter / key / header name when known (`host` in `request.args.get("host")`).
    pub name: Option<Arc<str>>,
}

#[derive(Clone, Debug)]
pub struct Step {
    pub kind: StepKind,
    /// Index into `SemIndex::files`.
    pub file: u32,
    /// Address of the enclosing `FunctionDef` node (0 for module level / unknown).
    pub func: usize,
    pub span: Span,
    pub note: Arc<str>,
    pub shape: Shape,
    /// True on the root step of a request-object parameter (`request`): reading something from it
    /// later produces the real `Source` step.
    pub req_obj: bool,
    pub src: Option<SrcTag>,
    /// Variable bound by an `assign` step (`host` in `host = request.args.get("host")`).
    pub var: Option<Arc<str>>,
    /// Root step of a source the engine only knows through the request-object model (`sem::requests`):
    /// a chain rooted here never wins against a chain rooted at a rule-defined source, so findings
    /// that were already explained keep their payload.
    pub weak: bool,
}

impl Step {
    pub fn new(kind: StepKind, file: u32, func: usize, span: Span, note: &str) -> Step {
        Step { kind, file, func, span, note: Arc::from(note), shape: Shape::Unknown, req_obj: false, src: None, var: None, weak: false }
    }

    fn same_site(&self, other: &Step) -> bool {
        self.kind == other.kind && self.file == other.file && self.func == other.func && self.span == other.span
    }

    fn mix(&self, h: u64) -> u64 {
        let mut h = h;
        // NOTE: `func` is a node address and must never feed the hash: addresses differ from run to
        // run, which would make tie-breaking between equally short chains non-deterministic. A span
        // inside a file identifies its function anyway.
        for v in [
            self.kind as u64,
            self.file as u64,
            self.span.line as u64,
            self.span.col as u64,
            self.span.end_line as u64,
            self.span.end_col as u64,
        ] {
            h ^= v.wrapping_add(0x9e37_79b9_7f4a_7c15);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }
}

#[derive(Debug)]
struct Node {
    step: Step,
    prev: Option<Chain>,
    len: u32,
    hash: u64,
    /// Inherited from the root step (see `Step::weak`).
    weak: bool,
}

#[derive(Clone, Debug)]
pub struct Chain(Arc<Node>);

impl Chain {
    pub fn new(step: Step) -> Chain {
        let hash = step.mix(0xcbf2_9ce4_8422_2325);
        let weak = step.weak;
        Chain(Arc::new(Node { step, prev: None, len: 1, hash, weak }))
    }

    /// Append a step (no-op for a duplicate of the last step or beyond `MAX_STEPS`).
    pub fn push(&self, step: Step) -> Chain {
        if self.0.step.same_site(&step) || self.0.len as usize >= MAX_STEPS {
            return self.clone();
        }
        let hash = step.mix(self.0.hash);
        Chain(Arc::new(Node { step, prev: Some(self.clone()), len: self.0.len + 1, hash, weak: self.0.weak }))
    }

    pub fn len(&self) -> usize {
        self.0.len as usize
    }

    /// Rooted at a source known only through the request-object model (see `Step::weak`).
    pub fn is_weak(&self) -> bool {
        self.0.weak
    }

    pub fn root(&self) -> &Step {
        let mut cur = &self.0;
        while let Some(p) = &cur.prev {
            cur = &p.0;
        }
        &cur.step
    }

    /// Steps from the root (source side) to the last step.
    pub fn steps(&self) -> Vec<&Step> {
        let mut out: Vec<&Step> = Vec::with_capacity(self.len());
        let mut cur = Some(&self.0);
        while let Some(n) = cur {
            out.push(&n.step);
            cur = n.prev.as_ref().map(|c| &c.0);
        }
        out.reverse();
        out
    }

    /// Total order used for "shortest chain wins": rule-defined roots before request-model roots,
    /// then length, then content hash.
    fn rank(&self) -> (bool, u32, u64) {
        (self.0.weak, self.0.len, self.0.hash)
    }

    pub fn is_better_than(&self, other: &Chain) -> bool {
        self.rank() < other.rank()
    }
}

/// Variable name -> chain explaining how it became tainted.
pub type ProvMap = HashMap<String, Chain>;

/// Keep the better of the chains already stored for `key` and `chain`.
pub fn offer(map: &mut ProvMap, key: &str, chain: Chain) {
    match map.get(key) {
        Some(existing) if !chain.is_better_than(existing) => {}
        _ => {
            map.insert(key.to_string(), chain);
        }
    }
}

/// Merge `src` into `dst`, keeping the shortest chain per variable.
pub fn merge_into(dst: &mut ProvMap, src: &ProvMap) {
    for (k, c) in src {
        match dst.get(k) {
            Some(existing) if !c.is_better_than(existing) => {}
            _ => {
                dst.insert(k.clone(), c.clone());
            }
        }
    }
}

/// Keep the better of two optional chains.
pub fn best_of(a: Option<Chain>, b: Option<Chain>) -> Option<Chain> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if y.is_better_than(&x) { y } else { x }),
        (x, None) => x,
        (None, y) => y,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(kind: StepKind, line: u32) -> Step {
        Step::new(kind, 0, 0, Span { line, col: 0, end_line: line, end_col: 1 }, "")
    }

    #[test]
    fn shortest_chain_wins_and_ties_are_deterministic() {
        let a = Chain::new(step(StepKind::Source, 1)).push(step(StepKind::Assign, 2));
        let b = Chain::new(step(StepKind::Source, 1)).push(step(StepKind::Assign, 2)).push(step(StepKind::Assign, 3));
        assert!(a.is_better_than(&b) && !b.is_better_than(&a));
        let c = Chain::new(step(StepKind::Source, 5)).push(step(StepKind::Assign, 6));
        // equal length: exactly one of the two is "better" and the answer does not depend on order
        assert_ne!(a.is_better_than(&c), c.is_better_than(&a));
        let mut m1 = ProvMap::new();
        offer(&mut m1, "x", a.clone());
        offer(&mut m1, "x", c.clone());
        let mut m2 = ProvMap::new();
        offer(&mut m2, "x", c);
        offer(&mut m2, "x", a);
        assert_eq!(m1["x"].root().span.line, m2["x"].root().span.line);
    }

    #[test]
    fn request_model_roots_never_beat_rule_defined_roots() {
        let rule = Chain::new(step(StepKind::Source, 1)).push(step(StepKind::Assign, 2)).push(step(StepKind::Assign, 3));
        let mut weak_root = step(StepKind::Source, 7);
        weak_root.weak = true;
        // the weak chain is shorter, yet the rule-rooted one wins; weakness survives push()
        let weak = Chain::new(weak_root);
        assert!(rule.is_better_than(&weak) && !weak.is_better_than(&rule));
        let pushed = weak.push(step(StepKind::Assign, 8));
        assert!(rule.is_better_than(&pushed));
        let mut slot = ProvMap::new();
        offer(&mut slot, "x", weak);
        offer(&mut slot, "x", rule.clone());
        assert_eq!(slot["x"].root().span.line, 1);
    }

    #[test]
    fn push_dedups_and_bounds_length() {
        let c = Chain::new(step(StepKind::Source, 1));
        assert_eq!(c.push(step(StepKind::Source, 1)).len(), 1);
        let mut long = c;
        for i in 0..200 {
            long = long.push(step(StepKind::Assign, 10 + i));
        }
        assert_eq!(long.len(), MAX_STEPS);
        assert_eq!(long.steps().first().unwrap().span.line, 1);
    }
}
