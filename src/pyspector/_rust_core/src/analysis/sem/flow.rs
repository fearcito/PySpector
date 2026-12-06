//! Flow-shape classification: how a tainted value is embedded into the expression that reaches a
//! sink (`direct`, `concat`, `f-string`, `format-call`, `percent-format`, `join`, `wrapper-call`,
//! `container-element`, `attribute`, `subscript`). Used to pick exploit placement and fix operators.

use super::astutil::{access_base, child, children, fstr};
use super::trace::Shape;
use crate::ast_parser::AstNode;

/// Builtins that return their argument's text unchanged for our purposes (`str(x)`).
const TRANSPARENT_CALLS: [&str; 7] = ["str", "bytes", "repr", "ascii", "bytearray", "unicode", "format"];

/// Classify `node`. `tainted(name)` tells whether a bare identifier currently carries attacker
/// data (used to tell `obj.attr` of a tainted object from an untainted attribute).
pub fn shape_of(node: &AstNode, tainted: &dyn Fn(&str) -> bool) -> Shape {
    match node.node_type.as_str() {
        "Name" => Shape::Direct,
        "Attribute" => match access_base(node) {
            Some(b) if tainted(b) => Shape::Attribute,
            _ => Shape::Direct,
        },
        "Subscript" => Shape::Subscript,
        "BinOp" => match child(node, "op").map(|o| o.node_type.as_str()) {
            Some("Add") => Shape::Concat,
            Some("Mod") => Shape::PercentFormat,
            _ => Shape::Unknown,
        },
        "JoinedStr" => Shape::FString,
        "Call" => {
            let func = match child(node, "func") {
                Some(f) => f,
                None => return Shape::Unknown,
            };
            if func.node_type == "Attribute" {
                match fstr(func, "attr") {
                    Some("format") | Some("format_map") => return Shape::FormatCall,
                    Some("join") => return Shape::Join,
                    _ => {}
                }
                // `tainted.strip()` / `tainted.lower()`: a method of the tainted value itself
                if let Some(base) = child(func, "value") {
                    if base.node_type == "Name" && access_base(base).map_or(false, |b| tainted(b)) {
                        return Shape::Direct;
                    }
                }
            }
            if func.node_type == "Name" {
                if let Some(n) = fstr(func, "id") {
                    if TRANSPARENT_CALLS.contains(&n) {
                        if let Some(a) = children(node, "args").first() {
                            return shape_of(a, tainted);
                        }
                    }
                }
            }
            Shape::WrapperCall
        }
        "List" | "Tuple" | "Set" | "Dict" => Shape::Container,
        "Await" | "Starred" => child(node, "value").map(|v| shape_of(v, tainted)).unwrap_or(Shape::Unknown),
        _ => Shape::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn n(ty: &str, fields: Vec<(&str, &str)>, kids: Vec<(&str, Vec<AstNode>)>) -> AstNode {
        AstNode {
            node_type: ty.into(),
            lineno: 1,
            col_offset: 0,
            end_lineno: 1,
            end_col_offset: 1,
            children: kids.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
            fields: fields.into_iter().map(|(k, v)| (k.to_string(), Some(serde_json::Value::String(v.into())))).collect::<HashMap<_, _>>(),
        }
    }

    #[test]
    fn classifies_common_shapes() {
        let name = n("Name", vec![("id", "x")], vec![]);
        assert_eq!(shape_of(&name, &|_| true), Shape::Direct);
        let add = n("BinOp", vec![], vec![("op", vec![n("Add", vec![], vec![])]), ("left", vec![name.clone()])]);
        assert_eq!(shape_of(&add, &|_| true), Shape::Concat);
        let modulo = n("BinOp", vec![], vec![("op", vec![n("Mod", vec![], vec![])])]);
        assert_eq!(shape_of(&modulo, &|_| true), Shape::PercentFormat);
        assert_eq!(shape_of(&n("JoinedStr", vec![], vec![]), &|_| true), Shape::FString);
        let attr = n("Attribute", vec![("attr", "url")], vec![("value", vec![name.clone()])]);
        assert_eq!(shape_of(&attr, &|b| b == "x"), Shape::Attribute);
        assert_eq!(shape_of(&attr, &|_| false), Shape::Direct);
        let fmt = n("Call", vec![], vec![("func", vec![n("Attribute", vec![("attr", "format")], vec![("value", vec![name.clone()])])])]);
        assert_eq!(shape_of(&fmt, &|_| true), Shape::FormatCall);
        let wrapped = n("Call", vec![], vec![("func", vec![n("Name", vec![("id", "str")], vec![])]), ("args", vec![add])]);
        assert_eq!(shape_of(&wrapped, &|_| true), Shape::Concat);
        let user = n("Call", vec![], vec![("func", vec![n("Name", vec![("id", "clean")], vec![])])]);
        assert_eq!(shape_of(&user, &|_| true), Shape::WrapperCall);
        let strip = n("Call", vec![], vec![("func", vec![n("Attribute", vec![("attr", "strip")], vec![("value", vec![name.clone()])])])]);
        assert_eq!(shape_of(&strip, &|b| b == "x"), Shape::Direct);
        assert_eq!(shape_of(&strip, &|_| false), Shape::WrapperCall);
    }
}
