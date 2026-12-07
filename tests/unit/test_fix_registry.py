"""Registry discovery, allowlist and typed parameter validation."""
from __future__ import annotations

import importlib
import sys
import textwrap

import pytest

from pyspector.fix import registry
from pyspector.fix.operators.base import FixOperator
from pyspector.fix.registry import ParamError, Registry, RegistryError, UnknownOperator

OPERATOR_ID = "shell-free-argument-execution"


class _Op(FixOperator):
    families = ("command-injection",)

    def __init__(self, op_id, priority=100, schema=None, families=None):
        self.id = op_id
        self.priority = priority
        if schema is not None:
            self.param_schema = schema
        if families is not None:
            self.families = families

    def describe(self):
        return "fake"

    def match(self, ctx):
        return None

    def apply(self, match, params):  # pragma: no cover - never reached
        raise AssertionError


def test_default_registry_discovers_shell_free():
    assert OPERATOR_ID in registry.ids()
    op = registry.get(OPERATOR_ID)
    assert op.id == OPERATOR_ID and "command-injection" in op.families
    assert [o.id for o in registry.for_family("command-injection")][0] == OPERATOR_ID
    assert registry.for_family("no-such-family") == []


def test_unknown_operator_is_rejected():
    with pytest.raises(UnknownOperator, match="unknown fix operator"):
        registry.get("rm-rf-everything")
    with pytest.raises(UnknownOperator):
        registry.validate_params("nope", {})
    assert "nope" not in registry.default_registry()


def test_ids_is_a_copy_and_registry_is_immutable():
    ids = registry.ids()
    ids.append("evil")
    assert "evil" not in registry.ids()
    assert not hasattr(registry.default_registry(), "register")


def test_param_validation_rejects_unknown_wrong_type_and_code():
    assert registry.validate_params(OPERATOR_ID, {}) == {"reject_leading_dash": True, "preserve_os_system_status": True}
    with pytest.raises(ParamError, match="unknown parameter 'shell_cmd'"):
        registry.validate_params(OPERATOR_ID, {"shell_cmd": "id"})
    with pytest.raises(ParamError, match="boolean"):
        registry.validate_params(OPERATOR_ID, {"reject_leading_dash": 1})
    with pytest.raises(ParamError, match="object"):
        registry.validate_params(OPERATOR_ID, ["x"])  # type: ignore[arg-type]


def test_schema_dialect_types_ranges_enums_required_nested_arrays():
    schema = {
        "type": "object",
        "required": ["mode"],
        "additionalProperties": False,
        "properties": {
            "mode": {"type": "string", "enum": ["strict", "lax"]},
            "limit": {"type": "integer", "minimum": 1, "maximum": 10, "default": 3},
            "ratio": {"type": "number", "minimum": 0},
            "name": {"type": "string", "minLength": 2, "maxLength": 4},
            "hosts": {"type": "array", "items": {"type": "string"}, "maxItems": 2},
            "nested": {"type": "object", "additionalProperties": False,
                       "properties": {"flag": {"type": "boolean", "default": False}}},
        },
    }
    reg = Registry([_Op("typed-op", schema=schema)])
    ok = reg.validate_params("typed-op", {"mode": "lax", "hosts": ["a"], "nested": {}})
    assert ok == {"mode": "lax", "limit": 3, "hosts": ["a"], "nested": {"flag": False}}
    bad = [
        ({}, "missing required"),
        ({"mode": "wild"}, "one of"),
        ({"mode": "lax", "limit": 0}, ">="),
        ({"mode": "lax", "limit": 11}, "<="),
        ({"mode": "lax", "limit": True}, "integer"),
        ({"mode": "lax", "limit": 1.5}, "integer"),
        ({"mode": "lax", "ratio": -1}, ">="),
        ({"mode": "lax", "ratio": "x"}, "number"),
        ({"mode": "lax", "name": "a"}, "shorter"),
        ({"mode": "lax", "name": "abcde"}, "longer"),
        ({"mode": "lax", "hosts": "a"}, "array"),
        ({"mode": "lax", "hosts": [1]}, "string"),
        ({"mode": "lax", "hosts": ["a", "b", "c"]}, "more than"),
        ({"mode": "lax", "nested": {"x": 1}}, "unknown parameter"),
        ({"mode": "lax", "extra": 1}, "unknown parameter"),
    ]
    for params, fragment in bad:
        with pytest.raises(ParamError, match=fragment):
            reg.validate_params("typed-op", params)


def test_registry_rejects_bad_operators():
    with pytest.raises(RegistryError, match="not a FixOperator"):
        Registry([object()])  # type: ignore[list-item]
    with pytest.raises(RegistryError, match="invalid operator id"):
        Registry([_Op("Bad_Id")])
    with pytest.raises(RegistryError, match="duplicate operator id"):
        Registry([_Op("same"), _Op("same")])
    with pytest.raises(RegistryError, match="no families"):
        Registry([_Op("empty", families=())])


def test_order_is_priority_then_id():
    reg = Registry([_Op("zeta", 10), _Op("alpha", 50), _Op("beta", 10)])
    assert reg.ids() == ["beta", "zeta", "alpha"]
    assert [o.id for o in reg.for_family("command-injection")] == ["beta", "zeta", "alpha"]


def test_package_discovery_skips_private_and_base_and_requires_operator(tmp_path, monkeypatch):
    pkg = tmp_path / "fakeops"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "base.py").write_text("raise RuntimeError('base must not be imported as an operator')")
    (pkg / "_private.py").write_text("raise RuntimeError('private modules are skipped')")
    body = textwrap.dedent('''
        from pyspector.fix.operators.base import FixOperator

        class Op(FixOperator):
            id = "{id}"
            families = ("ssti",)
            def describe(self): return "x"
            def match(self, ctx): return None
            def apply(self, match, params): raise AssertionError

        OPERATOR = Op()
    ''')
    (pkg / "one.py").write_text(body.format(id="op-one"))
    (pkg / "two.py").write_text(body.format(id="op-two"))
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "fakeops", raising=False)
    reg = Registry.from_package("fakeops")
    assert reg.ids() == ["op-one", "op-two"]
    assert [o.id for o in reg.for_family("ssti")] == ["op-one", "op-two"]

    (pkg / "three.py").write_text("X = 1\n")
    importlib.invalidate_caches()        # the path finder caches directory listings by mtime (coarse on Linux)
    with pytest.raises(RegistryError, match="has no OPERATOR"):
        Registry.from_package("fakeops")
    sys.modules.pop("fakeops.three", None)
    (pkg / "three.py").unlink()
    (pkg / "four.py").write_text(body.format(id="op-one"))
    importlib.invalidate_caches()
    with pytest.raises(RegistryError, match="duplicate operator id"):
        Registry.from_package("fakeops")


def test_all_shipped_operators_are_well_formed():
    from pyspector.findings.model import CAUSAL_FAMILIES

    for op_id in registry.ids():
        op = registry.get(op_id)
        assert op.describe()
        assert op.families and set(op.families) <= set(CAUSAL_FAMILIES)
        assert op.param_schema.get("additionalProperties") is False   # recipes can never smuggle fields
        registry.validate_params(op_id, {})   # defaults are valid
