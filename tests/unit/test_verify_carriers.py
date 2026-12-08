"""Inputs that can never carry a payload (framework-typed scalars, one-segment path parameters for payloads that
need '/'): the engine skips such findings before spending any attempt.  Seen in run 4: every attempt answered
422 (a ``bool`` query parameter) or 404 (an encoded '/' in a ``{x}`` segment) and none reached the sink."""
from __future__ import annotations

from types import SimpleNamespace

from pyspector.findings.model import InputSpec
from pyspector.verify.adapters.base import RouteSpec
from pyspector.verify.carriers import carrier_refusal, scalar_type


def descriptor(family, *inputs):
    return SimpleNamespace(family=family, required_inputs=list(inputs))


def test_scalar_types_are_recognised_through_typing_wrappers():
    for hint in ("bool", "int", "Optional[int]", "int | None", "uuid.UUID", "datetime.date", "Literal['a', 'b']",
                 "conint(gt=0)", "Annotated[float, Query()]", "PositiveInt"):
        assert scalar_type(hint), hint
    for hint in (None, "", "str", "Optional[str]", "Path", "UploadFile", "dict", "int | str", "MyModel"):
        assert scalar_type(hint) is None, hint


def test_a_framework_typed_tainted_input_cannot_carry_a_payload():
    route = RouteSpec(path="/api/update", methods=["POST"], handler="run_update", handler_qualname="run_update",
                      params=[InputSpec(name="fundamentals", location="query", type_hint="bool")])
    d = descriptor("file-operation", InputSpec(name="fundamentals", location="query", role="tainted"))
    reason = carrier_refusal(route, d)
    assert reason and "'fundamentals' is parsed as bool" in reason
    flask = RouteSpec(path="/produits/<int:pid>/stock", methods=["PUT"], handler="h", handler_qualname="h")
    assert "parsed as int" in carrier_refusal(flask, descriptor("log-injection", InputSpec(
        name="pid", location="path", role="tainted")))


def test_a_payload_that_needs_a_slash_never_crosses_a_one_segment_path_parameter():
    for path in ("/api/stock/{sid}", "/files/<sid>", "/files/<str:sid>", "/d/{sid:[a-z]+}"):
        route = RouteSpec(path=path, methods=["GET"], handler="h", handler_qualname="h")
        reason = carrier_refusal(route, descriptor("path-traversal", InputSpec(name="sid", location="path",
                                                                                role="tainted")))
        assert reason and "matches one segment" in reason, path
    for path in ("/files/{sid:path}", "/files/<path:sid>", "/d/{sid:.*}"):
        route = RouteSpec(path=path, methods=["GET"], handler="h", handler_qualname="h")
        assert carrier_refusal(route, descriptor("path-traversal", InputSpec(name="sid", location="path",
                                                                              role="tainted"))) is None, path
    sql = RouteSpec(path="/api/companies/{slug}", methods=["GET"], handler="h", handler_qualname="h")
    assert carrier_refusal(sql, descriptor("sql-injection", InputSpec(name="slug", location="path",
                                                                      role="tainted"))) is None


def test_one_usable_carrier_or_unknown_inputs_keep_the_finding():
    route = RouteSpec(path="/x", methods=["GET"], handler="h", handler_qualname="h",
                      params=[InputSpec(name="n", location="query", type_hint="int"),
                              InputSpec(name="q", location="query", type_hint="str")])
    both = descriptor("sql-injection", InputSpec(name="n", location="query", role="tainted"),
                      InputSpec(name="q", location="query", role="tainted"))
    assert carrier_refusal(route, both) is None
    assert carrier_refusal(route, descriptor("sql-injection")) is None
    assert carrier_refusal(route, descriptor("sql-injection", InputSpec(name="other", location="json",
                                                                        role="tainted"))) is None



def test_url_payloads_of_redirects_and_ssrf_need_a_slash_a_one_segment_path_parameter_cannot_carry():
    """Run 5's open redirects through ``/delete-ride/<d_tag>`` answered 404/405: a URL never fits one segment."""
    route = RouteSpec(path="/delete-ride/<d_tag>", methods=["POST"], handler="h", handler_qualname="h")
    for family in ("open-redirect", "ssrf"):
        d = descriptor(family, InputSpec(name="d_tag", location="path", role="tainted"))
        assert "matches one segment" in (carrier_refusal(route, d) or "")
    wide = RouteSpec(path="/go/<path:target>", methods=["GET"], handler="h", handler_qualname="h")
    assert carrier_refusal(wide, descriptor("open-redirect", InputSpec(name="target", location="path",
                                                                        role="tainted"))) is None
