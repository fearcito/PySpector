"""Dynamic-attribute family verifier (verifier id ``attribute``, family ``dynamic-attribute``).

Sinks (rules GETATTR828, SETATTR831, DELATTR834, HASATTR837, VARS840, DIR849) and what can be proven:

* ``setattr(obj, NAME, value)`` with an attacker-chosen NAME - **write shape**.  The payload is a fresh
  attribute name (a run token, a valid identifier).  If the handler really sets it, the object now has an
  attribute that never existed; the verifier reads the application's state back through ordinary GET routes
  (the same app, no payload) and requires that the token shows up as a KEY (``"TOKEN": ...``, ``TOKEN=``)
  - persistent state created by exactly this request.  A same-response echo is never accepted (an error page
  or a ``{field: "rejected"}`` mapping also echoes the name without setting anything).
* ``getattr(obj, NAME[, default])`` / ``hasattr(obj, NAME)`` with an attacker-chosen NAME - **read shape**.
  Selecting an attribute is only observable end to end when the object exposes request-supplied data (a
  namespace built from the request, a dict-backed settings object).  The request therefore seeds a constant
  attribute (``pysattr=<TOKEN>``) next to the selecting field (``field=pysattr``); the response must contain
  the TOKEN (``getattr``) or a truthy rendering (``hasattr``).  The dangerous-argument scope of the probe is
  widened to every argument of the call (``argument_index=None``) because the token travels in the *object*
  the name is resolved on, not in the name.
* ``delattr``, ``vars`` and ``dir`` are refused (recorded in ``ctx.notes``): deleting an attribute needs an
  existing application attribute whose name a canary cannot be part of, and ``vars``/``dir`` of a
  request-supplied VALUE only enumerates the attributes of a built-in type - no object of the application is
  exposed, so there is no security-relevant effect to demonstrate.

Invariants
    * Harmless: the only state change is one new attribute named after a run token on an object the
      application itself chose to expose; no code runs, nothing is sent anywhere.
    * Oracle kinds: ``state-differential`` (write shape: readback of persistent state) and
      ``attribute-probe`` (read shape: the attacker-selected attribute value reaches the response).  Per-run
      values (tokens) come from ``ctx.canary_factory``; the first entry of ``oracle.params['tokens']`` is the
      value the probe must see in the dangerous argument (the attribute name / the seeded value).  Constant
      names (``pysattr``/``pysnone``) are plain strings that ``rebind_plan`` never touches, so replay stays
      consistent.
    * Controls: *negative* - the same slot carries a benign name (the route's default, else ``pyspector``;
      read shape: a name that does not exist) with its own token as value: the exploit's evidence (the
      canary attribute with the control's value / the control's token / a truthy answer) must be absent.
      *legitimate* - normal use of the route.  The control of the write shape is judged on a persistent key
      and a distinct value; when the route has no value input the control only asserts that the benign
      request does not write the canary key with a foreign value (documented weaker form).
    * ``evaluate`` needs the oracle AND (exploit only) ``matched_planned_sink`` + ``carries_canary`` for this
      request; readbacks are only issued once the sink was bound (cheap while polling).  HTTP statuses are
      never evidence.  ``precheck`` discards the attempt when the token is already visible in application
      state.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import dataclasses
import re
from typing import Any, Dict, List, Optional, Tuple

from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    legitimate_control,
    negative_control,
    new_plan,
)
from pyspector.verify.families.code import SinkSite, locate_site, result_text, sink_bound
from pyspector.verify.models import ExploitPlan, OracleEvidence, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.planning import sink_target_for
from pyspector.verify.recipes_runtime import benign_input_value, set_input

ORACLE_WRITE = "state-differential"
ORACLE_READ = "attribute-probe"

SEED_NAME = "pysattr"
MISSING_NAME = "pysnone"
FALLBACK_NAME = "pyspector"
_MAX_READBACK = 4
_TRUTHY_RE = re.compile(r"\btrue\b", re.I)
_INPUT_NAME_RE = re.compile(r"""(?:get|getlist|pop)\(\s*['"]([A-Za-z_]\w*)['"]|\[\s*['"]([A-Za-z_]\w*)['"]\s*\]""")


def attr_sink_kind(call: str) -> str:
    last = re.sub(r"\s+", "", call or "").rsplit(".", 1)[-1]
    return last if last in ("getattr", "setattr", "delattr", "hasattr", "vars", "dir") else "unknown"


def refusal_for(kind: str) -> str:
    if kind == "delattr":
        return ("delattr removes an application attribute whose name a canary cannot be part of: no binding "
                "oracle exists")
    if kind in ("vars", "dir"):
        return ("%s() of a request-supplied value only enumerates the attributes of a built-in type: no "
                "application object is exposed, so there is no effect to demonstrate" % kind)
    return "sink %r is not a dynamic-attribute call" % kind


# --------------------------------------------------------------------------------------------
# static helpers
# --------------------------------------------------------------------------------------------

def value_input_name(site: SinkSite) -> Optional[str]:
    """Name of the request input that supplies the VALUE of ``setattr(obj, name, value)`` (``None`` when the
    value is not a plain request read)."""
    call = site.call
    if call is None or len(call.args) < 3:
        return None
    node: ast.AST = call.args[2]
    if isinstance(node, ast.Name) and site.func is not None:
        wanted = node.id
        for stmt in ast.walk(site.func):
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name) \
                    and stmt.targets[0].id == wanted and stmt.lineno <= call.lineno:
                node = stmt.value
    try:
        text = ast.unparse(node)
    except Exception:  # pragma: no cover
        return None
    m = _INPUT_NAME_RE.search(text)
    if m is None or "request" not in text:
        return None
    return m.group(1) or m.group(2)


def tainted_default(descriptor: FindingDescriptor) -> Optional[str]:
    for spec in descriptor.required_inputs:
        if spec.role == "tainted" and spec.default not in (None, ""):
            return str(spec.default)
    return None


def benign_name(descriptor: FindingDescriptor) -> str:
    """The attribute name normal use of the route sends (static default, else a harmless word)."""
    default = tainted_default(descriptor)
    if default and re.fullmatch(r"[A-Za-z_]\w{0,40}", default):
        return default
    return FALLBACK_NAME


def readback_requests(ctx: PlanContext) -> List[RequestSpec]:
    """GET requests that read application state back: routes without path parameters (same file first)."""
    here = ctx.active_route
    scored: List[Tuple[int, int, RequestSpec]] = []
    for idx, route in enumerate(ctx.app.routes):
        methods = [m.upper() for m in (route.methods or [])]
        if methods and "GET" not in methods:
            continue
        if re.search(r"[<{:]", route.path or ""):
            continue
        query: Dict[str, List[str]] = {}
        for spec in route.params:
            if spec.location == "query" and spec.required:
                query[spec.name] = [benign_input_value(spec)]
        same_file = 0 if (route.file and route.file == here.file) else 1
        scored.append((same_file, idx, RequestSpec(method="GET", path=route.path, query=query, encoding="query")))
    scored.sort(key=lambda t: (t[0], t[1]))
    seen: set = set()
    out: List[RequestSpec] = []
    for _same, _idx, spec in scored:
        key = (spec.path, repr(sorted(spec.query.items())))
        if key in seen:
            continue
        seen.add(key)
        out.append(spec)
        if len(out) >= _MAX_READBACK:
            break
    return out


def key_evidence(text: str, name: str, value: Optional[str] = None) -> bool:
    """``name`` appears as a KEY (``"name": ...`` / ``'name': ...`` / ``name=...``), optionally with
    ``value`` right after it."""
    pattern = r"(?<![A-Za-z0-9_])[\"']?%s[\"']?\s*[:=]\s*" % re.escape(name)
    if value is not None:
        pattern += r"[\"']?%s" % re.escape(value)
    return re.search(pattern, text) is not None


def seed_attribute(req: RequestSpec, name: str, value: str) -> RequestSpec:
    """Add the pair ``name=value`` wherever the request carries inputs (query, plus form / JSON body)."""
    req.query[name] = [value]
    if req.form is not None:
        req.form[name] = [value]
    if isinstance(req.json, dict):
        req.json[name] = value
    return req


# --------------------------------------------------------------------------------------------
# the verifier
# --------------------------------------------------------------------------------------------

class AttributeVerifier(FamilyVerifier):
    id = "attribute"
    families = ("dynamic-attribute",)
    oracle_kinds = (ORACLE_WRITE, ORACLE_READ)

    def sink_targets(self, descriptor: FindingDescriptor) -> List[SinkTarget]:
        base = sink_target_for(descriptor)
        if attr_sink_kind(descriptor.sink.call) in ("getattr", "hasattr"):
            return [dataclasses.replace(base, argument_index=None, argument_keyword=None)]
        return [base]

    def site_for(self, ctx: PlanContext) -> SinkSite:
        loc = ctx.descriptor.sink.location
        return locate_site(ctx.descriptor, ctx.read_project_file(loc.file or ctx.descriptor.file_path))

    # -- planning ---------------------------------------------------------------------------
    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        kind = attr_sink_kind(ctx.descriptor.sink.call)
        if kind in ("delattr", "vars", "dir", "unknown"):
            ctx.notes.append(refusal_for(kind))
            return []
        site = self.site_for(ctx)
        readback: List[RequestSpec] = []
        if kind == "setattr":
            readback = readback_requests(ctx)
            if not readback:
                ctx.notes.append("no GET route exposes application state: the written attribute cannot be read back")
                return []
        plans: List[ExploitPlan] = []
        for variant in ctx.variants():
            if len(plans) >= ctx.limit:
                break
            plan = (self._write_plan(ctx, site, variant, readback) if kind == "setattr"
                    else self._read_plan(ctx, kind, variant))
            if plan is not None:
                plans.append(plan)
        if not plans and not ctx.notes:
            ctx.notes.append("no payload shape applies to this attribute context")
        return plans

    def _write_plan(self, ctx: PlanContext, site: SinkSite, variant: str,
                    readback: List[RequestSpec]) -> Optional[ExploitPlan]:
        factory = ctx.canary_factory
        name_token = factory.token("attr").token
        control_token = factory.token("ctl").token
        value_name = value_input_name(site)
        value_token = factory.token("val").token if value_name else None
        benign = benign_name(ctx.descriptor)
        try:
            malicious = ctx.request(name_token, variant)
            if value_name and value_token:
                set_input(malicious, value_name, value_token, add=True)
            negative = negative_control(ctx, benign, variant)
            if value_name:
                set_input(negative.request, value_name, control_token, add=True)
            legit = legitimate_control(ctx, benign, variant, expect_status=self.legitimate_expect())
        except Exception as exc:
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        tokens = [name_token, control_token] + ([value_token] if value_token else [])
        params: Dict[str, Any] = {
            "tokens": tokens,
            "mode": "write",
            "value_token": value_token,
            "readback": [r.to_dict() for r in readback],
            "controls": {"negative": {"tokens": [control_token], "mode": "write", "key": name_token,
                                      "value": control_token if value_name else None}},
        }
        return new_plan(ctx, verifier=self, request=malicious,
                        oracle=OracleSpec(kind=ORACLE_WRITE, params=params), controls=[negative, legit],
                        shape={"payload": "setattr-new-attribute", "family": "write", "label": "setattr/state"})

    def _read_plan(self, ctx: PlanContext, kind: str, variant: str) -> Optional[ExploitPlan]:
        factory = ctx.canary_factory
        seed_token = factory.token("seed").token
        control_token = factory.token("ctl").token
        legit_token = factory.token("legit").token
        benign = benign_name(ctx.descriptor)
        try:
            malicious = seed_attribute(ctx.request(SEED_NAME, variant), SEED_NAME, seed_token)
            negative = negative_control(ctx, MISSING_NAME, variant)
            seed_attribute(negative.request, SEED_NAME, control_token)
            legit = legitimate_control(ctx, benign, variant, expect_status=self.legitimate_expect())
            seed_attribute(legit.request, SEED_NAME, legit_token)
            seed_attribute(legit.request, benign, legit_token)
        except Exception as exc:
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        params: Dict[str, Any] = {
            "tokens": [seed_token, control_token, legit_token],
            "mode": "read",
            "call": kind,
            "controls": {"negative": {"tokens": [control_token], "mode": "read", "call": kind}},
        }
        plan = new_plan(ctx, verifier=self, request=malicious,
                        oracle=OracleSpec(kind=ORACLE_READ, params=params), controls=[negative, legit],
                        shape={"payload": "%s-seeded-attribute" % kind, "family": "read",
                               "label": "%s/attribute" % kind})
        plan.sink = dataclasses.replace(plan.sink, argument_index=None, argument_keyword=None)
        return plan

    # -- evaluation ---------------------------------------------------------------------------
    def _read_state(self, ctx: EvalContext) -> str:
        """Concatenated bodies of the plan's readback GETs (best effort, never raises)."""
        out: List[str] = []
        for item in ctx.plan.oracle.params.get("readback") or []:
            try:
                result = ctx.run.request(RequestSpec.from_dict(item))
            except Exception:
                continue
            out.append(result.text())
        return "\n".join(out)

    def precheck(self, ctx: EvalContext) -> Optional[str]:
        params = ctx.plan.oracle.params
        if ctx.control is not None or params.get("mode") != "write":
            return None
        token = (params.get("tokens") or [None])[0]
        if token and key_evidence(self._read_state(ctx), str(token)):
            return "attribute %r is already visible in application state before this attempt" % token
        return None

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        top = ctx.plan.oracle.params
        mode = top.get("mode")
        if mode == "write":
            return self._evaluate_write(ctx, top)
        return self._evaluate_read(ctx, top)

    def _evaluate_write(self, ctx: EvalContext, top: Dict[str, Any]) -> EvalOutcome:
        tokens = [str(t) for t in (top.get("tokens") or [])]
        if not tokens:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_WRITE, observed=False, detail="no token recorded"))
        name = tokens[0]
        if ctx.control is not None:
            cp = ctx.control_params()
            value = cp.get("value")
            if not value:
                return EvalOutcome(False, OracleEvidence(
                    kind=ORACLE_WRITE, observed=False,
                    detail="benign attribute name without a value input: nothing the control could write"))
            seen = key_evidence(self._read_state(ctx), name, str(value))
            return EvalOutcome(seen, OracleEvidence(
                kind=ORACLE_WRITE, observed=seen,
                detail="canary attribute %s the control's value" % ("carries" if seen else "does not carry")))
        bound, why = sink_bound(ctx)
        if not bound:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_WRITE, observed=False,
                                                      detail="not bound to the planned sink (%s)" % why), [why])
        value_token = top.get("value_token")
        state = self._read_state(ctx)
        present = key_evidence(state, name, str(value_token) if value_token else None)
        detail = "attribute %s %s in application state read back by separate requests" % (
            name, "found as a key" if present else "not found")
        if present and value_token:
            detail += " with the request's value"
        return EvalOutcome(present, OracleEvidence(kind=ORACLE_WRITE, observed=present, detail=detail,
                                                    data={"attribute": name}))

    def _evaluate_read(self, ctx: EvalContext, top: Dict[str, Any]) -> EvalOutcome:
        params = top if ctx.control is None else ctx.control_params()
        tokens = [str(t) for t in (params.get("tokens") or [])]
        if not tokens:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_READ, observed=False, detail="no token recorded"))
        token = tokens[0]
        text = result_text(ctx)
        call = str(params.get("call") or top.get("call") or "getattr")
        if call == "hasattr":
            present = _TRUTHY_RE.search(text) is not None
            detail = "hasattr answer %s" % ("truthy" if present else "not truthy")
        else:
            present = token in text
            detail = "seeded attribute value %s in the response" % ("found" if present else "absent")
        observed = present
        notes: List[str] = []
        if present and ctx.control is None:
            bound, why = sink_bound(ctx)
            if not bound:
                observed = False
                detail += "; not bound to the planned sink (%s)" % why
                notes.append(why)
        return EvalOutcome(observed, OracleEvidence(kind=ORACLE_READ, observed=observed, detail=detail,
                                                     data={"call": call}), notes)


VERIFIER = AttributeVerifier()
