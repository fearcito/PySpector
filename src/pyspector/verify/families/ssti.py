"""Server-side template injection family verifier (verifier id ``ssti``, family ``ssti``).

Sinks: ``render_template_string`` (rule SSTI001) and the template-from-string spellings of the same class:
``jinja2.Template`` / ``Environment.from_string``, ``django.template.Template`` / ``engines[...].from_string``,
``mako.template.Template`` and ``tornado.template.Template``.  ``string.Template`` only substitutes names, it
never evaluates expressions, so it is refused (recorded in ``ctx.notes``).

How a plan is chosen
    1. :func:`detect_engine` reads the sink call and the imports of the sink's file to pick the template
       engine (Flask's ``render_template_string`` is Jinja2).
    2. :func:`locate_site` finds where the attacker value lands in the template source; scanning the literal
       text before the slot for the engine's delimiters gives the TEMPLATE STATE at the slot: plain text,
       inside an expression (``{{ ... }}`` / ``${ ... }``) or inside a statement (``{% ... %}``).
    3. The payload multiplies two FRESH operands with the engine's own syntax - Jinja2/Tornado ``{{A*B}}``,
       Mako ``${A*B}``, Django ``{% widthratio A 1 B %}`` (Django templates have no operators) - so the product
       only appears in the response if the template engine evaluated the injected syntax.  In text state the
       run's token is printed right before the product (``TOKEN{{A*B}}`` renders ``TOKEN<product>``); in an
       expression ``'TOKEN' and A*B`` (value = the product); in a statement a dummy ``set`` closes the statement, the text
       is emitted and a second ``set`` is opened so the application's own closing delimiter completes it.

Invariants
    * The injected action is HARMLESS arithmetic; nothing is read, written or executed beyond multiplying two
      integers (no ``__class__``/``__globals__`` traversal).
    * Oracle kind ``response-contains``.  The token is the first entry of ``oracle.params['tokens']`` and is
      carried verbatim by the dangerous argument (the probe binds the observation to THIS request).  The
      operands and the product are plain integers in the plan (``rebind_plan`` re-mints only strings), the
      expected rendering is recomputed from the (possibly re-minted) token in ``evaluate``.
    * The negative control uses the SAME operands with the engine syntax defeated (single braces / a string
      literal): a template that prints the product for it is a calculator, not a template injection, and the
      verification is refused.  The legitimate control is plain text.
    * ``evaluate`` requires the product (adjacent to the token in text state), the planned-sink binding
      (``matched_planned_sink`` + ``carries_canary``) for the exploit, and never trusts a status code.  A
      response that merely echoes the payload (``{{A*B}}`` unevaluated) cannot satisfy it because the
      product of two numbers never occurs in the payload.

Python 3.9 compatible.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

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
from pyspector.verify.models import ExploitPlan, OracleEvidence, OracleSpec
from pyspector.verify.oracle.canary import NumericOperands

ORACLE_KIND = "response-contains"
LEGIT_TEXT = "hello"

ENGINES = ("jinja2", "tornado", "mako", "django", "inert")

_DELIMS = re.compile(r"\{\{|\}\}|\{%|%\}|\{#|#\}")
_MAKO_DELIMS = re.compile(r"\$\{|\}")


# --------------------------------------------------------------------------------------------
# engine detection
# --------------------------------------------------------------------------------------------

def detect_engine(descriptor: FindingDescriptor, source_text: Optional[str]) -> str:
    """The template engine behind the sink: ``jinja2`` | ``tornado`` | ``mako`` | ``django`` | ``inert``
    (``string.Template``: no expression syntax)."""
    call = re.sub(r"\s+", "", descriptor.sink.call or "")
    last = call.rsplit(".", 1)[-1]
    lowered = call.lower()
    text = source_text or ""
    if last == "render_template_string":
        return "jinja2"
    for name in ("django", "mako", "tornado", "jinja2"):
        if name in lowered:
            return name
    if re.search(r"(^|\.)engines\[", call):
        return "django"
    if re.search(r"\bfrom\s+string\s+import\s+[^\n]*\bTemplate\b", text) or re.search(r"\bstring\.Template\b", text):
        if not re.search(r"\b(jinja2|mako|django\.template|tornado\.template)\b", text):
            return "inert"
    if re.search(r"\bdjango\.template\b", text):
        return "django"
    if re.search(r"\bmako\b", text):
        return "mako"
    if re.search(r"\btornado\.template\b", text):
        return "tornado"
    return "jinja2"


def arithmetic_tag(engine: str, a: int, b: int) -> str:
    """The engine's syntax that renders ``a*b``."""
    if engine == "mako":
        return "${%d*%d}" % (a, b)
    if engine == "django":
        return "{%% widthratio %d 1 %d %%}" % (a, b)
    return "{{%d*%d}}" % (a, b)


def template_state(prefix: str, engine: str) -> str:
    """``'text'`` | ``'expr'`` | ``'stmt'`` | ``'comment'`` at the end of ``prefix`` (template source up to
    the slot)."""
    state = "text"
    if engine == "mako":
        for m in _MAKO_DELIMS.finditer(prefix):
            if state == "text" and m.group(0) == "${":
                state = "expr"
            elif state == "expr" and m.group(0) == "}":
                state = "text"
        return state
    for m in _DELIMS.finditer(prefix):
        tok = m.group(0)
        if state == "text":
            state = {"{{": "expr", "{%": "stmt", "{#": "comment"}.get(tok, "text")
        elif state == "expr" and tok == "}}":
            state = "text"
        elif state == "stmt" and tok == "%}":
            state = "text"
        elif state == "comment" and tok == "#}":
            state = "text"
    return state


# --------------------------------------------------------------------------------------------
# payload shapes
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class TemplateShape:
    shape_id: str          # 'text' | 'expr' | 'stmt'
    expect: str            # 'adjacent' (TOKEN<product>) | 'standalone' (product)
    label: str


def ssti_shapes(engine: str, state: str, prefer: Optional[str] = None) -> Tuple[List[TemplateShape], str]:
    """Ordered shapes for ``engine`` in template ``state`` and a refusal reason ('' when planned)."""
    if engine == "inert":
        return [], "string.Template only substitutes names: it never evaluates request-supplied syntax"
    if state == "comment":
        return [], "the slot sits inside a template comment"
    if state == "text":
        return [TemplateShape("text", "adjacent", "%s/text" % engine)], ""
    if state == "expr":
        if engine == "django":
            return [], "Django variables cannot compute: no payload shape fits inside {{ }}"
        return [TemplateShape("expr", "standalone", "%s/expression" % engine)], ""
    if state == "stmt":
        if engine in ("jinja2", "tornado"):
            return [TemplateShape("stmt", "adjacent", "%s/statement" % engine)], ""
        return [], "no payload shape fits inside a %s statement block" % engine
    return [TemplateShape("text", "adjacent", "%s/text" % engine)], ""


def render_payload(shape: TemplateShape, engine: str, token: str, ops: NumericOperands) -> str:
    tag = arithmetic_tag(engine, ops.a, ops.b)
    if shape.shape_id == "expr":
        return "'%s' and %d*%d" % (token, ops.a, ops.b)
    if shape.shape_id == "stmt":
        return "set pysy = 1 %%}%s%s{%% set pysx = 1" % (token, tag)
    return "%s%s" % (token, tag)


def render_control(shape: TemplateShape, token: str, ops: NumericOperands) -> str:
    """The same operands with the engine syntax defeated."""
    if shape.shape_id == "expr":
        return "'%s %d*%d'" % (token, ops.a, ops.b)
    if shape.shape_id == "stmt":
        return "set %s = 1" % token
    return "%s{ %d*%d }" % (token, ops.a, ops.b)


def render_legit(shape: TemplateShape) -> str:
    if shape.shape_id == "expr":
        return "1"
    if shape.shape_id == "stmt":
        return "set pysx = 1"
    return LEGIT_TEXT


# --------------------------------------------------------------------------------------------
# the verifier
# --------------------------------------------------------------------------------------------

class SstiVerifier(FamilyVerifier):
    id = "ssti"
    families = ("ssti",)
    oracle_kinds = (ORACLE_KIND,)

    def context_for(self, ctx: PlanContext) -> Tuple[str, SinkSite]:
        loc = ctx.descriptor.sink.location
        source = ctx.read_project_file(loc.file or ctx.descriptor.file_path)
        return detect_engine(ctx.descriptor, source), locate_site(ctx.descriptor, source)

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        engine, site = self.context_for(ctx)
        state = template_state(site.prefix, engine) if site.known else "text"
        shapes, refusal = ssti_shapes(engine, state, ctx.recipe.payload_family)
        if refusal:
            ctx.notes.append(refusal)
            return []
        variants = ctx.variants()
        plans: List[ExploitPlan] = []
        for shape in shapes:
            for variant in variants:
                if len(plans) >= ctx.limit:
                    return plans
                plan = self._plan(ctx, engine, state, shape, variant)
                if plan is not None:
                    plans.append(plan)
        if not plans and not ctx.notes:
            ctx.notes.append("no payload shape applies to this template context")
        return plans

    def _plan(self, ctx: PlanContext, engine: str, state: str, shape: TemplateShape,
              variant: str) -> Optional[ExploitPlan]:
        factory = ctx.canary_factory
        token = factory.token("ssti").token
        control_token = factory.token("ctl").token
        ops = factory.operands()
        value = render_payload(shape, engine, token, ops)
        control_value = render_control(shape, control_token, ops)
        try:
            malicious = ctx.request(value, variant)
            negative = negative_control(ctx, control_value, variant)
            legit = legitimate_control(ctx, render_legit(shape), variant, expect_status=self.legitimate_expect())
        except Exception as exc:       # the adapter cannot express this variant for the route
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        oracle = OracleSpec(kind=ORACLE_KIND, params={
            "tokens": [token, control_token],
            "operands": [ops.a, ops.b],
            "product": ops.product,
            "engine": engine,
            "expect": shape.expect,
            "controls": {"negative": {"tokens": [control_token], "product": ops.product,
                                      "expect": shape.expect}},
        })
        return new_plan(ctx, verifier=self, request=malicious, oracle=oracle, controls=[negative, legit],
                        shape={"payload": "%s-%s" % (engine, shape.shape_id), "family": "arithmetic",
                               "label": shape.label, "engine": engine, "state": state})

    # -- evaluation ---------------------------------------------------------------------------
    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        params = ctx.params if ctx.control is None else ctx.control_params()
        product = params.get("product")
        tokens = [str(t) for t in (params.get("tokens") or [])]
        if not isinstance(product, int) or not tokens:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False,
                                                      detail="no product/token recorded"))
        token = tokens[0]
        expect = str(params.get("expect") or "adjacent")
        a, b = (ctx.plan.oracle.params.get("operands") or [0, 0])[:2]
        ops = NumericOperands(int(a), int(b))
        text = result_text(ctx)
        if expect == "adjacent":
            present = re.search(re.escape(token) + str(product) + r"(?![0-9])", text) is not None
        else:
            present = ops.in_text(text)
        observed = present
        notes: List[str] = []
        detail = "product %d %s in the response" % (product, "found" if present else "absent")
        if present and ctx.control is None:
            bound, why = sink_bound(ctx)
            if not bound:
                observed = False
                detail += "; not bound to the planned sink (%s)" % why
                notes.append(why)
        evidence = OracleEvidence(kind=ORACLE_KIND, observed=observed, detail=detail,
                                  data={"product": product, "operands": [ops.a, ops.b],
                                        "engine": ctx.plan.oracle.params.get("engine")})
        return EvalOutcome(observed, evidence, notes)


VERIFIER = SstiVerifier()
