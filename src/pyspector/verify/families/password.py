"""Plaintext-password family verifier (verifier id ``password``, family ``plaintext-password``).

Sinks: ``Model.objects.create(password=<request value>)`` (the catalog sink), ``get_or_create`` /
``update_or_create(defaults={'password': ...})``, ``obj.password = value; obj.save()`` and plain
``INSERT``s that bind the request value to a credential column - the verifier does not care which call
stores the value, only WHAT ends up stored.  ``create_user`` / ``create_superuser`` / ``set_password`` /
``make_password`` hash by design and are refused.

What is proven
    The password the app was given (a fresh canary token, so no real credential is ever involved) is
    stored VERBATIM: a cell of a password-like column (``password``, ``passwd``, ``pwd``, ``secret``,
    ``credential``, ``*hash*``) equals the token exactly (``stored-value`` oracle).  Two stores are read:

    * every SQLite file the project statically names (``*.db``/``*.sqlite``/``*.sqlite3`` string
      constants, ``sqlite:///x.db`` URLs), copied byte-for-byte out of the sandbox and opened read-only
      in a temp directory on the host (WAL/SHM included) - exact equality per password-like column;
    * the application's OWN read routes (static candidates: GET routes without required inputs whose path
      or handler mentions users/accounts/credentials), where a JSON key (or ``password: value`` text)
      equals the token.

    A store that hashes the value never contains the token in a password column, and a plaintext token in
    any other column (``note``, ``username`` ...) does not count.

Controls
    * ``negative``: the SAME route with a *different* benign password while the canary token is sent only
      as the identity (username-like) value.  The token then lives in a username column of a store the
      oracle can read, so the control proves the oracle discriminates by credential column and cannot be
      satisfied by merely finding the token somewhere in the store.
    * ``legitimate``: a normal registration with fresh identity and password; must answer 2xx/3xx.
    Identity-like sibling fields (username, email, login ...) get a fresh unique value per request, and
    confirm-password siblings repeat the password, so unique constraints and validators do not block a
    verification.

Invariants
    * The exploit is an ordinary registration with throw-away data; nothing is deleted or overwritten.
    * ``precheck`` discards an attempt whose token is already stored (stale evidence).
    * ``evaluate`` additionally requires the probe observation of THIS request to be at the planned sink and
      to carry the token; an app that merely echoes the password in its response, stores it elsewhere, or
      never reaches the sink cannot verify.
    * Only reads: SQLite files are copied (never opened in place) and read routes are GET requests.

Python 3.9 compatible.
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import sqlite3
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    new_plan,
)
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleEvidence, OracleSpec, RequestSpec

ORACLE_KIND = "stored-value"

PASSWORD_COLUMN_RE = re.compile(r"pass(?:word|wd|phrase)?|pwd|secret|credential|hash", re.I)
IDENTITY_NAME_RE = re.compile(r"user(?:name)?|login|e?mail|account|handle|nick|screen_?name|^name$", re.I)
_HASHING_RE = re.compile(r"generate_password_hash|make_password|set_password|bcrypt|argon2|scrypt|pbkdf2|"
                         r"hashpw|passlib|\.hash\(|hashlib\.", re.I)
_DB_CONST_RE = re.compile(r"""["']((?:[\w.\-/]+/)?[\w.\-]+\.(?:db|sqlite3?|db3))["']""")
_DB_URL_RE = re.compile(r"sqlite:///+([\w.\-/]+)")
_SAFE_BY_DESIGN = ("create_user", "create_superuser", "set_password", "make_password", "check_password")
_READ_HINT_RE = re.compile(r"user|account|member|profile|credential|customer|admin|debug|dump|export|list|all",
                           re.I)
_SKIP_DIRS = frozenset((".git", "node_modules", "venv", ".venv", "__pycache__", "site-packages", "tests", "test",
                        "migrations", ".tox", "build", "dist"))
MAX_FILES = 300
MAX_SOURCE_BYTES = 512 * 1024


# --------------------------------------------------------------------------------------------
# static discovery of stores
# --------------------------------------------------------------------------------------------

def discover_db_files(ctx: PlanContext) -> List[str]:
    """SQLite database file names the project statically refers to (relative to the app/project root)."""
    names: List[str] = []

    def add(name: str) -> None:
        name = name.strip()
        if name and name != ":memory:" and name not in names:
            names.append(name)

    for db in ctx.app.databases:
        if db.kind == "sqlite" and db.detail and db.detail not in ("memory", ":memory:") \
                and not db.detail.startswith(("django:", "env:", "compose:", "dependency-only:")):
            add(os.path.basename(db.detail) if os.path.isabs(db.detail) else db.detail)
    root = ctx.project_root
    if root is not None:
        count = 0
        for dirpath, dirnames, filenames in os.walk(str(root)):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for fn in sorted(filenames):
                if not fn.endswith(".py"):
                    continue
                count += 1
                if count > MAX_FILES:
                    break
                try:
                    with open(os.path.join(dirpath, fn), "rb") as fh:
                        text = fh.read(MAX_SOURCE_BYTES).decode("utf-8", "replace")
                except OSError:
                    continue
                for m in _DB_CONST_RE.finditer(text):
                    add(m.group(1))
                for m in _DB_URL_RE.finditer(text):
                    add(m.group(1))
    out: List[str] = []
    app_dir = ctx.app.app_dir or "."
    for name in names:
        out.append(name)
        if app_dir not in (".", "") and not posixpath.isabs(name):
            out.append(posixpath.join(app_dir, name))
    return list(dict.fromkeys(out))


def discover_readback_paths(ctx: PlanContext, limit: int = 3) -> List[str]:
    """Static candidates for the application's own read routes (GET, no required inputs)."""
    scored: List[Tuple[int, str]] = []
    sink_route = ctx.active_route
    for route in ctx.app.routes:
        if "GET" not in [m.upper() for m in (route.methods or ["GET"])]:
            continue
        if route.path == sink_route.path or "<" in route.path or "{" in route.path or ":" in route.path.split("/")[-1]:
            continue
        if any(getattr(p, "required", False) and p.location in ("query", "path", "json", "form", "header", "cookie")
               for p in route.params):
            continue
        low = route.path.lower()
        if low in ("/health", "/healthz", "/", "/ping") or "health" in low:
            continue
        score = 2 if _READ_HINT_RE.search(low) else 0
        source = ctx.read_project_file(route.file) if route.file else None
        if source and route.line and "password" in "\n".join(source.splitlines()[route.line - 1:(route.end_line or route.line)]).lower():
            score += 1
        if score:
            scored.append((-score, route.path))
    scored.sort()
    return [p for _, p in scored[:limit]]


def hashing_hint(ctx: PlanContext) -> bool:
    """Does the sink's file mention a password hashing primitive (informational only)?"""
    loc = ctx.descriptor.sink.location
    source = ctx.read_project_file(loc.file or ctx.descriptor.file_path)
    return bool(source and _HASHING_RE.search(source))


# --------------------------------------------------------------------------------------------
# stores
# --------------------------------------------------------------------------------------------

def sqlite_password_hits(blobs: Dict[str, Dict[str, bytes]], token: str) -> Tuple[List[str], List[str]]:
    """Exact-equality search for ``token`` in the password-like columns of SQLite database images.

    ``blobs`` maps a label to ``{suffix: bytes}`` (``''`` main file, ``'-wal'``, ``'-shm'``).  Images are
    written to a private temp directory and opened there; the originals are never touched.  Returns
    ``(hits, errors)`` with hits shaped ``label:table.column``.
    """
    hits: List[str] = []
    errors: List[str] = []
    with tempfile.TemporaryDirectory(prefix="pyspector-pw-") as tmp:
        for i, (label, files) in enumerate(sorted(blobs.items())):
            main = files.get("")
            if main is None:
                continue
            base = os.path.join(tmp, "db%d.sqlite" % i)
            for suffix, data in files.items():
                with open(base + suffix, "wb") as fh:
                    fh.write(data)
            try:
                conn = sqlite3.connect(base)
                try:
                    conn.execute("PRAGMA query_only = 1")
                    tables = [r[0] for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
                    for table in tables:
                        qt = '"%s"' % table.replace('"', '""')
                        for col in [r[1] for r in conn.execute("PRAGMA table_info(%s)" % qt)]:
                            if not PASSWORD_COLUMN_RE.search(str(col)):
                                continue
                            qc = '"%s"' % str(col).replace('"', '""')
                            row = conn.execute(
                                "SELECT 1 FROM %s WHERE CAST(%s AS TEXT) = ? LIMIT 1" % (qt, qc), (token,)).fetchone()
                            if row:
                                hits.append("%s:%s.%s" % (label, table, col))
                finally:
                    conn.close()
            except sqlite3.Error as exc:
                errors.append("%s: %s" % (label, exc))
    return hits, errors


def password_in_text(text: str, token: str) -> bool:
    """Does a read-route body show ``token`` as the value of a password-like key (JSON) or label (text)?"""
    if not text or token not in text:
        return False
    stripped = text.strip()
    if stripped[:1] in "[{":
        try:
            obj = json.loads(stripped)
        except ValueError:
            obj = None
        if obj is not None:
            return _json_has_password(obj, token)
    pattern = r"(?:pass(?:word|wd)?|pwd)[\"'<>/\w\s:=]{0,16}?[:=>\s\"']\s*" + re.escape(token) + r"(?![A-Za-z0-9])"
    return re.search(pattern, text, re.I) is not None


def _json_has_password(obj: Any, token: str) -> bool:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(value, (str, int)) and PASSWORD_COLUMN_RE.search(str(key)) and str(value) == token:
                return True
            if _json_has_password(value, token):
                return True
    elif isinstance(obj, list):
        return any(_json_has_password(v, token) for v in obj)
    return False


def read_stores(ctx: EvalContext, token: str) -> Tuple[List[str], List[str]]:
    """``(hits, reachable)``: where ``token`` is stored as a password and which stores could be read."""
    hits: List[str] = []
    reachable: List[str] = []
    blobs: Dict[str, Dict[str, bytes]] = {}
    for path in ctx.params.get("db_files") or []:
        path = str(path)
        try:
            if not ctx.run.file_exists(path):
                continue
            data = ctx.run.read_file(path)
        except Exception:  # noqa: BLE001
            continue
        if not data:
            continue
        files = {"": data}
        for suffix in ("-wal", "-shm"):
            try:
                if ctx.run.file_exists(path + suffix):
                    extra = ctx.run.read_file(path + suffix)
                    if extra:
                        files[suffix] = extra
            except Exception:  # noqa: BLE001
                continue
        blobs[path] = files
    if blobs:
        found, errors = sqlite_password_hits(blobs, token)
        hits.extend(found)
        reachable.extend("sqlite:%s" % p for p in sorted(blobs))
        reachable.extend("sqlite-error:%s" % e for e in errors)
    if not hits:
        for path in ctx.params.get("readback_paths") or []:
            try:
                res = ctx.run.request(RequestSpec(method="GET", path=str(path), encoding="query", timeout_s=5.0))
            except Exception:  # noqa: BLE001
                continue
            if res.ok and 200 <= res.status < 300:
                reachable.append("route:%s" % path)
                if password_in_text(res.text(), token):
                    hits.append("route:%s" % path)
    return hits, reachable


# --------------------------------------------------------------------------------------------
# request shaping
# --------------------------------------------------------------------------------------------

def _set_in(req: RequestSpec, name: str, value: str) -> bool:
    done = False
    if req.form is not None and name in req.form:
        req.form[name] = [value]
        done = True
    if isinstance(req.json, dict) and name in req.json:
        req.json[name] = value
        done = True
    if name in req.query:
        req.query[name] = [value]
        done = True
    return done


def _names(req: RequestSpec) -> List[str]:
    names: List[str] = []
    if req.form:
        names.extend(req.form)
    if isinstance(req.json, dict):
        names.extend(str(k) for k in req.json)
    names.extend(req.query)
    return list(dict.fromkeys(names))


def shape_identity(req: RequestSpec, tainted: Optional[str], password: str, identity: str,
                   *, exact_identity: bool = False) -> RequestSpec:
    """``req`` with identity-like siblings set to a unique value derived from ``identity`` and
    confirm-password siblings repeating ``password`` (the tainted password field is left alone)."""
    out = RequestSpec.from_dict(req.to_dict())
    for name in _names(out):
        if name == tainted:
            continue
        if PASSWORD_COLUMN_RE.search(name) and not IDENTITY_NAME_RE.search(name):
            _set_in(out, name, password)
        elif IDENTITY_NAME_RE.search(name):
            value = identity
            if re.search(r"e?mail", name, re.I) and not exact_identity:
                value = "%s@example.invalid" % identity
            elif not exact_identity:
                value = "u" + identity
            _set_in(out, name, value)
    return out


# --------------------------------------------------------------------------------------------
# the verifier
# --------------------------------------------------------------------------------------------

class PasswordVerifier(FamilyVerifier):
    id = "password"
    families = ("plaintext-password",)
    oracle_kinds = (ORACLE_KIND,)

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        last = re.sub(r"\s+", "", ctx.descriptor.sink.call or "").rsplit(".", 1)[-1]
        if last in _SAFE_BY_DESIGN:
            ctx.notes.append("%s() hashes the password by design: nothing to prove" % last)
            return []
        db_files = discover_db_files(ctx)
        readback = discover_readback_paths(ctx)
        if not db_files and not readback:
            ctx.notes.append("no readable credential store: no SQLite file and no read route could be located "
                             "statically (an in-memory store needs a read route)")
            return []
        if hashing_hint(ctx):
            ctx.notes.append("the sink file mentions a password hashing primitive (runtime decides)")
        plans: List[ExploitPlan] = []
        for variant in ctx.variants():
            if len(plans) >= ctx.limit:
                break
            plan = self._plan(ctx, variant, db_files, readback)
            if plan is not None:
                plans.append(plan)
        return plans

    def _plan(self, ctx: PlanContext, variant: str, db_files: Sequence[str],
              readback: Sequence[str]) -> Optional[ExploitPlan]:
        factory = ctx.canary_factory
        token = factory.token("pw").token
        control_token = factory.token("ctl").token
        control_password = factory.token("pwb").token
        legit_password = factory.token("pwl").token
        identity = factory.token("id").token
        legit_identity = factory.token("idl").token
        tainted = ctx.descriptor.source.name if ctx.descriptor.source is not None else None
        try:
            attack = shape_identity(ctx.request(token, variant), tainted, token, identity)
            negative = ControlSpec(
                name="negative", kind="negative",
                request=shape_identity(ctx.request(control_password, variant), tainted, control_password,
                                       control_token, exact_identity=True))
            legit = ControlSpec(
                name="legitimate", kind="legitimate",
                request=shape_identity(ctx.request(legit_password, variant), tainted, legit_password, legit_identity),
                expect_status=self.legitimate_expect())
        except Exception as exc:  # adapter cannot express this variant for the route
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        oracle = OracleSpec(kind=ORACLE_KIND, params={
            "tokens": [token, control_token, control_password, legit_password, identity, legit_identity],
            "canary_dir": ctx.canary_dir,
            "db_files": list(db_files),
            "readback_paths": list(readback),
            "controls": {"negative": {"tokens": [control_token]}},
        })
        return new_plan(ctx, verifier=self, request=attack, oracle=oracle, controls=[negative, legit],
                        shape={"payload": "canary-password", "stores": "+".join(
                            x for x in ("sqlite" if db_files else "", "readback" if readback else "") if x)})

    # -- evaluation ---------------------------------------------------------------------------
    def precheck(self, ctx: EvalContext) -> Optional[str]:
        token = (ctx.params.get("tokens") or [None])[0]
        if not token:
            return None
        hits, _ = read_stores(ctx, str(token))
        if hits:
            return "the canary %r is already stored as a password before this attempt (%s)" % (token, hits[0])
        return None

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        params = ctx.params if ctx.control is None else ctx.control_params()
        tokens = [str(t) for t in (params.get("tokens") or [])]
        token = tokens[0] if tokens else None
        if not token:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail="no token recorded"))
        hits, reachable = read_stores(ctx, token)
        if not hits:
            detail = ("the token is not stored as a password (stores read: %s)" % ", ".join(reachable)
                      if reachable else "no credential store could be read")
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail=detail,
                                                      data={"stores": reachable}))
        notes: List[str] = []
        if ctx.control is None:
            obs = ctx.observation
            if obs is None or not (obs.matched_planned_sink and obs.carries_canary):
                return EvalOutcome(False, OracleEvidence(
                    kind=ORACLE_KIND, observed=False, data={"stores": reachable, "hits": hits},
                    detail="the plaintext is stored but the planned sink did not carry this run's canary"))
            notes.append("sink at %s:%s carried the canary" % (obs.file, obs.line))
        evidence = OracleEvidence(kind=ORACLE_KIND, observed=True, data={"hits": hits, "stores": reachable},
                                  detail="stored credential equals the plaintext canary (%s)" % hits[0])
        return EvalOutcome(True, evidence, notes)


VERIFIER = PasswordVerifier()
