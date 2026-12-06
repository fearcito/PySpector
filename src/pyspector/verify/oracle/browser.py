"""Browser oracle for XSS: does an injected script really execute in an isolated browser?

Purpose
    ``BrowserOracle`` is the seam the xss family verifier drives.  ``PlaywrightBrowser`` opens the page
    for a :class:`~pyspector.verify.models.RequestSpec` in headless Chromium and reports which payload
    tokens executed; ``FakeBrowser`` is the deterministic stand-in for unit tests; when Playwright or its
    browser is missing ``available()`` is False and the verifier must report ``inconclusive`` (never a
    guess, never ``verified``).

How a payload proves execution
    The payload calls the exposed binding ``pyspector_xss("<token>")`` (see :func:`payload_call`), e.g.
    ``<img src=x onerror=pyspector_xss("pysabc123")>``.  The binding is registered through
    ``context.expose_function`` so only the Python side can record tokens; page text that merely
    *contains* the string never counts.  A JavaScript ``alert/confirm/prompt`` whose message contains an
    expected token is also counted (the dialog is dismissed).

Isolation (invariants)
    * a fresh browser context per visit, service workers blocked, downloads disabled;
    * route interception: only the app origin and the oracle origin are reachable (``about:blank`` is
      allowed); every other request is aborted and listed in ``BrowserResult.blocked``;
    * bounded time: ``timeout_s`` bounds launch/navigation, ``settle_ms`` the wait for deferred
      scripts; the browser is always closed in ``finally``;
    * non-GET specs are sent by overriding the navigation request (method/body/headers) - cookies from
      the spec are installed for the app origin.

Integration steps (not exercised by unit tests - Playwright is optional and not installed in CI)
    1. ``pip install playwright`` and ``python -m playwright install chromium`` (add
       ``--with-deps`` on Linux).  In Docker, run the browser in the oracle/driver container that is
       attached to the internal network; pass ``chromium_args=["--no-sandbox"]`` only when running as
       root inside that disposable container.
    2. ``browser = PlaywrightBrowser()``; check ``browser.available()`` / ``browser.unavailable_reason()``.
    3. ``result = browser.visit(spec, base_url="http://app:8000", tokens=[token], oracle_url=...)``;
       ``result.observed`` is True iff an expected token executed.
    4. ``base_url`` must be reachable from the browser process; the oracle URL (if any) is the second
       and only other allowed origin.
"""
from __future__ import annotations

import json
import os
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import quote, urlencode, urlsplit

from pyspector.verify.models import RequestSpec

BINDING_NAME = "pyspector_xss"
_MULTIPART_BOUNDARY = "pyspector-boundary-7d3f"


def payload_call(token: str) -> str:
    """JavaScript expression that records ``token`` through the exposed binding."""
    if not re.match(r"^[A-Za-z0-9_\-]+$", token or ""):
        raise ValueError("token must be alphanumeric: %r" % (token,))
    return '%s("%s")' % (BINDING_NAME, token)


# --------------------------------------------------------------------------------------------
# pure helpers (unit-tested without a browser)
# --------------------------------------------------------------------------------------------

def url_for_spec(base_url: str, spec: RequestSpec) -> str:
    """Absolute URL of ``spec`` under ``base_url`` (path as given, query appended)."""
    url = base_url.rstrip("/") + (spec.path if spec.path.startswith("/") else "/" + spec.path)
    if spec.query:
        pairs = [(k, v) for k, vals in spec.query.items() for v in vals]
        url += ("&" if "?" in url else "?") + urlencode(pairs, quote_via=quote)
    return url


def origin_of(url: str) -> Optional[str]:
    """``scheme://host[:port]`` (lower case, default ports kept explicit), None for non-http(s)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    port = parts.port or (443 if parts.scheme == "https" else 80)
    host = parts.hostname.lower()
    if ":" in host:
        host = "[%s]" % host
    return "%s://%s:%d" % (parts.scheme, host, port)


def allowed_origins(base_url: str, oracle_url: Optional[str] = None) -> List[str]:
    """The app origin plus (optionally) the oracle origin."""
    out: List[str] = []
    for u in (base_url, oracle_url):
        if u:
            o = origin_of(u)
            if o and o not in out:
                out.append(o)
    return out


def is_allowed_url(url: str, origins: Sequence[str]) -> bool:
    """Request policy: only ``origins`` and ``about:blank``."""
    if url == "about:blank":
        return True
    o = origin_of(url)
    return o is not None and o in origins


def cookies_for_spec(spec: RequestSpec, base_url: str) -> List[Dict[str, str]]:
    """Playwright cookie dicts for the app origin."""
    return [{"name": k, "value": v, "url": base_url} for k, v in spec.cookies.items()]


def encode_body(spec: RequestSpec) -> Optional[Tuple[bytes, str]]:
    """``(body, content_type)`` of a non-GET spec, or None when it carries no body."""
    if spec.json is not None:
        return json.dumps(spec.json, separators=(",", ":")).encode("utf-8"), "application/json"
    if spec.form is not None:
        pairs = [(k, v) for k, vals in spec.form.items() for v in vals]
        return urlencode(pairs).encode("utf-8"), "application/x-www-form-urlencoded"
    if spec.files is not None:
        chunks: List[bytes] = []
        for name, part in spec.files.items():
            chunks.append(("--%s\r\nContent-Disposition: form-data; name=\"%s\"; filename=\"%s\"\r\n"
                           "Content-Type: %s\r\n\r\n" % (
                               _MULTIPART_BOUNDARY, name, part.get("filename", name),
                               part.get("content_type", "application/octet-stream"))).encode("utf-8")
                          + str(part.get("content", "")).encode("utf-8") + b"\r\n")
        chunks.append(("--%s--\r\n" % _MULTIPART_BOUNDARY).encode("utf-8"))
        return b"".join(chunks), "multipart/form-data; boundary=%s" % _MULTIPART_BOUNDARY
    if spec.body is not None:
        return spec.body.encode("utf-8"), spec.headers.get("Content-Type", "text/plain")
    return None


def route_overrides(spec: RequestSpec) -> Dict[str, Any]:
    """Keyword arguments for ``route.continue_`` so the navigation uses the spec's method/body/headers.

    Empty for a plain GET without custom headers.  Cookies are handled by the browser context.
    """
    over: Dict[str, Any] = {}
    method = spec.method.upper()
    if method != "GET":
        over["method"] = method
    headers = {k: v for k, v in spec.headers.items() if k.lower() not in ("cookie", "host", "content-length")}
    body = encode_body(spec) if method != "GET" else None
    if body is not None:
        over["post_data"] = body[0]
        headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        headers["Content-Type"] = body[1]
    if headers:
        over["headers"] = headers
    return over


# --------------------------------------------------------------------------------------------
# interface
# --------------------------------------------------------------------------------------------

@dataclass
class BrowserResult:
    """What one page visit showed."""

    available: bool = True
    executed: List[str] = field(default_factory=list)   # tokens recorded through the binding / dialogs, in order
    observed: bool = False                               # an EXPECTED token executed
    status: Optional[int] = None
    final_url: str = ""
    blocked: List[str] = field(default_factory=list)     # URLs aborted by the origin policy
    dialogs: List[str] = field(default_factory=list)
    console: List[str] = field(default_factory=list)
    error: Optional[str] = None
    duration_s: float = 0.0


class BrowserOracle(ABC):
    """Interface of the XSS execution oracle."""

    name = "browser"

    @abstractmethod
    def available(self) -> bool:
        """True when a visit can really be performed."""

    def unavailable_reason(self) -> str:
        return "" if self.available() else "browser oracle unavailable"

    @abstractmethod
    def visit(self, spec: RequestSpec, *, base_url: str, tokens: Sequence[str],
              oracle_url: Optional[str] = None, timeout_s: float = 10.0,
              settle_ms: int = 500) -> BrowserResult:
        """Open ``spec`` under ``base_url`` and report which of ``tokens`` executed."""

    def close(self) -> None:
        """Release resources (idempotent)."""

    def __enter__(self) -> "BrowserOracle":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


# --------------------------------------------------------------------------------------------
# Playwright implementation
# --------------------------------------------------------------------------------------------

def _import_playwright() -> Any:
    """Import ``playwright.sync_api`` (separate function so tests can simulate its absence)."""
    from playwright import sync_api  # type: ignore[import-not-found]
    return sync_api


class PlaywrightBrowser(BrowserOracle):
    """Headless Chromium through Playwright's sync API (optional dependency)."""

    name = "playwright"

    def __init__(self, chromium_args: Sequence[str] = (), launch_timeout_s: float = 20.0) -> None:
        self._args = list(chromium_args)
        self._launch_timeout_ms = int(launch_timeout_s * 1000)
        self._available: Optional[bool] = None
        self._reason = ""

    # -- availability -------------------------------------------------------------------------
    def available(self) -> bool:
        if self._available is not None:
            return self._available
        try:
            api = _import_playwright()
        except Exception:
            self._available, self._reason = False, "playwright is not installed"
            return False
        try:
            pw = api.sync_playwright().start()
            try:
                path = pw.chromium.executable_path
            finally:
                pw.stop()
            if not path or not os.path.exists(path):
                self._available, self._reason = False, "playwright chromium is not installed (run: playwright install chromium)"
                return False
        except Exception as exc:
            self._available, self._reason = False, "playwright cannot start: %s" % (str(exc).splitlines() or [type(exc).__name__])[0]
            return False
        self._available, self._reason = True, ""
        return True

    def unavailable_reason(self) -> str:
        self.available()
        return self._reason

    # -- visit --------------------------------------------------------------------------------
    def visit(self, spec: RequestSpec, *, base_url: str, tokens: Sequence[str],
              oracle_url: Optional[str] = None, timeout_s: float = 10.0,
              settle_ms: int = 500) -> BrowserResult:
        started = time.monotonic()
        result = BrowserResult()
        if not self.available():
            result.available = False
            result.error = self._reason
            return result
        api = _import_playwright()
        origins = allowed_origins(base_url, oracle_url)
        url = url_for_spec(base_url, spec)
        overrides = route_overrides(spec)
        timeout_ms = max(1000, int(timeout_s * 1000))
        wanted = [t for t in tokens if t]

        def record(token: Any = None, *_: Any) -> None:
            result.executed.append(str(token))

        def on_route(route: Any) -> None:
            request = route.request
            if not is_allowed_url(request.url, origins):
                result.blocked.append(request.url)
                route.abort()
                return
            if request.url == url and request.is_navigation_request() and overrides:
                route.continue_(**overrides)
            else:
                route.continue_()

        def on_dialog(dialog: Any) -> None:
            message = str(dialog.message)
            result.dialogs.append(message[:200])
            for t in wanted:
                if t in message:
                    result.executed.append(t)
            dialog.dismiss()

        pw = None
        browser = None
        try:
            pw = api.sync_playwright().start()
            browser = pw.chromium.launch(headless=True, args=self._args, timeout=self._launch_timeout_ms)
            context = browser.new_context(java_script_enabled=True, accept_downloads=False,
                                          service_workers="block")
            context.set_default_timeout(timeout_ms)
            context.set_default_navigation_timeout(timeout_ms)
            context.expose_function(BINDING_NAME, record)
            cookies = cookies_for_spec(spec, base_url)
            if cookies:
                context.add_cookies(cookies)
            context.route("**/*", on_route)
            page = context.new_page()
            page.on("dialog", on_dialog)
            page.on("console", lambda msg: result.console.append(str(msg.text)[:200])
                    if len(result.console) < 50 else None)
            response = page.goto(url, wait_until="load", timeout=timeout_ms)
            if response is not None:
                result.status = response.status
            page.wait_for_timeout(max(0, min(int(settle_ms), timeout_ms)))
            result.final_url = page.url
        except Exception as exc:
            result.error = "%s: %s" % (type(exc).__name__, (str(exc).splitlines() or [""])[0][:200])
        finally:
            for closer in (browser, pw):
                try:
                    if closer is not None:
                        (closer.close if closer is browser else closer.stop)()
                except Exception:
                    pass
        result.observed = any(t in result.executed for t in wanted)
        result.duration_s = time.monotonic() - started
        return result


# --------------------------------------------------------------------------------------------
# fake for tests
# --------------------------------------------------------------------------------------------

class FakeBrowser(BrowserOracle):
    """Deterministic in-memory oracle: ``executes`` decides which tokens "run" for a visit.

    ``executes`` is either a list of tokens executed on every visit or a callable
    ``(url, spec) -> Iterable[str]``.  Visits are recorded in ``visits`` and the same origin policy
    helpers as the real implementation are applied to ``requests`` the callable may declare via
    ``subrequests`` (``(url, spec) -> Iterable[str]``), so tests can check blocking behaviour.
    """

    name = "fake"

    def __init__(self, executes: Any = (), *, is_available: bool = True, reason: str = "fake browser disabled",
                 subrequests: Optional[Callable[[str, RequestSpec], Iterable[str]]] = None,
                 error: Optional[str] = None) -> None:
        self._executes = executes
        self._available = is_available
        self._reason = reason
        self._subrequests = subrequests
        self._error = error
        self.visits: List[Tuple[str, RequestSpec]] = []
        self.closed = False

    def available(self) -> bool:
        return self._available

    def unavailable_reason(self) -> str:
        return "" if self._available else self._reason

    def visit(self, spec: RequestSpec, *, base_url: str, tokens: Sequence[str],
              oracle_url: Optional[str] = None, timeout_s: float = 10.0,
              settle_ms: int = 500) -> BrowserResult:
        if not self._available:
            return BrowserResult(available=False, error=self._reason)
        url = url_for_spec(base_url, spec)
        self.visits.append((url, spec))
        result = BrowserResult(final_url=url, status=200, error=self._error)
        origins = allowed_origins(base_url, oracle_url)
        if self._subrequests is not None:
            for sub in self._subrequests(url, spec):
                if not is_allowed_url(sub, origins):
                    result.blocked.append(sub)
        ran = self._executes(url, spec) if callable(self._executes) else self._executes
        result.executed = [str(t) for t in ran]
        wanted = [t for t in tokens if t]
        result.observed = any(t in result.executed for t in wanted)
        return result

    def close(self) -> None:
        self.closed = True


def default_browser() -> BrowserOracle:
    """The real browser oracle (callers must check ``available()``)."""
    return PlaywrightBrowser()
