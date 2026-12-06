"""Browser oracle: pure helpers, the fake, the import guard and the Playwright flow (through a stub
``playwright.sync_api`` module - the real library is optional and not installed in CI)."""
from __future__ import annotations

import sys
import types

import pytest

from pyspector.verify.models import RequestSpec
from pyspector.verify.oracle import browser as b
from pyspector.verify.oracle.browser import (
    BINDING_NAME, BrowserOracle, BrowserResult, FakeBrowser, PlaywrightBrowser, allowed_origins, cookies_for_spec,
    encode_body, is_allowed_url, origin_of, payload_call, route_overrides, url_for_spec,
)

BASE = "http://127.0.0.1:5000"
ORACLE = "http://127.0.0.1:7000/cb"


# ------------------------------------------------------------------ helpers

def test_url_for_spec_builds_path_and_query():
    spec = RequestSpec(path="/search", query={"q": ["<img src=x>", "b c"], "z": ["1"]})
    assert url_for_spec(BASE + "/", spec) == BASE + "/search?q=%3Cimg%20src%3Dx%3E&q=b%20c&z=1"
    assert url_for_spec(BASE, RequestSpec(path="x")) == BASE + "/x"
    assert url_for_spec(BASE, RequestSpec(path="/a?x=1", query={"y": ["2"]})) == BASE + "/a?x=1&y=2"


def test_origin_policy_allows_only_app_and_oracle():
    origins = allowed_origins(BASE, ORACLE)
    assert origins == ["http://127.0.0.1:5000", "http://127.0.0.1:7000"]
    assert allowed_origins(BASE, BASE) == ["http://127.0.0.1:5000"] and allowed_origins(BASE) == origins[:1]
    for url in (BASE + "/x?y=1", "http://127.0.0.1:7000/cb/tok", "about:blank"):
        assert is_allowed_url(url, origins)
    for url in ("http://127.0.0.1:5001/", "http://localhost:5000/", "https://127.0.0.1:5000/", "http://evil.test/",
                "data:text/html,hi", "file:///etc/passwd", "ftp://127.0.0.1:5000/", "javascript:alert(1)",
                "http://127.0.0.1:5000@evil.test/", "http://evil.test#@127.0.0.1:5000/"):
        assert not is_allowed_url(url, origins), url


def test_origin_of_default_ports_and_ipv6():
    assert origin_of("http://Example.com/x") == "http://example.com:80"
    assert origin_of("https://example.com") == "https://example.com:443"
    assert origin_of("http://[::1]:8080/") == "http://[::1]:8080"
    assert origin_of("mailto:a@b") is None and origin_of("not a url") is None


def test_cookies_and_body_encoding():
    spec = RequestSpec(method="POST", path="/p", cookies={"sid": "abc"}, form={"a": ["1", "2"]})
    assert cookies_for_spec(spec, BASE) == [{"name": "sid", "value": "abc", "url": BASE}]
    assert encode_body(spec) == (b"a=1&a=2", "application/x-www-form-urlencoded")
    assert encode_body(RequestSpec(method="POST", json={"k": "v"})) == (b'{"k":"v"}', "application/json")
    assert encode_body(RequestSpec(method="POST", body="raw", headers={"Content-Type": "text/x"})) == (b"raw", "text/x")
    assert encode_body(RequestSpec()) is None
    body, ctype = encode_body(RequestSpec(method="POST", files={"f": {"filename": "a.txt", "content": "hi"}}))
    assert ctype.startswith("multipart/form-data; boundary=") and b'filename="a.txt"' in body and b"hi" in body


def test_route_overrides():
    assert route_overrides(RequestSpec()) == {}
    over = route_overrides(RequestSpec(method="post", json={"a": 1}, headers={"X-T": "1", "Cookie": "no", "Content-Type": "x"}))
    assert over["method"] == "POST" and over["post_data"] == b'{"a":1}'
    assert over["headers"] == {"X-T": "1", "Content-Type": "application/json"}
    assert route_overrides(RequestSpec(headers={"X-A": "1"})) == {"headers": {"X-A": "1"}}


def test_payload_call_is_a_binding_invocation_and_rejects_unsafe_tokens():
    assert payload_call("pysabc") == BINDING_NAME + '("pysabc")'
    for bad in ('x"); evil("', "", "a b", "a'b"):
        with pytest.raises(ValueError):
            payload_call(bad)


# ------------------------------------------------------------------ fake

def test_fake_browser_reports_executed_tokens_only_for_expected_ones():
    fake = FakeBrowser(executes=["pysEXEC"])
    spec = RequestSpec(path="/x", query={"q": ["v"]})
    hit = fake.visit(spec, base_url=BASE, tokens=["pysEXEC"])
    miss = fake.visit(spec, base_url=BASE, tokens=["pysOTHER"])
    assert isinstance(hit, BrowserResult) and hit.observed and hit.executed == ["pysEXEC"]
    assert not miss.observed and miss.executed == ["pysEXEC"]      # executed, but not THIS run's token
    assert [u for u, _ in fake.visits] == [BASE + "/x?q=v"] * 2


def test_fake_browser_callable_and_blocking_and_negative():
    def executes(url, spec):
        return ["tok"] if "payload" in url else []

    def sub(url, spec):
        return ["http://evil.test/steal", ORACLE + "/ok", BASE + "/static.js"]
    fake = FakeBrowser(executes=executes, subrequests=sub)
    r1 = fake.visit(RequestSpec(path="/payload"), base_url=BASE, tokens=["tok"], oracle_url=ORACLE)
    r2 = fake.visit(RequestSpec(path="/benign"), base_url=BASE, tokens=["tok"], oracle_url=ORACLE)
    assert r1.observed and not r2.observed
    assert r1.blocked == ["http://evil.test/steal"]


def test_fake_browser_unavailable_and_lifecycle():
    fake = FakeBrowser(is_available=False, reason="no chromium")
    assert not fake.available() and fake.unavailable_reason() == "no chromium"
    r = fake.visit(RequestSpec(), base_url=BASE, tokens=["t"])
    assert r.available is False and not r.observed and r.error == "no chromium" and fake.visits == []
    with FakeBrowser() as f:
        assert isinstance(f, BrowserOracle) and f.available() and f.unavailable_reason() == ""
    assert f.closed


# ------------------------------------------------------------------ import guard

def test_playwright_unavailable_when_package_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "playwright", None)          # makes `import playwright` fail
    monkeypatch.delitem(sys.modules, "playwright.sync_api", raising=False)
    pb = PlaywrightBrowser()
    assert pb.available() is False
    assert "not installed" in pb.unavailable_reason()
    res = pb.visit(RequestSpec(path="/x"), base_url=BASE, tokens=["t"])
    assert res.available is False and not res.observed and "not installed" in res.error


def test_default_browser_is_a_playwright_oracle_that_reports_availability_honestly():
    br = b.default_browser()
    assert isinstance(br, PlaywrightBrowser) and isinstance(br.available(), bool)


# ------------------------------------------------------------------ Playwright flow through a stub

class _Req:
    def __init__(self, url, nav=False):
        self.url = url
        self._nav = nav

    def is_navigation_request(self):
        return self._nav


class _Route:
    def __init__(self, request):
        self.request = request
        self.action = None
        self.kwargs = None

    def abort(self):
        self.action = "abort"

    def continue_(self, **kw):
        self.action, self.kwargs = "continue", kw


class _Dialog:
    def __init__(self, message):
        self.message = message
        self.dismissed = False

    def dismiss(self):
        self.dismissed = True


class _Page:
    def __init__(self, ctx):
        self.ctx = ctx
        self.url = ""
        self.handlers = {}
        self.waited = None

    def on(self, name, fn):
        self.handlers[name] = fn

    def goto(self, url, wait_until=None, timeout=None):
        self.url = url
        script = self.ctx.script
        # the navigation request and the sub-requests pass through the route handler like in a browser
        nav = _Route(_Req(url, nav=True))
        self.ctx.route_handler(nav)
        self.ctx.routes.append(nav)
        for sub in script.get("subrequests", []):
            r = _Route(_Req(sub))
            self.ctx.route_handler(r)
            self.ctx.routes.append(r)
        for token in script.get("binding_calls", []):
            self.ctx.functions[BINDING_NAME](token)
        for msg in script.get("dialogs", []):
            d = _Dialog(msg)
            self.handlers["dialog"](d)
        if script.get("raise"):
            raise TimeoutError("Timeout 1000ms exceeded.\nCall log: ...")
        self.handlers["console"](types.SimpleNamespace(text="hello console"))
        return types.SimpleNamespace(status=script.get("status", 200))

    def wait_for_timeout(self, ms):
        self.waited = ms


class _Context:
    def __init__(self, script, kwargs):
        self.script, self.kwargs = script, kwargs
        self.routes, self.functions, self.cookies, self.timeouts = [], {}, [], {}
        self.route_handler = None

    def set_default_timeout(self, ms):
        self.timeouts["default"] = ms

    def set_default_navigation_timeout(self, ms):
        self.timeouts["nav"] = ms

    def expose_function(self, name, fn):
        self.functions[name] = fn

    def add_cookies(self, cookies):
        self.cookies.extend(cookies)

    def route(self, pattern, handler):
        self.route_handler = handler

    def new_page(self):
        self.page = _Page(self)
        return self.page


class _Browser:
    def __init__(self, stub):
        self.stub, self.closed = stub, False

    def new_context(self, **kw):
        self.ctx = _Context(self.stub.script, kw)
        self.stub.contexts.append(self.ctx)
        return self.ctx

    def close(self):
        self.closed = True


class _Chromium:
    def __init__(self, stub):
        self.stub = stub

    @property
    def executable_path(self):
        return self.stub.executable

    def launch(self, **kw):
        self.stub.launch_kwargs = kw
        self.stub.browser = _Browser(self.stub)
        return self.stub.browser


class _PW:
    def __init__(self, stub):
        self.chromium = _Chromium(stub)
        self.stub = stub

    def stop(self):
        self.stub.stopped += 1


class _Stub:
    def __init__(self, script=None, executable=__file__):
        self.script = script or {}
        self.executable = executable
        self.contexts = []
        self.stopped = 0
        self.launch_kwargs = None
        self.browser = None

    def sync_playwright(self):
        stub = self
        return types.SimpleNamespace(start=lambda: _PW(stub))


@pytest.fixture
def stub_playwright(monkeypatch):
    def install(script=None, executable=__file__):
        stub = _Stub(script, executable)
        monkeypatch.setattr(b, "_import_playwright", lambda: stub)
        return stub
    return install


def test_playwright_flow_records_binding_tokens_and_isolates_origins(stub_playwright):
    stub = stub_playwright({"binding_calls": ["pysEXEC"], "subrequests": ["http://evil.test/x", ORACLE + "/hit"]})
    pb = PlaywrightBrowser(chromium_args=["--no-sandbox"])
    spec = RequestSpec(method="POST", path="/comment", form={"c": ["<script>x</script>"]}, cookies={"sid": "s1"})
    res = pb.visit(spec, base_url=BASE, tokens=["pysEXEC"], oracle_url=ORACLE, timeout_s=3, settle_ms=250)
    assert res.available and res.observed and res.executed == ["pysEXEC"] and res.error is None
    assert res.status == 200 and res.final_url == BASE + "/comment" and res.console == ["hello console"]
    assert res.blocked == ["http://evil.test/x"]
    ctx = stub.contexts[0]
    assert ctx.cookies == [{"name": "sid", "value": "s1", "url": BASE}]
    assert ctx.kwargs["service_workers"] == "block" and ctx.kwargs["accept_downloads"] is False
    assert ctx.timeouts == {"default": 3000, "nav": 3000} and ctx.page.waited == 250
    nav, evil, oracle = ctx.routes
    assert nav.action == "continue" and nav.kwargs["method"] == "POST" and nav.kwargs["post_data"] == b"c=%3Cscript%3Ex%3C%2Fscript%3E"
    assert evil.action == "abort" and oracle.action == "continue" and oracle.kwargs == {}
    assert stub.launch_kwargs["headless"] is True and stub.launch_kwargs["args"] == ["--no-sandbox"]
    assert stub.browser.closed and stub.stopped >= 2   # one probe in available(), one for the visit


def test_playwright_negative_no_execution_means_not_observed(stub_playwright):
    stub_playwright({})
    res = PlaywrightBrowser().visit(RequestSpec(path="/x"), base_url=BASE, tokens=["pysEXEC"])
    assert res.available and not res.observed and res.executed == [] and res.error is None


def test_playwright_other_tokens_do_not_count_but_dialog_with_expected_token_does(stub_playwright):
    stub_playwright({"binding_calls": ["someone-elses-token"], "dialogs": ["hello pysDLG world", "unrelated"]})
    res = PlaywrightBrowser().visit(RequestSpec(path="/x"), base_url=BASE, tokens=["pysDLG"])
    assert res.observed and res.executed == ["someone-elses-token", "pysDLG"] and len(res.dialogs) == 2
    stub_playwright({"binding_calls": ["someone-elses-token"]})
    assert not PlaywrightBrowser().visit(RequestSpec(path="/x"), base_url=BASE, tokens=["pysDLG"]).observed


def test_playwright_errors_are_reported_and_browser_still_closed(stub_playwright):
    stub = stub_playwright({"raise": True})
    res = PlaywrightBrowser().visit(RequestSpec(path="/x"), base_url=BASE, tokens=["t"])
    assert not res.observed and res.error.startswith("TimeoutError: Timeout 1000ms exceeded.")
    assert "Call log" not in res.error and stub.browser.closed


def test_playwright_missing_browser_binary_is_unavailable(stub_playwright, tmp_path):
    stub_playwright({}, executable=str(tmp_path / "no-chromium"))
    pb = PlaywrightBrowser()
    assert pb.available() is False and "chromium is not installed" in pb.unavailable_reason()
    res = pb.visit(RequestSpec(path="/x"), base_url=BASE, tokens=["t"])
    assert res.available is False and not res.observed


def test_playwright_that_cannot_start_is_unavailable(monkeypatch):
    class Broken:
        def sync_playwright(self):
            raise RuntimeError("cannot start driver\nmore")
    monkeypatch.setattr(b, "_import_playwright", lambda: Broken())
    pb = PlaywrightBrowser()
    assert not pb.available() and "cannot start driver" in pb.unavailable_reason()
