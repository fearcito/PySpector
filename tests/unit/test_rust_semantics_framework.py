"""Static framework / route / auth / request-input inference (Flask, FastAPI/Starlette, Django/DRF, aiohttp).

Every handler under test contains a call ``marker()`` that a test-only AST rule matches, so each one
yields an AST-kind finding whose ``semantic_json`` describes the *enclosing handler* regardless of
what the taint engine can prove.  Sources are inline (relative file names, no repository code runs).
"""
from __future__ import annotations

import ast
import json
import tempfile
import warnings
from typing import Any, Dict

import pytest

from pyspector._rust_core import run_scan
from pyspector.cli import AstEncoder
from pyspector.config import get_default_rules

MARKER_RULE = '\n[[rule]]\nid = "T_MARK"\ndescription = "marker"\nseverity = "Low"\nast_match = "Call(func.id=marker)"\n'


def _encode(src: str) -> str:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore")
        return json.dumps(ast.parse(src), cls=AstEncoder)


def handlers(files: Dict[str, str]) -> Dict[str, Dict[str, Any]]:
    """qualname -> semantic payload of the marker finding inside that function."""
    data = [{"file_path": n, "content": c, "ast_json": _encode(c)} for n, c in files.items()]
    with tempfile.TemporaryDirectory(prefix="pys_fw_") as root:
        issues = run_scan(root, get_default_rules() + MARKER_RULE, {"exclude": []}, data)
    out: Dict[str, Dict[str, Any]] = {}
    for i in issues:
        if i.rule_id == "T_MARK":
            d = json.loads(i.semantic_json)
            assert d["kind"] == "ast"
            out[d["function"]["qualname"]] = d
    return out


def route(d: Dict[str, Any]) -> Dict[str, Any]:
    return d["framework"]["route"] or {}


def inputs(d: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {f'{i["location"]}:{i["name"]}': i for i in d["inputs"]["names"]}


# =============================================================================================
# Flask
# =============================================================================================

FLASK = '''
from flask import Blueprint, Flask, request
from flask.views import MethodView
from flask_login import login_required
from flask_jwt_extended import jwt_required

app = Flask(__name__)
api = Blueprint("api", __name__, url_prefix="/api")
admin = Blueprint("admin", __name__, url_prefix="/ignored")
plain = Blueprint("plain", __name__)


@api.route("/users/<int:uid>/<slug>", methods=["GET", "POST"])
def user(uid, slug):
    marker()


@admin.get("/panel")
def panel():
    marker()


@plain.route("/p")
def plain_view():
    marker()


@app.post("/items")
def create_item():
    marker()


@app.route("/default-method")
def default_method():
    marker()


@app.route("/secure")
@login_required
def secure():
    marker()


@app.route("/jwt")
@jwt_required()
def jwt_view():
    marker()


@app.route("/reads", methods=["POST"])
def reads():
    a = request.args.get("a")
    b = request.args["b"]
    c = request.form.get("c", "dflt")
    d = request.headers.get("X-Token")
    e = request.cookies.get("sid")
    f = request.files["upload"]
    payload = request.get_json()
    k = payload["k"]
    marker()


def legacy():
    marker()


class Items(MethodView):
    def get(self):
        marker()

    def post(self):
        marker()


app.register_blueprint(api)
app.register_blueprint(admin, url_prefix="/v2")
app.register_blueprint(plain, url_prefix="/plain")
app.add_url_rule("/legacy", view_func=legacy, methods=["POST"])
app.add_url_rule("/items-class", view_func=Items.as_view("items"))
'''


@pytest.fixture(scope="module")
def flask() -> Dict[str, Dict[str, Any]]:
    return handlers({"app.py": FLASK})


def test_flask_blueprint_prefix_methods_and_path_params(flask) -> None:
    d = flask["user"]
    assert d["framework"]["name"] == "flask"
    assert route(d)["path"] == "/api/users/<int:uid>/<slug>"
    assert route(d)["methods"] == ["GET", "POST"]
    assert route(d)["decorator"] == 'api.route("/users/<int:uid>/<slug>", methods=["GET", "POST"])'
    ins = inputs(d)
    assert ins["path:uid"]["required"] is True and ins["path:slug"]["required"] is True


def test_flask_registration_prefix_overrides_blueprint_prefix(flask) -> None:
    assert route(flask["panel"])["path"] == "/v2/panel" and route(flask["panel"])["methods"] == ["GET"]
    assert route(flask["plain_view"])["path"] == "/plain/p"


def test_flask_method_shortcuts_and_default_method(flask) -> None:
    assert route(flask["create_item"])["methods"] == ["POST"]
    assert route(flask["default_method"])["methods"] == ["GET"]


def test_flask_auth_decorators(flask) -> None:
    for name, mech in (("secure", "login_required"), ("jwt_view", "jwt_required")):
        auth = flask[name]["framework"]["auth"]
        assert auth["required"] is True and mech in auth["mechanisms"], name
        assert any(mech in e for e in auth["evidence"])
    assert flask["user"]["framework"]["auth"]["required"] is None  # unknown, never guessed


def test_flask_request_inputs_with_required_and_default(flask) -> None:
    ins = inputs(flask["reads"])
    assert ins["query:a"]["required"] is False and ins["query:b"]["required"] is True
    assert ins["form:c"]["required"] is False and ins["form:c"]["default"] == "dflt"
    assert ins["header:X-Token"]["required"] is False
    assert "cookie:sid" in ins and "file:upload" in ins
    assert ins["json:k"]["required"] is True  # payload["k"] on `request.get_json()`


def test_flask_add_url_rule_function_and_method_view(flask) -> None:
    assert route(flask["legacy"])["path"] == "/legacy" and route(flask["legacy"])["methods"] == ["POST"]
    assert route(flask["legacy"])["decorator"] is None
    assert flask["legacy"]["framework"]["evidence"][0].startswith("app.py:")
    assert route(flask["Items.get"]) == {"path": "/items-class", "methods": ["GET"], "decorator": None, "handler": "Items.get"}
    assert route(flask["Items.post"])["methods"] == ["POST"]


# =============================================================================================
# FastAPI / Starlette
# =============================================================================================

FASTAPI = '''
from typing import Optional
from fastapi import APIRouter, Body, Cookie, Depends, FastAPI, File, Form, Header, Query, Request, UploadFile
from fastapi.security import HTTPBearer, OAuth2PasswordBearer
from pydantic import BaseModel
from starlette.applications import Starlette
from starlette.routing import Mount, Route

app = FastAPI()
router = APIRouter(prefix="/items")
secure = APIRouter(prefix="/secure", dependencies=[Depends(HTTPBearer())])
oauth2 = OAuth2PasswordBearer(tokenUrl="token")


class Job(BaseModel):
    name: str
    command: str
    retries: int = 3
    note: Optional[str] = None


def current_user(token: str = Depends(oauth2)):
    return token


def helper_dep():
    return 1


@router.get("/{item_id}")
async def read_item(item_id: str, q: Optional[str] = None, limit: int = 10, flag: bool = Query(False), must: str = Query(...)):
    marker()


@router.post("/job")
def make_job(job: Job, x_trace_id: str = Header(None), session: str = Cookie("s"), who: str = Depends(current_user)):
    marker()


@app.post("/form")
def form_view(username: str = Form(...), upload: UploadFile = File(...)):
    marker()


@app.api_route("/multi", methods=["GET", "POST"])
def multi():
    marker()


@secure.get("/s")
def secured():
    marker()


@app.get("/dep")
def dep_view(u=Depends(current_user)):
    marker()


@app.get("/plain-dep")
def plain_dep(v=Depends(helper_dep)):
    marker()


@app.post("/body")
def body_view(payload: dict = Body(...)):
    marker()


async def star_home(request: Request):
    q = request.query_params.get("q")
    h = request.headers["x-key"]
    marker()


async def star_post(request: Request):
    marker()


star = Starlette(routes=[Route("/star", star_home), Mount("/api", routes=[Route("/post", star_post, methods=["POST"])])])
app.include_router(router, prefix="/v1")
app.include_router(secure)
'''


@pytest.fixture(scope="module")
def fastapi() -> Dict[str, Dict[str, Any]]:
    return handlers({"main.py": FASTAPI})


def test_fastapi_router_and_include_prefixes(fastapi) -> None:
    d = fastapi["read_item"]
    assert d["framework"]["name"] == "fastapi"
    assert route(d)["path"] == "/v1/items/{item_id}" and route(d)["methods"] == ["GET"]
    assert d["function"]["is_async"] is True
    assert route(fastapi["make_job"])["path"] == "/v1/items/job"
    assert route(fastapi["multi"])["methods"] == ["GET", "POST"]


def test_fastapi_parameter_locations_required_and_defaults(fastapi) -> None:
    ins = inputs(fastapi["read_item"])
    assert ins["path:item_id"]["required"] is True
    assert ins["query:q"]["required"] is False
    assert ins["query:limit"]["default"] == "10" and ins["query:limit"]["required"] is False
    assert ins["query:flag"]["default"] == "False"
    assert ins["query:must"]["required"] is True


def test_fastapi_body_model_fields_header_alias_cookie_depends_skipped(fastapi) -> None:
    ins = inputs(fastapi["make_job"])
    assert ins["json:command"]["required"] is True and ins["json:retries"]["default"] == "3"
    assert ins["json:note"]["required"] is False
    assert "header:x-trace-id" in ins
    assert ins["cookie:session"]["default"] == "s"
    assert not any(i["name"] == "who" for i in fastapi["make_job"]["inputs"]["names"])  # Depends() is not an input
    form = inputs(fastapi["form_view"])
    assert form["form:username"]["required"] is True and "file:upload" in form
    assert "json:payload" in inputs(fastapi["body_view"])


def test_fastapi_auth_from_dependencies(fastapi) -> None:
    assert fastapi["make_job"]["framework"]["auth"]["required"] is True       # Depends(current_user) -> OAuth2 scheme
    assert fastapi["dep_view"]["framework"]["auth"]["required"] is True
    assert fastapi["secured"]["framework"]["auth"]["required"] is True        # router-level dependencies=[...]
    assert any("HTTPBearer" in m for m in fastapi["secured"]["framework"]["auth"]["mechanisms"])
    assert fastapi["plain_dep"]["framework"]["auth"]["required"] is None      # an ordinary dependency
    assert fastapi["multi"]["framework"]["auth"]["required"] is None


def test_starlette_routes_mount_and_request_reads(fastapi) -> None:
    home = fastapi["star_home"]
    assert home["framework"]["name"] == "starlette"
    assert route(home)["path"] == "/star"
    ins = inputs(home)
    assert "query:q" in ins and "header:x-key" in ins
    post = fastapi["star_post"]
    assert route(post)["path"] == "/api/post" and route(post)["methods"] == ["POST"]


# =============================================================================================
# Django / DRF
# =============================================================================================

DJ_VIEWS = '''
from django.contrib.auth.decorators import login_required, permission_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.views import View
from django.views.decorators.http import require_POST, require_http_methods
from rest_framework import permissions, viewsets
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView


def home(request):
    marker()


@require_POST
def submit(request):
    marker()


@login_required
@require_http_methods(["GET", "PUT"])
def edit(request, pk):
    marker()


@permission_required("shop.change_item")
def perm(request):
    marker()


def reads(request):
    a = request.GET.get("a")
    b = request.POST["b"]
    c = request.COOKIES.get("c")
    d = request.META.get("HTTP_X_KEY")
    e = request.FILES["f"]
    marker()


class Page(View):
    def get(self, request):
        marker()

    def post(self, request):
        marker()


class Panel(LoginRequiredMixin, View):
    def get(self, request, section):
        marker()


class Open(APIView):
    permission_classes = [permissions.AllowAny]

    def get(self, request):
        marker()


class Closed(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        d = request.data.get("d")
        q = request.query_params.get("q")
        marker()


class TaskViewSet(viewsets.ViewSet):
    permission_classes = (IsAuthenticated,)

    def list(self, request):
        marker()

    def retrieve(self, request, pk=None):
        marker()

    def destroy(self, request, pk=None):
        marker()

    @action(detail=True, methods=["post"], url_path="go")
    def trigger(self, request, pk=None):
        marker()

    @action(detail=False)
    def stats(self, request):
        marker()


@api_view(["POST", "PUT"])
@permission_classes([IsAuthenticated])
def hook(request):
    marker()


@api_view(["GET"])
def public_hook(request, name):
    marker()
'''

DJ_SHOP_URLS = '''
from django.urls import path, re_path
from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("submit/", views.submit),
    path("items/<int:pk>/edit/", views.edit),
    re_path(r"^legacy/(?P<year>[0-9]{4})/$", views.perm),
    path("reads/", views.reads),
    path("page/", views.Page.as_view()),
    path("panel/<str:section>/", views.Panel.as_view()),
    path("open/", views.Open.as_view()),
    path("closed/", views.Closed.as_view()),
    path("hook/", views.hook),
    path("pub/<str:name>/", views.public_hook),
]
'''

DJ_API_URLS = '''
from django.urls import include, path
from rest_framework.routers import DefaultRouter
from .views import TaskViewSet

router = DefaultRouter()
router.register(r"tasks", TaskViewSet, basename="task")

urlpatterns = [path("v2/", include(router.urls))]
'''

DJ_ROOT_URLS = '''
from django.urls import include, path

urlpatterns = [
    path("shop/", include("shop.urls")),
    path("api/", include("shop.api_urls")),
]
'''


@pytest.fixture(scope="module")
def django() -> Dict[str, Dict[str, Any]]:
    return handlers({
        "shop/views.py": DJ_VIEWS,
        "shop/urls.py": DJ_SHOP_URLS,
        "shop/api_urls.py": DJ_API_URLS,
        "proj/urls.py": DJ_ROOT_URLS,
    })


def test_django_urlconf_resolution_with_include_prefixes(django) -> None:
    assert route(django["home"])["path"] == "/shop/"
    assert route(django["submit"])["path"] == "/shop/submit/"
    assert route(django["edit"])["path"] == "/shop/items/<int:pk>/edit/"
    assert route(django["perm"])["path"] == "/shop/legacy/(?P<year>[0-9]{4})/"
    assert django["home"]["framework"]["name"] == "django"
    assert django["home"]["framework"]["evidence"][0].startswith("urls.py:")


def test_django_methods_from_decorators(django) -> None:
    assert route(django["submit"])["methods"] == ["POST"]
    assert route(django["edit"])["methods"] == ["GET", "PUT"]
    assert route(django["home"])["methods"] == []  # unrestricted: unknown, not guessed


def test_django_auth_decorators_and_mixins(django) -> None:
    assert django["edit"]["framework"]["auth"]["required"] is True
    assert "login_required" in django["edit"]["framework"]["auth"]["mechanisms"]
    assert django["perm"]["framework"]["auth"]["required"] is True
    assert django["Panel.get"]["framework"]["auth"]["required"] is True
    assert "LoginRequiredMixin" in django["Panel.get"]["framework"]["auth"]["mechanisms"]
    assert django["home"]["framework"]["auth"]["required"] is None


def test_django_request_inputs(django) -> None:
    ins = inputs(django["reads"])
    assert ins["query:a"]["required"] is False and ins["form:b"]["required"] is True
    assert "cookie:c" in ins and "header:HTTP_X_KEY" in ins and "file:f" in ins
    path_ins = inputs(django["edit"])
    assert path_ins["path:pk"]["required"] is True
    assert inputs(django["Panel.get"])["path:section"]["required"] is True


def test_django_class_based_views(django) -> None:
    get, post = django["Page.get"], django["Page.post"]
    assert route(get)["path"] == "/shop/page/" and route(get)["methods"] == ["GET"]
    assert route(post)["methods"] == ["POST"]
    assert get["function"]["class"] == "Page"
    assert route(django["Panel.get"])["path"] == "/shop/panel/<str:section>/"


def test_drf_apiview_permissions_and_inputs(django) -> None:
    assert django["Open.get"]["framework"]["name"] == "drf"
    assert django["Open.get"]["framework"]["auth"]["required"] is False
    closed = django["Closed.post"]
    assert closed["framework"]["auth"]["required"] is True
    assert "permission_classes:IsAuthenticated" in closed["framework"]["auth"]["mechanisms"]
    ins = inputs(closed)
    assert "body:d" in ins and "query:q" in ins


def test_drf_function_views_api_view_and_permission_classes(django) -> None:
    hook = django["hook"]
    assert hook["framework"]["name"] == "drf"
    assert route(hook)["path"] == "/shop/hook/" and route(hook)["methods"] == ["POST", "PUT"]
    assert hook["framework"]["auth"]["required"] is True
    assert django["public_hook"]["framework"]["auth"]["required"] is None
    assert route(django["public_hook"])["path"] == "/shop/pub/<str:name>/"


def test_drf_router_viewset_actions(django) -> None:
    lst, ret, dest = django["TaskViewSet.list"], django["TaskViewSet.retrieve"], django["TaskViewSet.destroy"]
    assert route(lst)["path"] == "/api/v2/tasks/" and route(lst)["methods"] == ["GET"]
    assert route(ret)["path"] == "/api/v2/tasks/{pk}/" and route(ret)["methods"] == ["GET"]
    assert route(dest)["methods"] == ["DELETE"]
    trig = django["TaskViewSet.trigger"]
    assert route(trig)["path"] == "/api/v2/tasks/{pk}/go/" and route(trig)["methods"] == ["POST"]
    stats = django["TaskViewSet.stats"]
    assert route(stats)["path"] == "/api/v2/tasks/stats/" and route(stats)["methods"] == ["GET"]
    assert lst["framework"]["name"] == "drf"
    assert lst["framework"]["auth"]["required"] is True
    assert inputs(ret)["path:pk"]["required"] is True


def test_django_view_not_mapped_by_a_scanned_urlconf_still_reports_the_framework() -> None:
    d = handlers({"lonely/views.py": "from django.http import HttpResponse\ndef v(request):\n    marker()\n    return HttpResponse()\n"})["v"]
    assert d["framework"]["name"] == "django"
    assert route(d).get("path") is None


# =============================================================================================
# aiohttp
# =============================================================================================

AIOHTTP = '''
from aiohttp import web

routes = web.RouteTableDef()


@routes.get("/p")
async def get_p(request):
    q = request.query.get("q")
    h = request.headers.get("X-Key")
    c = request.cookies.get("sid")
    marker()


@routes.post("/items/{item_id}")
async def post_item(request):
    item_id = request.match_info["item_id"]
    form = await request.post()
    name = form["name"]
    marker()


@routes.route("PUT", "/r")
async def put_r(request):
    data = await request.json()
    k = data["k"]
    marker()


@routes.view("/v")
class V(web.View):
    async def get(self):
        marker()

    async def delete(self):
        marker()


async def g(request):
    marker()


async def d(request):
    marker()


async def w(request):
    marker()


async def w2(request):
    marker()


class VV(web.View):
    async def post(self):
        marker()


def make_app():
    app = web.Application()
    app.add_routes(routes)
    app.router.add_get("/g", g)
    app.router.add_route("DELETE", "/d", d)
    app.router.add_view("/vv", VV)
    app.add_routes([web.get("/w", w), web.post("/w2", w2)])
    return app
'''


@pytest.fixture(scope="module")
def aiohttp() -> Dict[str, Dict[str, Any]]:
    return handlers({"srv.py": AIOHTTP})


def test_aiohttp_route_table_decorators(aiohttp) -> None:
    d = aiohttp["get_p"]
    assert d["framework"]["name"] == "aiohttp"
    assert route(d) == {"path": "/p", "methods": ["GET"], "decorator": 'routes.get("/p")', "handler": "get_p"}
    assert route(aiohttp["post_item"])["path"] == "/items/{item_id}" and route(aiohttp["post_item"])["methods"] == ["POST"]
    assert route(aiohttp["put_r"])["path"] == "/r" and route(aiohttp["put_r"])["methods"] == ["PUT"]


def test_aiohttp_class_view_methods(aiohttp) -> None:
    assert route(aiohttp["V.get"])["path"] == "/v" and route(aiohttp["V.get"])["methods"] == ["GET"]
    assert route(aiohttp["V.delete"])["methods"] == ["DELETE"]
    assert route(aiohttp["VV.post"])["path"] == "/vv" and route(aiohttp["VV.post"])["methods"] == ["POST"]


def test_aiohttp_registration_calls(aiohttp) -> None:
    assert (route(aiohttp["g"])["path"], route(aiohttp["g"])["methods"]) == ("/g", ["GET"])
    assert (route(aiohttp["d"])["path"], route(aiohttp["d"])["methods"]) == ("/d", ["DELETE"])
    assert (route(aiohttp["w"])["path"], route(aiohttp["w"])["methods"]) == ("/w", ["GET"])
    assert (route(aiohttp["w2"])["path"], route(aiohttp["w2"])["methods"]) == ("/w2", ["POST"])


def test_aiohttp_request_inputs(aiohttp) -> None:
    ins = inputs(aiohttp["get_p"])
    assert "query:q" in ins and "header:X-Key" in ins and "cookie:sid" in ins
    post = inputs(aiohttp["post_item"])
    assert post["path:item_id"]["required"] is True and post["form:name"]["required"] is True
    assert inputs(aiohttp["put_r"])["json:k"]["required"] is True


# =============================================================================================
# no framework
# =============================================================================================

def test_plain_function_has_no_framework() -> None:
    d = handlers({"util.py": "def helper(x):\n    marker()\n    return x\n"})["helper"]
    fw = d["framework"]
    assert fw["name"] is None and fw["route"] is None and fw["auth"]["required"] is None
    assert d["inputs"]["names"] == []


def test_function_named_like_a_verb_outside_a_view_class_is_not_a_route() -> None:
    d = handlers({"util.py": "class Cache:\n    def get(self, key):\n        marker()\n"})["Cache.get"]
    assert d["framework"]["route"] is None
