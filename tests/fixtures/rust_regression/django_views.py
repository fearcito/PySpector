"""Django function-view regression fixture for the Rust core (scanned as text/AST only).

One dangerous statement per view; do not reflow (the regression test pins line numbers).
"""
import logging
import os
import pickle
import subprocess

import requests
import yaml
from django.contrib.auth.decorators import login_required, permission_required
from django.db import connection
from django.http import HttpResponse, HttpResponseRedirect, JsonResponse
from django.shortcuts import redirect, render
from django.utils.safestring import mark_safe
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_http_methods, require_POST

logger = logging.getLogger(__name__)


def ping(request):
    host = request.GET.get("host")
    os.system("ping -c 1 " + host)
    return HttpResponse("ok")


@require_POST
def run_cmd(request):
    cmd = request.POST.get("cmd")
    subprocess.run(cmd, shell=True)
    return HttpResponse("done")


@login_required
def calc(request):
    expr = request.GET.get("expr")
    return HttpResponse(str(eval(expr)))


@csrf_exempt
@require_http_methods(["POST", "PUT"])
def run_code(request):
    code = request.POST.get("code")
    exec(code)
    return HttpResponse("ran")


def hello(request):
    name = request.GET.get("name", "world")
    return HttpResponse(mark_safe("<b>" + name + "</b>"))


def load_blob(request):
    blob = request.POST.get("blob")
    return HttpResponse(str(pickle.loads(blob)))


def load_yaml(request):
    text = request.POST.get("doc")
    return HttpResponse(str(yaml.load(text)))


@permission_required("shop.view_order", raise_exception=True)
def orders(request):
    status = request.GET.get("status")
    with connection.cursor() as cur:
        cur.execute("SELECT * FROM orders WHERE status = '" + status + "'")
        rows = cur.fetchall()
    return JsonResponse({"rows": rows})


def download(request):
    path = request.GET["path"]
    with open(path) as handle:
        return HttpResponse(handle.read())


def fetch(request):
    url = request.GET.get("url")
    return HttpResponse(requests.get(url).text)


def go(request):
    nxt = request.GET.get("next")
    return HttpResponseRedirect(nxt)


def go_shortcut(request):
    nxt = request.GET.get("next")
    return redirect(nxt)


def audit(request):
    who = request.GET.get("who")
    logging.info("login by %s", who)
    return HttpResponse("logged")


def read_attr(request):
    attr = request.GET.get("attr")
    return HttpResponse(str(getattr(request.user, attr)))


def signup(request):
    password = request.POST.get("password")
    return HttpResponse(str(User.objects.create(username="x", password=password)))


def by_slug(request, slug):
    os.system("echo " + slug)
    return HttpResponse(slug)


def cookie_theme(request):
    theme = request.COOKIES.get("theme")
    os.system("echo " + theme)
    return HttpResponse(theme)


def agent(request):
    ua = request.META.get("HTTP_USER_AGENT")
    os.system("echo " + ua)
    return HttpResponse(ua)


def safe(request):
    word = request.GET.get("word")
    return HttpResponse(str(len(word)))


def render_page(request):
    page = request.GET.get("page")
    return render(request, page)
