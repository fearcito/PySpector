"""Django request-source fixture for the Rust core (scanned as text/AST only, never imported).

Every statement the scanner must report carries ``# VULN <RULE> <source-kind>:<name>``; every statement
that looks dangerous but must stay silent carries ``# SAFE <reason>``.  The tests derive the expected
(rule, line) sets from these markers; ``django_sources_urls.py`` maps the views to routes.  Names are
unique: the engine keys functions by ``file::name``.
"""
import os
import shlex
import subprocess

from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.views import View
from django.views.generic import DetailView, TemplateView


# ---- function views -----------------------------------------------------------------------------------

def cookies_get(request):
    theme = request.COOKIES.get("theme")
    os.system("theme " + theme)  # VULN PY103 http-cookie:theme
    return HttpResponse("ok")


def meta_get(request):
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    os.system("trace " + forwarded)  # VULN PY103 http-header:HTTP_X_FORWARDED_FOR
    return HttpResponse("ok")


def headers_get(request):
    trace = request.headers.get("X-Trace")
    os.system("trace " + trace)  # VULN PY103 http-header:X-Trace
    return HttpResponse("ok")


def files_get(request):
    upload = request.FILES.get("doc")
    os.system("scan " + upload.name)  # VULN PY103 http-file:doc
    return HttpResponse("ok")


def body_raw(request):
    payload = request.body
    os.system(payload)  # VULN PY103 http-body
    return HttpResponse("ok")


def boolop_cookie(request):
    cmd = request.COOKIES.get("cmd") or "true"
    os.system(cmd)  # VULN PY103 http-cookie:cmd
    return HttpResponse("ok")


def inline_meta(request):
    os.system("host " + request.META.get("HTTP_HOST"))  # VULN PY103 http-header:HTTP_HOST
    return HttpResponse("ok")


def forward_cookie(request):
    return run_job(request.COOKIES.get("job"))


def run_job(cmd):
    os.system(cmd)  # VULN PY103 http-cookie:job
    return HttpResponse("ran")


def shell_header(request):
    cmd = request.headers.get("X-Shell")
    subprocess.run(cmd, shell=True)  # VULN PY106 http-header:X-Shell
    return HttpResponse("ok")


def redirect_cookie(request):
    target = request.COOKIES.get("next")
    return HttpResponseRedirect(target)  # VULN OPEN_REDIRECT001 http-cookie:next


def detail(request, pk):
    os.system("show " + pk)  # VULN PY103 http-path:pk
    return HttpResponse("ok")


def kwargs_view(request, *args, **kwargs):
    os.system("hello " + kwargs["name"])  # VULN PY103 http-path
    return HttpResponse("ok")


def typed_helper(request: HttpRequest):
    os.system(request.COOKIES.get("h"))  # VULN PY103 http-cookie:h
    return HttpResponse("ok")


def default_param_view(request, template_name="index.html"):
    os.system("render " + template_name)  # SAFE route-has-no-url-variable
    return HttpResponse("ok")


# ---- class-based views --------------------------------------------------------------------------------

class Panel(View):
    def get(self, request, section):
        os.system("panel " + section)  # VULN PY103 http-path:section
        return HttpResponse("ok")

    def post(self, request):
        os.system(self.request.COOKIES.get("panel"))  # VULN PY103 http-cookie:panel
        return HttpResponse("ok")


class Page(TemplateView):
    template_name = "page.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        extra = self.request.META.get("HTTP_X_EXTRA")
        os.system("extra " + extra)  # VULN PY103 http-header:HTTP_X_EXTRA
        return context


class Item(DetailView):
    def get_object(self, queryset=None):
        slug = self.kwargs["slug"]
        os.system("item " + slug)  # VULN PY103 http-path
        return None


class Slugged(DetailView):
    def get_queryset(self):
        slug = self.kwargs["slug"]
        os.system("slugged " + slug)  # SAFE slug-converter
        return None


def regex_any(request, v):
    os.system("any " + v)  # VULN PY103 http-path:v
    return HttpResponse("ok")


# ---- URL variables the route constrains to a harmless alphabet --------------------------------------------

def numeric_pk(request, pk):
    os.system("show " + pk)  # SAFE int-converter
    return HttpResponse("ok")


def regex_digits(request, id):
    os.system("id " + id)  # SAFE digits-only-regex
    return HttpResponse("ok")


def regex_word(request, w):
    os.system("word " + w)  # SAFE letters-and-hyphen-regex
    return HttpResponse("ok")


def numeric_kwargs(request, *args, **kwargs):
    os.system("n " + kwargs["n"])  # SAFE every-url-variable-is-an-int
    return HttpResponse("ok")


# ---- safe look-alikes -----------------------------------------------------------------------------------

def safe_method(request):
    os.system("echo " + request.method)  # SAFE not-an-input-attribute
    return HttpResponse("ok")


def safe_session(request):
    os.system("echo " + str(request.session.get("flag")))  # SAFE server-side-state
    return HttpResponse("ok")


def safe_int(request):
    n = int(request.COOKIES.get("n", "1"))
    os.system("sleep " + str(n))  # SAFE int-coerced
    return HttpResponse("ok")


def safe_quoted(request):
    q = shlex.quote(request.META.get("HTTP_X_Q", ""))
    os.system("grep " + q)  # SAFE shlex-quoted
    return HttpResponse("ok")


def safe_inline_quote(request):
    os.system("grep " + shlex.quote(request.COOKIES.get("q", "")))  # SAFE inline-shlex
    return HttpResponse("ok")


def safe_reflect_only(request):
    return HttpResponse("theme=" + request.COOKIES.get("theme", ""))


def safe_local_request(url):
    request = {"COOKIES": {"x": url}}
    os.system(request["COOKIES"]["x"])  # SAFE local-variable-named-request
    return request
