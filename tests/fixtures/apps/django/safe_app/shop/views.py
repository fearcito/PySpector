"""Fixture views: look dangerous, are not (sanitised, argv, allowlisted) or never reach the planned sink."""
import os
import shlex
import subprocess

from django.conf import settings
from django.http import HttpResponse, HttpResponseBadRequest

ALLOWED = ("alpha", "beta")


def health(request):
    return HttpResponse("ok")


def safe_shlex(request):
    host = request.GET.get("host", "localhost")
    os.system("echo " + shlex.quote(host))  # SAFE:shlex
    return HttpResponse("done")


def safe_argv(request):
    host = request.GET.get("host", "localhost")
    subprocess.run(["echo", host], check=False)  # SAFE:argv
    return HttpResponse("done")


def safe_allowlist(request):
    host = request.GET.get("host", "alpha")
    if host not in ALLOWED:
        return HttpResponseBadRequest("not allowed")
    os.system("echo " + host)  # SAFE:allowlist
    return HttpResponse("done")


def safe_int(request):
    count = int(request.GET.get("count", "1"))
    os.system("echo %d" % count)  # SAFE:intcast
    return HttpResponse("done")


def reflect_error(request):
    host = request.GET.get("host", "localhost")
    os.system("true")  # SAFE:reflect
    return HttpResponse("error: " + host, status=500)


def header_gated(request):
    host = request.GET.get("host", "localhost")
    if settings.DEBUG:
        os.system("echo " + host)  # SAFE:gated
    return HttpResponse("done")
