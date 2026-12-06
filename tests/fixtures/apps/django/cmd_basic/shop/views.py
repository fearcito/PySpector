"""Fixture views: command injection reachable through query / path / form / JSON / header inputs."""
import json
import os
import shlex
import subprocess

from django.http import HttpResponse, JsonResponse
from django.views.decorators.http import require_POST


def health(request):
    return HttpResponse("ok")


def ping(request):
    host = request.GET.get("host", "localhost")
    os.system("echo " + host)  # VULN:ping
    return HttpResponse("pinged")


def lookup(request, name):
    os.system("echo lookup " + name)  # VULN:lookup
    return HttpResponse("looked up")


@require_POST
def run_form(request):
    host = request.POST["host"]
    count = int(request.POST["count"])
    os.system("echo %s %d" % (host, count))  # VULN:form
    return HttpResponse("ran")


def run_json(request):
    payload = json.loads(request.body)
    mode = payload["mode"]
    if mode != "scan":
        return JsonResponse({"error": "unsupported mode"}, status=400)
    subprocess.run("echo " + payload["host"], shell=True)  # VULN:json
    return JsonResponse({"status": "scanned"})


def trace_header(request):
    target = request.headers.get("X-Trace-Target", "localhost")
    os.system("echo " + target)  # VULN:header
    return HttpResponse("traced")


def safe_ping(request):
    host = request.GET.get("host", "localhost")
    os.system("echo " + shlex.quote(host))  # SAFE:basic
    return HttpResponse("pinged safely")
