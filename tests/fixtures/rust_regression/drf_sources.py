"""Django REST framework request-source fixture for the Rust core (scanned as text/AST only).

Every statement the scanner must report carries ``# VULN <RULE> <source-kind>:<name>``; every statement
that looks dangerous but must stay silent carries ``# SAFE <reason>``.  The tests derive the expected
(rule, line) sets from these markers; ``drf_sources_urls.py`` maps the views to routes.  Names are
unique: the engine keys functions by ``file::name``.
"""
import os
import shlex
import subprocess

from rest_framework import viewsets
from rest_framework.decorators import action, api_view
from rest_framework.response import Response
from rest_framework.views import APIView


class Scan(APIView):
    def post(self, request):
        target = request.data.get("target")
        os.system("nmap " + target)  # VULN PY103 http-body:target
        return Response({"ok": True})

    def get(self, request, scan_id):
        os.system("report " + scan_id)  # VULN PY103 http-path:scan_id
        return Response({"id": scan_id})

    def patch(self, request):
        mode = request.query_params.get("mode")
        os.system("mode " + mode)  # VULN PY103 http-query:mode
        return Response({"ok": True})

    def put(self, request):
        doc = request.FILES.get("doc")
        os.system("scan " + doc.name)  # VULN PY103 http-file:doc
        return Response({"ok": True})

    def delete(self, request):
        os.system("rm " + request.data["path"])  # VULN PY103 http-body:path
        return Response({"ok": True})


class Tasks(viewsets.ViewSet):
    def list(self, request):
        query = request.query_params.get("q")
        os.system("grep " + query)  # VULN PY103 http-query:q
        return Response([])

    def retrieve(self, request, pk=None):
        os.system("task " + pk)  # VULN PY103 http-path:pk
        return Response({"pk": pk})

    @action(detail=False, methods=["post"])
    def trigger(self, request):
        cmd = request.data.get("cmd")
        subprocess.run(cmd, shell=True)  # VULN PY106 http-body:cmd
        return Response({"ok": True})


@api_view(["POST"])
def hook(request):
    cmd = request.data.get("cmd")
    os.system(cmd)  # VULN PY103 http-body:cmd
    return Response({"ok": True})


@api_view(["GET"])
def named_hook(request, name):
    os.system("hello " + name)  # VULN PY103 http-path:name
    return Response({"name": name})


@api_view(["GET"])
def safe_user(request):
    os.system("who " + request.user.username)  # SAFE authenticated-principal-is-not-an-input
    return Response({"ok": True})


@api_view(["GET"])
def safe_int(request):
    n = int(request.query_params.get("n", "1"))
    os.system("sleep " + str(n))  # SAFE int-coerced
    return Response({"ok": True})


@api_view(["GET"])
def safe_quoted(request):
    q = shlex.quote(request.query_params.get("q", ""))
    os.system("grep " + q)  # SAFE shlex-quoted
    return Response({"ok": True})


@api_view(["GET"])
def safe_reflect_only(request):
    return Response({"echo": request.query_params.get("q")})
