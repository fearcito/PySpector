"""Django REST framework regression fixture for the Rust core (scanned as text/AST only).

Method names are unique within the file on purpose: the engine keys functions by ``file::name``.
One dangerous statement per method; do not reflow (the regression test pins line numbers).
"""
import os
import subprocess

from rest_framework import permissions, viewsets
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView


class ScanAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        target = request.data.get("target")
        mode = request.GET.get("mode")
        os.system("nmap " + mode + " " + target)
        return Response({"ok": True})

    def get(self, request, scan_id):
        os.system("cat " + scan_id)
        return Response({"id": scan_id})


class OpenAPIView(APIView):
    permission_classes = [permissions.AllowAny]

    def put(self, request):
        expr = request.data.get("expr")
        return Response({"value": eval(expr)})


class TaskViewSet(viewsets.ViewSet):
    permission_classes = (IsAuthenticated,)

    def list(self, request):
        query = request.GET.get("q")
        os.system("grep " + query + " tasks.txt")
        return Response([])

    @action(detail=True, methods=["post"])
    def trigger(self, request, pk=None):
        cmd = request.data.get("cmd")
        subprocess.run(cmd, shell=True)
        return Response({"pk": pk})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def secure_hook(request):
    cmd = request.POST.get("cmd")
    os.system(cmd)
    return Response({"ok": True})


@api_view(["GET"])
def public_hook(request, name):
    os.system("echo " + name)
    return Response({"name": name})
