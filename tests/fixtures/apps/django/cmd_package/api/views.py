"""Fixture DRF views: ViewSet + action, ModelViewSet hook, APIView, api_view function, nested include."""
import os
import shlex

from rest_framework import permissions, viewsets
from rest_framework.decorators import action, api_view
from rest_framework.response import Response
from rest_framework.views import APIView

from .serializers import JobSerializer, RunSerializer


class ToolViewSet(viewsets.ViewSet):
    permission_classes = [permissions.AllowAny]

    def list(self, request):
        return Response({"tools": ["echo"]})

    def retrieve(self, request, pk=None):
        return Response({"tool": pk})

    @action(detail=True, methods=["post"], url_path="run")
    def run(self, request, pk=None):
        serializer = RunSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        os.system("echo " + serializer.validated_data["host"])  # VULN:viewset-action
        return Response({"ran": pk})

    @action(detail=False, methods=["get"])
    def status(self, request):
        return Response({"status": "ok"})


class JobViewSet(viewsets.ModelViewSet):
    serializer_class = JobSerializer
    permission_classes = [permissions.AllowAny]

    def perform_create(self, serializer):
        os.system("echo " + serializer.validated_data["command"])  # VULN:model-viewset-hook


class ScanView(APIView):
    permission_classes = [permissions.AllowAny]

    def get(self, request):
        return Response({"q": request.query_params.get("q", "")})

    def post(self, request):
        host = request.data.get("host", "localhost")
        os.system("echo " + host)  # VULN:apiview-post
        return Response({"scanned": True})


class SafeScan(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        host = request.data.get("host", "localhost")
        os.system("echo " + shlex.quote(host))  # SAFE:apiview-post
        return Response({"scanned": True})


@api_view(["GET"])
def echo_token(request, token):
    os.system("echo " + token)  # VULN:api-view-path
    return Response({"token": "ok"})


class NestedCommand(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        os.system("echo " + request.data["host"])  # VULN:nested-post
        return Response({"nested": True})
