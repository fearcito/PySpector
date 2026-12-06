"""Fixture class-based views: csrf_exempt dispatch, helper-module sink, project-level base class."""
import shlex
import subprocess

from django.http import HttpResponse
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt

from . import runner


class HealthView(View):
    def get(self, request):
        return HttpResponse("ok")


class BaseTool(View):
    def respond(self, text):
        return HttpResponse(text)


@method_decorator(csrf_exempt, name="dispatch")
class RunView(BaseTool):
    def post(self, request):
        host = self.request.POST.get("host", "localhost")
        subprocess.call("echo " + host, shell=True)  # VULN:cbv-post
        return self.respond("ran")


@method_decorator(csrf_exempt, name="dispatch")
class SafeRunView(BaseTool):
    def post(self, request):
        host = request.POST.get("host", "localhost")
        subprocess.call("echo " + shlex.quote(host), shell=True)  # SAFE:cbv-post
        return self.respond("ran safely")


class StatusView(BaseTool):
    def get(self, request):
        runner.run_echo(request.GET["target"])
        return self.respond("status")
