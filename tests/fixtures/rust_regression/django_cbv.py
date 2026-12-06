"""Django class-based view regression fixture for the Rust core (scanned as text/AST only).

Method names are unique within the file on purpose: the engine keys functions by ``file::name``.
One dangerous statement per method; do not reflow (the regression test pins line numbers).
"""
import os
import subprocess

from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpResponse
from django.views import View
from django.views.generic import TemplateView


class PingView(View):
    def get(self, request):
        host = request.GET.get("host")
        os.system("ping -c 1 " + host)
        return HttpResponse("ok")

    def post(self, request):
        cmd = request.POST.get("cmd")
        subprocess.run(cmd, shell=True)
        return HttpResponse("done")


class ReportView(LoginRequiredMixin, View):
    def put(self, request, report_id):
        fmt = request.GET.get("fmt")
        os.system("render " + report_id + " " + fmt)
        return HttpResponse("report")


class PageView(TemplateView):
    template_name = "page.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        extra = self.request.GET.get("extra")
        eval(extra)
        return context
