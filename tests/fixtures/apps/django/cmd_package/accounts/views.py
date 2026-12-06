"""Fixture views: FormView hook, LoginRequiredMixin view, re_path function view."""
import os

from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpResponse
from django.views import View
from django.views.generic import FormView

from .forms import HostForm


def health(request):
    return HttpResponse("ok")


def legacy_run(request, code):
    os.system("echo " + request.GET["target"])  # VULN:legacy-re-path
    return HttpResponse("legacy " + code)


class ExecView(FormView):
    form_class = HostForm
    template_name = "unused.html"

    def form_valid(self, form):
        os.system("echo " + form.cleaned_data["host"])  # VULN:formview-hook
        return HttpResponse("done")


class AdminTool(LoginRequiredMixin, View):
    def post(self, request):
        os.system("echo " + request.POST.get("cmd", "true"))  # VULN:login-required-post
        return HttpResponse("done")
