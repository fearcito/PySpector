"""Django views redirecting to a caller-chosen location."""
from django.http import HttpResponsePermanentRedirect, HttpResponseRedirect
from django.shortcuts import redirect
from django.views import View


def after_login(request):
    return HttpResponseRedirect(request.GET.get("next", "/account/"))


def moved(request):
    return HttpResponsePermanentRedirect(request.GET["to"])


def shortcut(request):
    return redirect(request.POST.get("next"))


class Landing(View):
    def get(self, request):
        return HttpResponseRedirect(self.request.GET.get("next") or "/")
