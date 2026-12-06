"""Fixture: a single-file Django project (settings.configure) with a command-injection view."""
import os
import shlex
import sys

from django.conf import settings

settings.configure(
    DEBUG=False,
    SECRET_KEY="fixture-single-file-key",
    ROOT_URLCONF=__name__,
    ALLOWED_HOSTS=[],
    MIDDLEWARE=["django.middleware.common.CommonMiddleware", "django.middleware.csrf.CsrfViewMiddleware"],
)

from django.http import HttpResponse  # noqa: E402
from django.urls import path  # noqa: E402


def health(request):
    return HttpResponse("ok")


def ping(request):
    host = request.GET.get("host", "localhost")
    os.system("echo " + host)  # VULN:single
    return HttpResponse("pinged")


def safe_ping(request):
    host = request.GET.get("host", "localhost")
    os.system("echo " + shlex.quote(host))  # SAFE:single
    return HttpResponse("pinged safely")


urlpatterns = [
    path("health/", health),
    path("ping/", ping),
    path("safe/", safe_ping),
]

if __name__ == "__main__":
    from django.core.management import execute_from_command_line

    execute_from_command_line(sys.argv)
