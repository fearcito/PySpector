from django.urls import include, path

from tools import urls as tool_urls
from tools.views import HealthView


def build_urlpatterns():
    patterns = [path("healthz/", HealthView.as_view())]
    patterns += [path("tools/", include(tool_urls))]
    return patterns


urlpatterns = build_urlpatterns()
