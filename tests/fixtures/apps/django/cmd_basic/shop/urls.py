from django.urls import path

from . import views

urlpatterns = [
    path("health/", views.health, name="health"),
    path("ping/", views.ping, name="ping"),
    path("lookup/<path:name>/", views.lookup, name="lookup"),
    path("run/", views.run_form, name="run-form"),
    path("scan/", views.run_json, name="run-json"),
    path("trace/", views.trace_header, name="trace"),
    path("safe/", views.safe_ping, name="safe-ping"),
]
