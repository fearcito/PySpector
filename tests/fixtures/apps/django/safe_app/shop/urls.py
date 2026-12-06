from django.urls import path

from . import views

urlpatterns = [
    path("health/", views.health),
    path("shlex/", views.safe_shlex),
    path("argv/", views.safe_argv),
    path("allowlist/", views.safe_allowlist),
    path("intcast/", views.safe_int),
    path("reflect/", views.reflect_error),
    path("gated/", views.header_gated),
]
