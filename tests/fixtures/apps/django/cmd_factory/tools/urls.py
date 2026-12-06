from django.urls import path

from . import views

app_name = "tools"

urlpatterns = [
    path("run/", views.RunView.as_view(), name="run"),
    path("safe/", views.SafeRunView.as_view(), name="safe-run"),
    path("status/", views.StatusView.as_view(), name="status"),
]
