from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register(r"tools", views.ToolViewSet, basename="tool")
router.register(r"jobs", views.JobViewSet, basename="job")

urlpatterns = [
    path("", include(router.urls)),
    path("scan/", views.ScanView.as_view(), name="scan"),
    path("scan-safe/", views.SafeScan.as_view(), name="scan-safe"),
    path("echo/<path:token>/", views.echo_token),
    path("nested/", include("api.nested")),
]
