"""DRF urlconf fixture for the request-source views (scanned as AST only)."""
from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import drf_sources as drf

router = DefaultRouter()
router.register(r"tasks", drf.Tasks, basename="task")

urlpatterns = [
    path("scan/", drf.Scan.as_view()),
    path("scan/<str:scan_id>/", drf.Scan.as_view()),
    path("hook/", drf.hook),
    path("hook/<str:name>/", drf.named_hook),
    path("safe/user/", drf.safe_user),
    path("safe/int/", drf.safe_int),
    path("safe/quoted/", drf.safe_quoted),
    path("safe/reflect/", drf.safe_reflect_only),
    path("v1/", include(router.urls)),
]
