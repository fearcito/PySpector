"""Django urlconf fixture for the Rust core: maps the view fixtures to routes (scanned as AST only)."""
from django.urls import include, path, re_path
from rest_framework.routers import DefaultRouter

from . import django_cbv as cbv
from . import drf_views as drf
from . import django_views as views

router = DefaultRouter()
router.register(r"tasks", drf.TaskViewSet, basename="task")

urlpatterns = [
    path("ping/", views.ping, name="ping"),
    path("run/", views.run_cmd),
    path("by/<slug:slug>/", views.by_slug),
    re_path(r"^legacy/(?P<slug>[\w-]+)/$", views.by_slug),
    path("cbv/ping/", cbv.PingView.as_view()),
    path("cbv/reports/<int:report_id>/", cbv.ReportView.as_view()),
    path("api/scan/", drf.ScanAPIView.as_view()),
    path("api/scan/<str:scan_id>/", drf.ScanAPIView.as_view()),
    path("api/open/", drf.OpenAPIView.as_view()),
    path("api/hook/", drf.secure_hook),
    path("api/public/<str:name>/", drf.public_hook),
    path("api/", include(router.urls)),
]
