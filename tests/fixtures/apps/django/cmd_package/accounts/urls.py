from django.urls import path

from . import views

app_name = "accounts"

urlpatterns = [
    path("tools/<int:pk>/exec/", views.ExecView.as_view(), name="exec"),
    path("admin-tool/", views.AdminTool.as_view(), name="admin-tool"),
]
