from django.urls import include, path, re_path

from accounts import views as account_views

urlpatterns = [
    path("health/", account_views.health, name="health"),
    path("api/v1/", include("api.urls")),
    path("accounts/", include(("accounts.urls", "accounts"), namespace="acct")),
    re_path(r"^legacy/(?P<code>[a-z]{3})/run/$", account_views.legacy_run),
]
