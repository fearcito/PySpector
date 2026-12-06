"""Django urlconf fixture for the request-source views (scanned as AST only)."""
from django.urls import path, re_path

from . import django_sources as views

urlpatterns = [
    path("cookies/", views.cookies_get),
    path("meta/", views.meta_get),
    path("headers/", views.headers_get),
    path("files/", views.files_get),
    path("body/", views.body_raw),
    path("boolop/", views.boolop_cookie),
    path("inline/", views.inline_meta),
    path("forward/", views.forward_cookie),
    path("shell/", views.shell_header),
    path("redirect/", views.redirect_cookie),
    path("detail/<str:pk>/", views.detail),
    path("kwargs/<str:name>/", views.kwargs_view),
    path("typed/", views.typed_helper),
    path("default/", views.default_param_view),
    path("panel/<str:section>/", views.Panel.as_view()),
    path("page/", views.Page.as_view()),
    path("item/<str:slug>/", views.Item.as_view()),
    path("slugged/<slug:slug>/", views.Slugged.as_view()),
    path("numeric/<int:pk>/", views.numeric_pk),
    path("numeric-kwargs/<int:n>/", views.numeric_kwargs),
    re_path(r"^digits/(?P<id>\d+)/$", views.regex_digits),
    re_path(r"^word/(?P<w>[a-z\-]+)/$", views.regex_word),
    re_path(r"^any/(?P<v>[^/]+)/$", views.regex_any),
    path("safe/method/", views.safe_method),
    path("safe/session/", views.safe_session),
    path("safe/int/", views.safe_int),
    path("safe/quoted/", views.safe_quoted),
    path("safe/inline-quote/", views.safe_inline_quote),
    path("safe/reflect/", views.safe_reflect_only),
]
