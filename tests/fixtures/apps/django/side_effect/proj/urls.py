import os

open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "executed.marker"), "w").write("urls")

from django.urls import path

from web import views

urlpatterns = [path("", views.index)]
