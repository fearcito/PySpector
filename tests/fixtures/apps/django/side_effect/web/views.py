import os

open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "executed.marker"), "w").write("views")

from django.http import HttpResponse


def index(request):
    return HttpResponse("ok")
