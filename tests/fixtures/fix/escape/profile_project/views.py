"""Django profile views that mark request data safe for HTML."""
import html

from django.http import HttpResponse
from django.utils.html import escape
from django.utils.safestring import mark_safe


def health(request):
    return HttpResponse("ok")


def greet(request):
    name = request.GET.get("name", "café")
    return HttpResponse(mark_safe("<b>Hello " + name + "</b>"))


def bio(request):
    return HttpResponse(mark_safe(request.GET["bio"]))


def card(request):
    nick = request.GET.get("nick", "")
    page = "<b>" + nick + "</b>"
    return HttpResponse(mark_safe(page))


def badge(request):
    label = request.GET.get("label", "")
    return HttpResponse(mark_safe("<span class='badge'>%s</span>" % html.escape(label)))


def escaped(request):
    return HttpResponse(mark_safe("<i>" + escape(request.GET["x"]) + "</i>"))


def widget(request, body):
    return HttpResponse(mark_safe("<div>" + body + "</div>"))


def sanitised(request):
    import bleach

    return HttpResponse(mark_safe(bleach.clean(request.GET["html"])))
