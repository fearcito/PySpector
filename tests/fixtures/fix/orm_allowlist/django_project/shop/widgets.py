from django.http import JsonResponse

from .pkgmodels import Widget


def widgets(request):
    return JsonResponse(list(Widget.objects.order_by(request.GET["order"]).values("label")), safe=False)
