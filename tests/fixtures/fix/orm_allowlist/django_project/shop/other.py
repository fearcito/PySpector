from django.http import JsonResponse

from shop import models


def columns(request):
    field = request.GET.get("field", "title")
    return JsonResponse(list(models.Product.objects.values_list(field, flat=True)), safe=False)
