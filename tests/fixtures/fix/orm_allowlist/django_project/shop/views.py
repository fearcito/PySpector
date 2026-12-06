from django.http import JsonResponse

from .models import Product


def listing(request):
    sort = request.GET.get("sort", "title")
    return JsonResponse(list(Product.objects.filter(price__gt=0).order_by(sort).values("id")), safe=False)
