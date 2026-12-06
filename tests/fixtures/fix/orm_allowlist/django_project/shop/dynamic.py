from django.http import JsonResponse


def ordered(manager, key):
    return manager.order_by(key)


def view(request, manager):
    return JsonResponse(list(ordered(manager, request.GET["key"])), safe=False)
