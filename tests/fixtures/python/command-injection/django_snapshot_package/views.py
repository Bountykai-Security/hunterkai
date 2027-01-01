from django.http import JsonResponse

from . import volumes


def create_snapshot(request):
    volume = request.POST.get("volume", "")
    return JsonResponse({"code": volumes.snapshot(volume)})
