from urllib.request import urlopen

from django.http import JsonResponse
from django.views.decorators.http import require_GET


@require_GET
def feed_preview(request):
    feed_url = request.GET.get("url", "")
    with urlopen(feed_url, timeout=5) as response:
        head = response.read(2048)
    return JsonResponse({"bytes": len(head)})
