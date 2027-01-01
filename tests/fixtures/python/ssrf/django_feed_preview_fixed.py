from urllib.parse import urlparse
from urllib.request import urlopen

from django.http import JsonResponse
from django.views.decorators.http import require_GET

ALLOWED_FEED_HOSTS = {"feeds.example.com", "news.example.org"}


@require_GET
def feed_preview(request):
    feed_url = request.GET.get("url", "")
    parsed = urlparse(feed_url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_FEED_HOSTS:
        return JsonResponse({"error": "feed host not allowed"}, status=400)
    with urlopen(feed_url, timeout=5) as response:
        head = response.read(2048)
    return JsonResponse({"bytes": len(head)})
