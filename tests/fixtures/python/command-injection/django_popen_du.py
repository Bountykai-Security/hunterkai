import os

from django.http import JsonResponse
from django.views.decorators.http import require_GET

ARCHIVE_ROOT = "/srv/archive"


@require_GET
def folder_size(request):
    folder = request.GET.get("folder", "")
    target = os.path.join(ARCHIVE_ROOT, folder)
    output = os.popen("du -sh " + target).read()
    return JsonResponse({"size": output.split("\t")[0]})
