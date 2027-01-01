import os
import subprocess

from django.http import JsonResponse
from django.views.decorators.http import require_GET

ARCHIVE_ROOT = "/srv/archive"


@require_GET
def folder_size(request):
    folder = request.GET.get("folder", "")
    target = os.path.join(ARCHIVE_ROOT, folder)
    output = subprocess.run(["du", "-sh", "--", target], capture_output=True, text=True, check=False).stdout
    return JsonResponse({"size": output.split("\t")[0]})
