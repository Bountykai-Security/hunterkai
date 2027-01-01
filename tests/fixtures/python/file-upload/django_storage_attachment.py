from django.core.files.storage import default_storage
from django.http import JsonResponse
from django.views.decorators.http import require_POST


@require_POST
def upload_attachment(request):
    upload = request.FILES["attachment"]
    stored_name = default_storage.save("public/attachments/" + upload.name, upload)
    return JsonResponse({"url": default_storage.url(stored_name)})
