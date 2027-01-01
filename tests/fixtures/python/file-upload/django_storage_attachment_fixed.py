import uuid

from django.core.files.storage import default_storage
from django.http import JsonResponse
from django.views.decorators.http import require_POST


@require_POST
def upload_attachment(request):
    upload = request.FILES["attachment"]
    extension = ".pdf" if upload.content_type == "application/pdf" else ".bin"
    stored_name = default_storage.save("public/attachments/" + uuid.uuid4().hex + extension, upload)
    return JsonResponse({"url": default_storage.url(stored_name)})
