import os

from django.conf import settings
from django.http import FileResponse
from django.views.decorators.http import require_GET


@require_GET
def invoice_pdf(request):
    filename = os.path.basename(request.GET.get("file", ""))
    path = os.path.join(settings.MEDIA_ROOT, "invoices", filename)
    return FileResponse(open(path, "rb"), content_type="application/pdf")
