from django.http import HttpResponse
from django.utils.html import format_html
from django.views.decorators.http import require_GET


@require_GET
def comment_preview(request):
    comment = request.GET.get("comment", "")
    return HttpResponse(format_html("<div class=\"comment\">{}</div>", comment))
