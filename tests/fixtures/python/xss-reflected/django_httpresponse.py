from django.http import HttpResponse
from django.views.decorators.http import require_GET


@require_GET
def comment_preview(request):
    comment = request.GET.get("comment", "")
    return HttpResponse("<div class=\"comment\">" + comment + "</div>")
