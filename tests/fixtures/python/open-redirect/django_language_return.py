from django.http import HttpResponseRedirect
from django.views.decorators.http import require_GET


@require_GET
def switch_language(request):
    request.session["language"] = request.GET.get("lang", "en")
    return_to = request.GET.get("return_to", "/")
    return HttpResponseRedirect(return_to)
