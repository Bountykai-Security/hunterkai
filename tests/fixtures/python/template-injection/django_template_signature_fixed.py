from django.http import JsonResponse
from django.template import Context, Template
from django.views.decorators.http import require_POST


@require_POST
def preview_signature(request):
    signature = request.POST.get("signature", "")
    template = Template("<div class=\"signature\">{{ signature }}</div>")
    rendered = template.render(Context({"company": "Example Ltd", "signature": signature}))
    return JsonResponse({"preview": rendered})
