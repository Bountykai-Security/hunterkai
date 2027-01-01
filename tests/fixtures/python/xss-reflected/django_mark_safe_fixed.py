from django.shortcuts import render
from django.utils.html import format_html
from django.views.decorators.http import require_GET


@require_GET
def profile_badge(request):
    title = request.GET.get("title", "member")
    badge = format_html("<span class=\"badge\">{}</span>", title)
    return render(request, "profile/badge.html", {"badge": badge})
