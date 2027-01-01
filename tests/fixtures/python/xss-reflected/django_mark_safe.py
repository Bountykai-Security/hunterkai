from django.shortcuts import render
from django.utils.safestring import mark_safe
from django.views.decorators.http import require_GET


@require_GET
def profile_badge(request):
    title = request.GET.get("title", "member")
    badge = mark_safe(f"<span class=\"badge\">{title}</span>")
    return render(request, "profile/badge.html", {"badge": badge})
