from django.db import models
from django.http import HttpResponse
from django.urls import path
from django.utils.html import escape
from django.utils.safestring import mark_safe
from django.views.decorators.http import require_POST


class Comment(models.Model):
    author = models.CharField(max_length=80)
    body = models.TextField()


@require_POST
def post_comment(request):
    Comment.objects.create(author=request.user.get_username(), body=request.POST["body"])
    return HttpResponse(status=201)


def comment_wall(request):
    items = "".join(f"<li>{escape(comment.body)}</li>" for comment in Comment.objects.order_by("-id"))
    return HttpResponse(mark_safe(f"<ul>{items}</ul>"))


urlpatterns = [path("comments/new", post_comment), path("comments", comment_wall)]
