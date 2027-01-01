from django.db import models
from django.http import HttpResponse
from django.urls import path
from django.utils.html import escape
from django.views.decorators.http import require_POST


class Profile(models.Model):
    handle = models.CharField(max_length=40, unique=True)
    bio = models.TextField()


@require_POST
def create_profile(request):
    Profile.objects.create(handle=request.POST["handle"], bio=request.POST["bio"])
    return HttpResponse(status=201)


def profile_card(request):
    profile = Profile.objects.get(handle=request.GET["handle"])
    return HttpResponse(f"<h1>{escape(profile.handle)}</h1><p>{escape(profile.bio)}</p>")


urlpatterns = [path("profiles/new", create_profile), path("profiles/card", profile_card)]
