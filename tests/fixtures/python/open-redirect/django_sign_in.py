from django.shortcuts import redirect
from django.urls import path

SIGN_IN = "https://login.example.com"


def sign_in(request):
    return redirect(request.build_absolute_uri(SIGN_IN) + request.GET["next"])


urlpatterns = [path("sign-in/", sign_in)]
