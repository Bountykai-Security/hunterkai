from django.urls import include, path

urlpatterns = [
    path("", include("notes.urls")),
    path("api/", include("api.urls")),
]
